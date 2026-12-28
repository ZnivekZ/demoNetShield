"""Bounded, persisted Wazuh catalogue. A host name alone is never evidence of a service."""
import asyncio
from datetime import datetime, timezone
import logging
import re

from sqlalchemy import select

from config import get_settings
from database import async_session_factory
from models.agent_category_override import AgentCategoryOverride
from models.fibot import FibotInventory, now_iso
from services.wazuh_service import get_wazuh_service

_lock = asyncio.Lock()
logger = logging.getLogger(__name__)
ROLES = {"mail", "proxy", "server", "notebook", "mikrotik_exporter"}
FIELDS = ("id", "name", "ip", "status", "group", "os_name", "os_version", "last_keep_alive", "manager")


def pilot(settings):
    raw = getattr(settings, "fibot_scope_agents", "").strip()
    if not raw:
        return None
    ids = {s.strip() for s in raw.split(",")}
    if not all(re.fullmatch(r"[0-9]{1,10}", x) for x in ids):
        return set()  # Invalid configuration must never widen access.
    return ids


def classify(agents, settings, overrides, proxy_sources, fetched):
    mail = {v.strip().casefold() for key in ("mail_agents", "mail_agent_name")
            for v in getattr(settings, key, "").split(",") if v.strip()}
    observed = {str(s["agent_id"]) for s in proxy_sources if s.get("location") and s.get("events_7d")}
    records = {}
    for raw in agents:
        key = str(raw.get("id", ""))
        if not re.fullmatch(r"[0-9]{1,10}", key) or key in records or not raw.get("name"):
            raise ValueError("Inventario incompleto")
        record = {field: raw.get(field) for field in FIELDS}
        record["id"] = key
        manual = getattr(settings, "fibot_agent_overrides", {}).get(key, {})
        aliases = manual.get("aliases", [])
        roles = manual.get("roles")
        if not isinstance(aliases, list) or any(not isinstance(a, str) or not a.strip() for a in aliases):
            raise ValueError("Alias inválidos")
        if roles is not None and (not isinstance(roles, list) or not set(roles) <= ROLES):
            raise ValueError("Roles inválidos")
        sources = {}
        if key in mail or raw["name"].casefold() in mail:
            sources["mail"] = "configuración de correo"
        if key in observed:
            sources["proxy"] = "accesos de proxy observados en 7 días"
        previous = set(sources)
        if key in overrides:
            sources = {overrides[key]: "clasificación manual de NetShield"}
        if roles is not None:
            sources = {role: "corrección del administrador de FiBot" for role in roles}
        record.update(roles=sorted(sources), aliases=[a.strip() for a in aliases],
                      alias_origin="administrador" if aliases else None, evidence=sources,
                      conflicts=sorted(previous - set(sources)), verified_at=fetched)
        records[key] = record
    if not records or len(records) > 5000:
        raise ValueError("Inventario vacío o incompleto")
    return list(records.values())


async def refresh():
    from services.proxy_observability import discover_sources
    async with _lock:
        settings = get_settings()
        agents = await asyncio.wait_for(get_wazuh_service().get_agents(), 10)
        warnings = []
        try:
            proxy = await asyncio.wait_for(discover_sources(), 8)
            sources = proxy["sources"]
            if proxy.get("archives_error"):
                warnings.append("Cobertura de proxies incompleta.")
        except Exception:
            sources = []
            warnings.append("No se pudo verificar la actividad de proxies.")
        async with async_session_factory() as db:
            overrides = {r.agent_id: r.category for r in (await db.scalars(select(AgentCategoryOverride))).all()}
            fetched = now_iso()
            records = classify(agents, settings, overrides, sources, fetched)
            await db.merge(FibotInventory(id=1, records=records, fetched=fetched, warnings=warnings))
            await db.commit()


async def refresh_loop():
    while True:
        try:
            await refresh()
        except Exception as exc:
            logger.warning("FiBot conservó el último inventario válido (%s)", type(exc).__name__)
        await asyncio.sleep(get_settings().fibot_catalog_refresh_seconds)


async def snapshot(db, settings):
    record = await db.get(FibotInventory, 1, populate_existing=True)
    if record is None:
        return {"agents": [], "version": None, "stale": True, "warnings": ["Inventario sin cargar."]}
    allowed = pilot(settings)
    age = (datetime.now(timezone.utc) - datetime.fromisoformat(record.fetched)).total_seconds()
    return {"agents": [a for a in record.records if allowed is None or a["id"] in allowed],
            "version": record.fetched, "stale": age > 2 * getattr(settings, "fibot_catalog_refresh_seconds", 300),
            "warnings": list(record.warnings)}
