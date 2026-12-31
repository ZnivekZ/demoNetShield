"""Triage known CVEs against existing Wazuh records. Never probe endpoints."""

import asyncio
from collections import defaultdict
from datetime import datetime, timezone
from functools import lru_cache
import re
import subprocess

import structlog

from config import get_settings
from services.cve_catalogs import get_catalogs
from services.package_inventory import scan_time
from services.remediation_sources import CVE_PATTERN

logger = structlog.get_logger(__name__)
STATES = ("detected", "potential", "unknown", "unaffected")
CODENAMES = {
    "ubuntu": {"18.04": "bionic", "20.04": "focal", "22.04": "jammy", "24.04": "noble",
               "25.04": "plucky", "25.10": "questing", "26.04": "resolute"},
    "debian": {"10": "buster", "11": "bullseye", "12": "bookworm", "13": "trixie"},
}
ARCH = {"x86_64": "amd64", "x64": "amd64", "aarch64": "arm64", "i686": "i386"}
DEB_VERSION = re.compile(r"[0-9][a-zA-Z0-9.+:~\-]{0,180}")


@lru_cache(maxsize=4096)
def _before(left, right):
    """Use the native Debian comparator, including epochs, revisions and backports."""
    if not all(isinstance(v, str) and DEB_VERSION.fullmatch(v) for v in (left, right)):
        return None
    try:
        result = subprocess.run(["/usr/bin/dpkg", "--compare-versions", left, "lt", right],
                                capture_output=True, timeout=1, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.stderr or result.returncode not in (0, 1):
        return None
    return result.returncode == 0


def _platform(agent):
    name = (agent.get("os_platform") or agent.get("os_name") or "").lower()
    platform = "ubuntu" if name.startswith(("ubuntu", "lubuntu")) else "debian" if name.startswith("debian") else ""
    raw = str(agent.get("os_version") or "")
    match = re.match(r"\d+\.\d+" if platform == "ubuntu" else r"\d+", raw)
    release = match.group() if match else ""
    return platform, release, CODENAMES.get(platform, {}).get(release)


def _match_package(pkg, rule, agent_arch):
    version = pkg.get("version")
    arch = str(pkg.get("architecture") or "").lower()
    arch = ARCH.get(arch, arch)
    target = ARCH.get(agent_arch, agent_arch)
    required = rule.get("arch")
    if not arch or not target or arch not in (target, "all") or (required and required not in (arch, "all")):
        return "unknown"
    if str(pkg.get("format") or "").lower() not in ("deb", "dpkg") or not version:
        return "unknown"
    if rule["start"] != "0" and _before(version, rule["start"]) is not False:
        return "unknown"
    if not rule["fixed"]:
        return "potential" if version in rule["versions"] else "unknown"
    older = _before(version, rule["fixed"])
    if older is None:
        return "unknown"
    return "potential" if older else "unaffected"


def assess_agent(agent, inventory, findings, rules, *, index_available, contact_max_age):
    platform, release, codename = _platform(agent)
    contacts = scan_time(agent.get("last_keep_alive"))
    age = (datetime.now(timezone.utc) - contacts).total_seconds() if contacts else None
    warnings = []
    if agent.get("status") != "active" or age is None or not 0 <= age <= contact_max_age:
        warnings.append("Agente sin contacto reciente verificable.")
    status = inventory.get("packages_status", "unavailable")
    if status != "current":
        warnings.append(inventory.get("packages_error") or {
            "stale": "Escaneo antiguo.", "partial": "Inventario incompleto.",
            "unknown": "Escaneo sin fecha verificable.",
        }.get(status, "Inventario de paquetes no disponible."))
    if not index_available:
        warnings.append("No se pudo comprobar la detección local.")
    evidence = [{
        "package": f.get("package_name"), "version": f.get("package_version"), "arch": f.get("package_arch"),
        "condition": f.get("scanner_condition") or "Hallazgo activo", "fixed": None,
        "source": "Wazuh Indexer", "status": "detected", "detected_at": f.get("detected_at"),
    } for f in findings]
    matches = defaultdict(list)
    for rule in rules:
        if rule["platform"] != platform or not release:
            continue
        if (rule.get("release") == release or (codename and rule.get("codename") == codename)):
            matches[rule["name"]].append(rule)
    states = set()
    conflicting = False
    for pkg in inventory.get("packages", []):
        compared = set()
        for rule in matches.get(pkg["name"], []):
            state = _match_package(pkg, rule, str(agent.get("os_arch") or "").lower())
            states.add(state)
            compared.add(state)
            if {"potential", "unaffected"} <= compared:
                conflicting = True
            start, fixed = rule["start"], rule["fixed"]
            condition = (f"Desde {start} · " if start != "0" else "") + (
                f"Anterior a {fixed}" if fixed else "Versiones enumeradas por el proveedor")
            evidence.append({"package": pkg["name"], "version": pkg["version"], "arch": pkg.get("architecture"),
                             "source": rule["source"], "condition": condition, "fixed": fixed,
                             "status": state, "detected_at": None})
    cti_match = any(e["source"] == "Wazuh CTI" and e["status"] != "unknown" for e in evidence)
    if conflicting:
        warnings.append("Los avisos no coinciden para la misma versión. Revisar las fuentes.")
    if findings:
        verdict = "detected"
        reason = "El Indexer informa la CVE en el equipo."
        if states == {"unaffected"}:
            warnings.append("El rango publicado y Wazuh discrepan. Revisar la sincronización y la versión.")
        if status == "current" and any(not any(
            p.get("name") == f.get("package_name") and p.get("version") == f.get("package_version")
            for p in inventory["packages"]) for f in findings):
            warnings.append("El paquete o la versión informados por Wazuh no coinciden con el último escaneo.")
    elif warnings:
        verdict, reason = "unknown", "Faltan datos actuales para determinar la afectación."
    elif "potential" in states:
        verdict, reason = "potential", "La versión coincide con un rango afectado. Revisar el aviso y la configuración."
    elif states == {"unaffected"}:
        verdict, reason = "unaffected", "Las versiones comparadas alcanzan la corrección para esta distribución."
    else:
        verdict = "unknown"
        reason = ("La versión, el formato o la arquitectura no se pudieron comparar." if evidence
                  else "Sin regla aplicable al sistema y sus paquetes. La ausencia de coincidencias no descarta la CVE.")
    return {"agent_id": agent["id"], "name": agent.get("name") or agent["id"],
            "os": " ".join(filter(None, (agent.get("os_name"), agent.get("os_version"), agent.get("os_arch")))),
            "last_contact": agent.get("last_keep_alive"), "scanned_at": inventory.get("packages_scanned_at"),
            "inventory_status": status, "status": verdict, "reason": reason, "warnings": warnings,
            "coverage": "observed" if findings else "rule" if cti_match else "unknown", "evidence": evidence}


async def investigate(cve_id, wazuh, indexer):
    cve_id = cve_id.strip().upper()
    if len(cve_id) > 40 or not cve_id.isascii() or not CVE_PATTERN.fullmatch(cve_id):
        raise ValueError("Usá el formato CVE-AAAA-NNNN, con al menos cuatro dígitos finales.")
    catalog, findings, agents = await asyncio.gather(
        get_catalogs(cve_id), asyncio.wait_for(indexer.get_current_vulnerability_findings(cve_id=cve_id), 32),
        asyncio.wait_for(wazuh.get_agents(), 20), return_exceptions=True)
    warnings = []
    if isinstance(catalog, Exception):
        catalog = {"sources": [], "rules": [], "products": [], "advisories": []}
        warnings.append("No se pudieron interpretar las fuentes públicas.")
    catalog = dict(catalog)
    rules = catalog.pop("rules")
    if any(s["status"] == "rejected" and s["name"] in ("NVD", "Wazuh CTI") for s in catalog["sources"]):
        rules = []
        warnings.append("Registro rechazado o retirado. Se suspendió la comparación automática.")
    index_available = isinstance(findings, list)
    agents_available = isinstance(agents, list)
    if not index_available:
        warnings.append("Indexer no disponible. La detección local queda sin confirmar.")
    if not agents_available:
        warnings.append("No se pudo obtener el listado de equipos. Solo se muestran los hallazgos recuperados.")
    by_agent = defaultdict(list)
    for f in findings if index_available else []:
        if str(f.get("cve_id")).upper() == cve_id and str(f.get("status") or "").lower() in ("", "active"):
            by_agent[f.get("agent_id") or ""].append(f)
    roster = {a["id"]: a for a in agents if a.get("id")} if agents_available else {}
    if agents_available and len(roster) != len(agents):
        agents_available = False
        warnings.append("Listado de equipos incompleto o con identificadores repetidos.")
    if not catalog.get("description") and by_agent:
        local = next(iter(by_agent.values()))[0]
        catalog["description"] = local.get("description")
        catalog["severity"] = catalog.get("severity") or local.get("severity_reported")
        catalog["score"] = catalog.get("score") or local.get("cvss_score") or None
    for key, group in by_agent.items():
        if key not in roster:
            roster[key] = {"id": key, "name": group[0].get("agent_name")}
            warnings.append("Hay detecciones sin un agente registrado que permita actualizar el inventario.")
    contact_max = get_settings().wazuh_agent_contact_max_age_seconds
    rows = {}
    queue = iter(roster.items())

    def assess(agent, inventory):
        return assess_agent(agent, inventory, by_agent.get(agent["id"], []), rules,
                            index_available=index_available, contact_max_age=contact_max)

    async def worker():
        for key, agent in queue:
            try:
                snapshot = await wazuh.get_agent_packages(key) if key and agent.get("status") else {}
                rows[key] = await asyncio.to_thread(assess, agent, snapshot)
            except Exception as exc:
                logger.warning("cve_inventory_unavailable", agent=key, error=type(exc).__name__)
                rows[key] = assess(agent, {})

    try:
        await asyncio.wait_for(asyncio.gather(*(worker() for _ in range(4))), 45)
    except TimeoutError:
        warnings.append("Se alcanzó el tiempo de consulta. Los equipos pendientes quedan sin verificar.")
        for key in roster.keys() - rows.keys():
            rows[key] = assess(roster[key], {})
    ordered = sorted(rows.values(), key=lambda r: (STATES.index(r["status"]), r["name"].lower()))
    counts = {state: sum(row["status"] == state for row in ordered) for state in STATES}
    return {**catalog, "cve_id": cve_id, "checked_at": datetime.now(timezone.utc).isoformat(),
            "index_available": index_available, "agents_available": agents_available,
            "counts": counts, "agents": ordered, "warnings": list(dict.fromkeys(warnings))}

