"""
DigestService — orchestrates the Daily Security Digest generation.

Pipeline (called by router on POST /api/digest/generate):
  1. Calculate period boundaries (08:00 AM UTC-3 today vs yesterday)
  2. Fetch metrics for both periods in parallel (asyncio.gather)
  3. Compute deltas and classify agents by category
  4. Score risk with deterministic heuristics (no AI required)
  5. Join current Wazuh CVE findings to CISA KEV by exact CVE ID
  6. Freeze priorities and optionally request a brief executive summary
  7. Persist to SQLite and return DigestResponse

Design decisions:
  - Not a singleton: each generation is a fresh call.
  - Mock guard: when MOCK_ALL or MOCK_WAZUH active, returns rich static data.
  - Fully async: all I/O via asyncio.gather where independent.
  - Graceful degradation: every section is try/except — partial data > no data.
"""

from __future__ import annotations

import asyncio
import json
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

import structlog

from config import get_settings
from services.daily_summary import build_summary, read_cases
from services.package_inventory import scan_time
from services.cve_usage import classify_cve_usage, get_usage_contexts

logger = structlog.get_logger(__name__)

# ── UTC-3 timezone (Argentina / ART) ──────────────────────────────────────────
ART = timezone(timedelta(hours=-3))


def _stored_utc_iso(value: datetime | None) -> str:
    """SQLite drops tzinfo from DateTime values; persisted Digest times are UTC."""
    if value is None:
        return ""
    return (value if value.tzinfo else value.replace(tzinfo=timezone.utc)).isoformat()

# ── Agent category pattern matching ───────────────────────────────────────────
# Patterns are checked in order; first match wins.
# Keys = AgentCategory value strings, values = list of name prefixes (lowercase).
CATEGORY_PATTERNS: dict[str, list[str]] = {
    "proxy":    ["proxy-", "nginx-", "haproxy-", "caddy-", "lb-", "reverse-"],
    "mail":     ["mail-", "postfix-", "smtp-", "mx-", "dovecot-", "exim-"],
    "notebook": ["nb-", "notebook-", "laptop-", "lt-", "ws-", "workstation-"],
    # "server" is the default catch-all — no prefixes needed
}

# ── Mock data ─────────────────────────────────────────────────────────────────
_MOCK_DIGEST: dict[str, Any] = {
    "date": "2026-11-02",
    "risk_level": "orange",
    "risk_score": 62,
    "risk_reasoning": (
        "Incremento del 95% en alertas respecto a ayer (45 vs 23). "
        "3 alertas críticas nuevas. 1 CVE high sin patch. "
        "Agente backup-01 sin syscheck hace 74h."
    ),
    "delta": {
        "period_start": "2026-11-01T11:00:00+00:00",
        "period_end":   "2026-11-02T11:00:00+00:00",
        "yesterday_start": "2026-10-31T11:00:00+00:00",
        "yesterday_end":   "2026-11-01T11:00:00+00:00",
        "alerts_today":    45,
        "alerts_yesterday": 23,
        "alerts_delta":    22,
        "alerts_delta_percent": 95.65,
        "critical_today":    3,
        "critical_yesterday": 1,
        "critical_delta":    2,
        "new_cves_today": [
            {
                "cve_id": "CVE-2026-29421", "severity": "high",
                "package_name": "libssl3", "agent_name": "web-01",
                "cvss_score": 7.8,
            }
        ],
        "resolved_cves": [],
        "total_cves_today":    127,
        "total_cves_yesterday": 126,
        "agents_active":    5,
        "agents_disconnected": 0,
        "transient_incidents": [
            {
                "agent_id":        "003",
                "agent_name":      "proxy-01",
                "event_type":      "disconnect_reconnect",
                "disconnected_at": "2026-11-02T05:15:00+00:00",
                "reconnected_at":  "2026-11-02T05:18:33+00:00",
                "duration_seconds": 213,
            }
        ],
        "new_techniques_today": ["T1110"],
        "top_tactic": "Credential Access",
        "agents_scan_status": [
            {
                "agent_id": "004", "agent_name": "backup-01",
                "last_syscheck": "2026-10-30T06:00:00+00:00",
                "last_rootcheck": "2026-10-30T06:05:00+00:00",
                "syscheck_hours_ago": 74.0,
                "rootcheck_hours_ago": 74.1,
                "is_stale": True,
            },
        ],
    },
    "agents_by_category": {
        "proxy": [
            {
                "agent_id": "003", "agent_name": "proxy-01", "status": "active",
                "category": "proxy", "category_source": "pattern",
                "alerts_today": 18, "alerts_yesterday": 8, "alerts_delta": 10,
                "new_cves": 0, "new_packages": 2,
                "port_changes": [], "last_syscheck": "2026-11-02T03:00:00+00:00",
                "last_rootcheck": "2026-11-02T03:05:00+00:00",
            }
        ],
        "server": [
            {
                "agent_id": "004", "agent_name": "backup-01", "status": "active",
                "category": "server", "category_source": "pattern",
                "alerts_today": 5, "alerts_yesterday": 4, "alerts_delta": 1,
                "new_cves": 1, "new_packages": 0,
                "port_changes": [], "last_syscheck": "2026-10-30T06:00:00+00:00",
                "last_rootcheck": "2026-10-30T06:05:00+00:00",
            }
        ],
    },
    "cisa_kev_matches": [],
    "cisa_kev_possible_matches": [],
    "cisa_kev_status": "simulated",
    "cisa_kev_total_checked": 1198,
    "cisa_kev_last_updated": "2026-11-02T00:00:00+00:00",
    "ai_summary": (
        "## 🟠 Resumen de Seguridad — 2 de noviembre de 2026\n\n"
        "**Nivel de riesgo: NARANJA** — Se detectó un incremento significativo "
        "del 95% en alertas respecto al período anterior, con 3 alertas críticas "
        "nuevas que requieren atención.\n\n"
        "### Hallazgos principales\n\n"
        "1. **Pico de fuerza bruta SSH** — 12 detecciones T1110 entre 01:00 y 04:00 AM "
        "apuntando a `web-01`. Reglas 5710 y 5503 activas.\n"
        "2. **Nueva CVE high en libssl3** — CVE-2026-29421 afecta `web-01` y `db-01`. "
        "No está en CISA KEV pero se recomienda parchear.\n"
        "3. **FIM desactualizado** — `backup-01` lleva 74h sin syscheck. "
        "Verificar el módulo FIM.\n\n"
        "### Acciones recomendadas\n\n"
        "1. 🔴 Revisar logs SSH de `web-01` y habilitar fail2ban\n"
        "2. 🟠 Actualizar `libssl3` en `web-01` y `db-01`\n"
        "3. 🟡 Investigar por qué `backup-01` no ejecuta syscheck\n"
        "4. 🟡 Revisar la desconexión transitoria de `proxy-01` (3min a las 02:15)\n"
        "5. 🟡 CISA KEV no verificado en modo simulación\n\n"
        "*⚠️ Modo simulación — activar GROQ_API_KEY para análisis real.*"
    ),
    "ai_model_used": "mock",
    "ai_is_mock": True,
    "ai_payload_sent": {
        "period": "2026-11-01 08:00 → 2026-11-02 08:00 (UTC-3)",
        "risk_score": 62, "risk_level": "orange",
        "alerts": {"today": 45, "yesterday": 23, "delta": "+22", "delta_percent": "+95.6%"},
        "critical_alerts": {"today": 3, "yesterday": 1},
        "new_cves": [{"cve": "CVE-2026-29421", "severity": "high",
                      "package": "libssl3", "agents": ["web-01"]}],
        "transient_incidents": [{"agent": "proxy-01",
                                  "event": "disconnected 02:15, reconnected 02:18"}],
        "cisa_kev": {"matches": 0, "total_checked": 1198, "status": "simulated"},
        "scan_freshness": {"stale_agents": [{"agent": "backup-01", "hours_ago": 74}]},
        "top_mitre": "T1110 - Brute Force (12 hits)",
    },
    "ai_generated_at": "2026-11-02T08:00:05+00:00",
    "detector_healthy": True,
    "detector_last_scan": "2026-11-02T07:58:00+00:00",
    "generated_at": "2026-11-02T11:00:05+00:00",
    "generation_method": "manual",
}


# ── Helpers ───────────────────────────────────────────────────────────────────

def _get_period_boundaries() -> tuple[datetime, datetime, datetime, datetime]:
    """
    Return the four boundary datetimes for the two 24h comparison windows.
    All datetimes are UTC-aware.

    Windows:
      TODAY:     [today_start, today_end)    = 08:00 AM yesterday → 08:00 AM today (ART)
      YESTERDAY: [yest_start,  yest_end)     = 08:00 AM 2 days ago → 08:00 AM yesterday (ART)
    """
    now_art    = datetime.now(ART)
    cutoff_art = now_art.replace(hour=8, minute=0, second=0, microsecond=0)
    if now_art < cutoff_art:
        # Before today's 08:00 → today's window hasn't started yet → shift back 1 day
        cutoff_art -= timedelta(days=1)

    today_end   = cutoff_art.astimezone(timezone.utc)
    today_start = today_end - timedelta(hours=24)
    yest_end    = today_start
    yest_start  = yest_end - timedelta(hours=24)

    return today_start, today_end, yest_start, yest_end


def _classify_agent(agent_name: str, overrides: dict[str, str]) -> tuple[str, str]:
    """
    Classify an agent into a category.
    Returns (category_str, source) where source is "manual_override" or "pattern".
    Overrides dict: {agent_id: category_str}
    """
    name_lower = agent_name.lower()
    for cat, prefixes in CATEGORY_PATTERNS.items():
        if any(name_lower.startswith(p) for p in prefixes):
            return cat, "pattern"
    return "server", "pattern"


def _pct_change(today: int | float, yesterday: int | float) -> float:
    """Safe percentage change. Returns 0.0 if yesterday == 0."""
    if yesterday == 0:
        return 0.0
    return round(((today - yesterday) / yesterday) * 100, 2)


def _summarize_alert_types(today: list[dict], yesterday: list[dict]) -> list[dict]:
    """Compare rule types per agent; individual alerts are separate events."""
    grouped: dict[str, dict] = {}
    for alerts, period in ((today, "today_count"), (yesterday, "yesterday_count")):
        for alert in alerts:
            rule = alert.get("rule") or {}
            rule_id = str(rule.get("id") or alert.get("rule_id") or "").strip()
            description = str(rule.get("description") or alert.get("rule_description") or "Alerta sin descripción").strip()
            key = rule_id or f"description:{description.lower()}"
            try:
                level = int(rule.get("level") or alert.get("rule_level") or 0)
            except (TypeError, ValueError):
                level = 0
            item = grouped.setdefault(key, {
                "rule_id": rule_id,
                "description": description,
                "level": level,
                "today_count": 0,
                "yesterday_count": 0,
                "last_seen_today": None,
                "last_seen_yesterday": None,
                "source_ips": [],
            })
            item[period] += 1
            item["level"] = max(item["level"], level)
            stamp = str(alert.get("timestamp") or "")
            stamp_key = "last_seen_today" if period == "today_count" else "last_seen_yesterday"
            if stamp and (not item[stamp_key] or stamp > item[stamp_key]):
                item[stamp_key] = stamp
            source_ip = str(alert.get("src_ip") or "").strip()
            if source_ip and source_ip not in item["source_ips"] and len(item["source_ips"]) < 3:
                item["source_ips"].append(source_ip)
            if item["description"] == "Alerta sin descripción" and description != item["description"]:
                item["description"] = description
    return sorted(grouped.values(), key=lambda item: (-item["level"], -item["today_count"], item["rule_id"]))


def _calculate_risk_score(
    delta: dict[str, Any],
    cisa_matches: list[dict],
    agents_scan_status: list[dict],
) -> tuple[int, str, str]:
    """
    Compute risk score 0–100, map to semaphore level, and generate reasoning.

    Returns (score, level, reasoning).
    """
    score = 0
    reasons: list[str] = []

    # CISA KEV — highest weight
    kev_count = len(cisa_matches)
    if kev_count:
        score += min(kev_count * 30, 60)
        reasons.append(f"⚠️ {kev_count} CVE de CISA KEV en el inventario Wazuh")

    # Critical alerts
    crit = delta.get("critical_today", 0)
    crit_delta = delta.get("critical_delta", 0)
    if crit_delta > 0:
        score += min(crit_delta * 8, 32)
        reasons.append(f"{crit_delta} alerta{'s' if crit_delta != 1 else ''} crítica{'s' if crit_delta != 1 else ''} más que ayer (total: {crit})")

    # Alert volume delta
    pct = delta.get("alerts_delta_percent", 0.0)
    if pct > 100:
        score += 15
        reasons.append(f"Volumen de alertas +{pct:.0f}% vs ayer")
    elif pct > 50:
        score += 8
        reasons.append(f"Volumen de alertas +{pct:.0f}% vs ayer")
    elif pct > 30:
        score += 4
        reasons.append(f"Volumen de alertas +{pct:.0f}% vs ayer")

    # First detections in the latest window, distinct per agent and CVE.
    new_cves: list[dict] = delta.get("new_cves_today", [])
    for cve in new_cves:
        sev = (cve.get("severity") or "low").lower()
        if sev == "critical":
            score += 6
        elif sev == "high":
            score += 3
    if new_cves:
        reasons.append(f"{len(new_cves)} detección{'es' if len(new_cves) != 1 else ''} de CVE vigente{'s' if len(new_cves) != 1 else ''} en la ventana")

    # Transient incidents
    incidents: list[dict] = delta.get("transient_incidents", [])
    for inc in incidents:
        if inc.get("event_type") == "disconnect_no_recovery":
            score += 20
            reasons.append(f"Agente {inc.get('agent_name', '?')} desconectado sin recuperación")
        else:
            score += 5
            dur = inc.get("duration_seconds")
            dur_str = f" ({dur}s)" if dur else ""
            reasons.append(f"Incidente transitorio en {inc.get('agent_name', '?')}{dur_str} — resuelto")

    # Scan freshness
    stale = [s for s in agents_scan_status if s.get("is_stale")]
    if stale:
        score += len(stale) * 4
        names = ", ".join(s.get("agent_name", "?") for s in stale)
        reasons.append(f"Escaneo FIM desactualizado en: {names}")

    score = min(score, 100)

    if score >= 75:
        level = "red"
    elif score >= 50:
        level = "orange"
    elif score >= 25:
        level = "yellow"
    else:
        level = "green"

    if not reasons:
        reasons = ["Sin anomalías detectadas en el período analizado"]

    reasoning = " | ".join(reasons)
    return score, level, reasoning


# ── DigestService ─────────────────────────────────────────────────────────────

class DigestService:
    """
    Orchestrates the Daily Security Digest generation.
    Not a singleton — one instance per generation call.
    """

    def __init__(self) -> None:
        self._settings = get_settings()

    # ── Mock guard ────────────────────────────────────────────────────────────

    def _is_mock(self) -> bool:
        """True when Wazuh is mocked (full MOCK_ALL or MOCK_WAZUH)."""
        # Check the environment variables directly since Settings doesn't expose
        # should_mock_wazuh as a property in the current codebase version.
        import os
        mock_all   = os.getenv("MOCK_ALL", "").lower() in ("1", "true", "yes")
        mock_wazuh = os.getenv("MOCK_WAZUH", "").lower() in ("1", "true", "yes")
        return mock_all or mock_wazuh

    # ── Public API ────────────────────────────────────────────────────────────

    async def get_latest_from_db(self, db) -> dict | None:
        """Read the most recent digest from SQLite. Returns None if no digest yet."""
        from sqlalchemy import select
        from models.daily_digest import DailyDigest
        result = await db.execute(
            select(DailyDigest).order_by(DailyDigest.generated_at.desc()).limit(1)
        )
        row = result.scalar_one_or_none()
        if row is None:
            return None
        return self._row_to_dict(row)

    async def get_by_date_from_db(self, date_str: str, db) -> dict | None:
        """Read a specific day's digest from SQLite."""
        from sqlalchemy import select
        from models.daily_digest import DailyDigest
        result = await db.execute(
            select(DailyDigest).where(DailyDigest.date == date_str)
        )
        row = result.scalar_one_or_none()
        if row is None:
            return None
        return self._row_to_dict(row)

    async def get_history_from_db(self, limit: int = 30, db = None) -> list[dict]:
        """Read the N most recent digest summaries from SQLite."""
        from sqlalchemy import select
        from models.daily_digest import DailyDigest
        result = await db.execute(
            select(DailyDigest).order_by(DailyDigest.generated_at.desc()).limit(limit)
        )
        rows = result.scalars().all()
        history = []
        for row in rows:
            delta = json.loads(row.delta_json or "{}")
            cisa  = json.loads(row.cisa_json or "[]")
            is_current = isinstance(cisa, dict) and cisa.get("method") == "wazuh_current_inventory_v3"
            confirmed = cisa.get("matches", []) if is_current else []
            risk_score, risk_level, _ = (
                (row.risk_score, row.risk_level, row.risk_reasoning)
                if is_current else _calculate_risk_score(
                    delta, [], delta.get("agents_scan_status", [])
                )
            )
            history.append({
                "id":               row.id,
                "date":             row.date,
                "risk_level":       risk_level,
                "risk_score":       risk_score,
                "alerts_today":     delta.get("alerts_today", 0),
                "critical_today":   delta.get("critical_today", 0),
                "new_cves":         delta.get("total_cves_today", len(delta.get("new_cves_today", []))),
                "alerts_available": delta.get("alerts_available"),
                "incomplete": any(delta.get(k) is False for k in (
                    "alerts_available", "agents_available", "current_cves_available")) or
                    (is_current and cisa.get("status") != "verified"),
                "cisa_matches":     len(confirmed),
                "ai_is_mock":       row.ai_is_mock,
                "generated_at":     _stored_utc_iso(row.generated_at),
                "generation_method": row.generation_method,
            })
        return history

    async def get_agent_overrides(self, db) -> dict[str, str]:
        """Return dict {agent_id: category} of all manual overrides."""
        from sqlalchemy import select
        from models.agent_category_override import AgentCategoryOverride
        result = await db.execute(select(AgentCategoryOverride))
        rows = result.scalars().all()
        return {r.agent_id: r.category for r in rows}

    async def set_agent_override(self, agent_id: str, agent_name: str, category: str, db) -> None:
        """Upsert a manual category override for an agent."""
        from sqlalchemy import select
        from models.agent_category_override import AgentCategoryOverride
        result = await db.execute(
            select(AgentCategoryOverride).where(AgentCategoryOverride.agent_id == agent_id)
        )
        row = result.scalar_one_or_none()
        if row:
            row.category   = category
            row.agent_name = agent_name
        else:
            db.add(AgentCategoryOverride(
                agent_id=agent_id, agent_name=agent_name, category=category
            ))
        await db.commit()

    async def generate(self, method: str = "manual", db = None, force: bool = False, include_ai: bool = False) -> dict:
        """
        Full digest generation pipeline.
        Returns a dict matching DigestResponse shape.
        """
        if self._is_mock():
            logger.info("digest_service_mock_mode")
            from copy import deepcopy
            mock = deepcopy(_MOCK_DIGEST)
            mock["delta"]["summary"] = build_summary(
                mock["delta"], mock["agents_by_category"], None, mock["cisa_kev_matches"], {}, [],
                datetime.fromisoformat(mock["generated_at"]))
            mock["delta"]["summary"]["warnings"].insert(0, "Datos de demostración.")
            mock["generation_method"] = method
            return mock

        today_start, today_end, yest_start, yest_end = _get_period_boundaries()
        date_str = today_end.astimezone(ART).strftime("%Y-%m-%d")

        # Check if today's digest already exists (and force=False)
        if db and not force:
            existing = await self.get_by_date_from_db(date_str, db)
            if existing:
                logger.info("digest_already_exists", date=date_str)
                return existing

        logger.info(
            "digest_generation_started",
            date=date_str, method=method,
            today_start=today_start.isoformat(),
            today_end=today_end.isoformat(),
        )

        # ── 1. Fetch metrics in parallel ──────────────────────────────────────
        overrides = await self.get_agent_overrides(db) if db else {}

        results = await asyncio.gather(
            self._fetch_alerts_both_periods(today_start, today_end, yest_start, yest_end),
            self._fetch_cves_both_periods(today_start, today_end, yest_start, yest_end),
            self._fetch_agents_and_scans(),
            self._fetch_transient_incidents(today_start, today_end),
            self._check_detector_health(),
            return_exceptions=True,
        )

        alerts_data, cves_data, agents_data, incidents, detector = results
        alerts_available = not isinstance(alerts_data, Exception)
        agents_available = not isinstance(agents_data, Exception)
        incidents_available = not isinstance(incidents, Exception)
        gaps = []
        if not alerts_available:
            gaps.append("No se pudieron comparar las dos ventanas de alertas.")
        if not agents_available:
            gaps.append("No se pudo leer el listado de agentes de Wazuh.")
        if not incidents_available:
            gaps.append("No se pudo completar la ventana de desconexiones y reconexiones.")

        # Unpack with graceful fallback on exceptions
        if isinstance(alerts_data, Exception):
            logger.warning("digest_alerts_failed", error=str(alerts_data))
            alerts_data = {"today": [], "yesterday": []}
        if isinstance(cves_data, Exception):
            logger.warning("digest_cves_failed", error=str(cves_data))
            cves_data = {"today": [], "yesterday": [], "current": None, "checked_at": None}
        if isinstance(agents_data, Exception):
            logger.warning("digest_agents_failed", error=str(agents_data))
            agents_data = {"agents": [], "scan_status": []}
        if isinstance(incidents, Exception):
            logger.warning("digest_incidents_failed", error=str(incidents))
            incidents = []
        if isinstance(detector, Exception):
            detector = {"healthy": False, "last_scan": None}

        # ── 2. Calculate delta ────────────────────────────────────────────────
        alerts_today     = alerts_data.get("today", [])
        alerts_yesterday = alerts_data.get("yesterday", [])
        cves_today       = cves_data.get("today", [])
        cves_yesterday   = cves_data.get("yesterday", [])

        mitre_data = self._mitre_delta(alerts_today, alerts_yesterday)
        a_count = alerts_data.get("total", len(alerts_today))
        a_yest = alerts_data.get("prior_total", len(alerts_yesterday))
        crit_today = alerts_data.get("critical", 0)
        crit_yest = alerts_data.get("prior_critical", 0)
        if alerts_data.get("sampled"):
            gaps.append("Los totales incluyen todas las alertas. El detalle por equipo y MITRE usa hasta 500 alertas de mayor nivel por período.")
        if not detector.get("healthy"):
            gaps.append("No se pudo confirmar el funcionamiento del detector de vulnerabilidades.")

        # Detection dates are first-observed timestamps, not current state
        # transitions. Never infer remediation from absence in a later window.
        def unique_detections(items: list[dict]) -> list[dict]:
            seen: set[tuple[str, str]] = set()
            distinct: list[dict] = []
            for item in items:
                key = (str(item.get("agent_id") or ""), str(item.get("cve_id") or ""))
                if not all(key) or key in seen:
                    continue
                seen.add(key)
                distinct.append(item)
            return distinct

        new_cves = unique_detections(cves_today)
        current_findings = cves_data.get("current")
        cves_available = current_findings is not None
        checked_at = cves_data.get("checked_at")

        agents          = agents_data.get("agents", [])
        scan_status     = agents_data.get("scan_status", [])
        agents_active   = sum(1 for a in agents if (a.get("status") or "").lower() == "active")
        agents_disc     = sum(1 for a in agents if (a.get("status") or "").lower() == "disconnected")

        techniques_today = mitre_data.get("today", set())
        techniques_yest  = mitre_data.get("yesterday", set())
        new_techniques   = list(techniques_today - techniques_yest)

        delta: dict[str, Any] = {
            "coverage_gaps": gaps,
            "agents_available": agents_available,
            "alerts_available": alerts_available,
            "alerts_sampled": bool(alerts_data.get("sampled")),
            "incidents_available": incidents_available,
            "period_start":         today_start.isoformat(),
            "period_end":           today_end.isoformat(),
            "yesterday_start":      yest_start.isoformat(),
            "yesterday_end":        yest_end.isoformat(),
            "alerts_today":         a_count,
            "alerts_yesterday":     a_yest,
            "alerts_delta":         a_count - a_yest,
            "alerts_delta_percent": _pct_change(a_count, a_yest),
            "critical_today":       crit_today,
            "critical_yesterday":   crit_yest,
            "critical_delta":       crit_today - crit_yest,
            "new_cves_today":       new_cves[:20],   # cap to avoid huge payloads
            "resolved_cves":        [],
            "total_cves_today":     len(new_cves),
            "total_cves_yesterday": len(unique_detections(cves_yesterday)),
            "cves_period_available": cves_available,
            "current_cves_available": cves_available,
            "current_cves_checked_at": checked_at,
            "current_cves_total": len({(c.get("agent_id"), c.get("cve_id")) for c in (current_findings or [])
                                       if c.get("agent_id") and c.get("cve_id")}),
            "agents_active":        agents_active,
            "agents_disconnected":  agents_disc,
            "transient_incidents":  incidents if not isinstance(incidents, Exception) else [],
            "new_techniques_today": new_techniques,
            "top_tactic":          mitre_data.get("top_tactic"),
            "agents_scan_status":   scan_status,
        }

        # ── 3. CISA KEV cross-reference ───────────────────────────────────────
        cisa_matches: list[dict] = []
        cisa_possible: list[dict] = []
        cisa_status = "catalog_unavailable"
        cisa_total   = 0
        cisa_updated: str | None = None
        try:
            from services.cisa_kev_service import get_cisa_kev_service
            kev = get_cisa_kev_service()
            await kev.refresh()
            if kev.is_loaded():
                cisa_total   = kev.catalog_size()
                cisa_updated = kev.last_updated()
                try:
                    if current_findings is None:
                        raise RuntimeError("Inventario de vulnerabilidades no disponible")
                    cisa_matches = kev.match_confirmed_vulnerabilities(current_findings)
                    cisa_status = "verified"
                except Exception as e:
                    cisa_status = "vulnerability_data_unavailable"
                    logger.warning("digest_cisa_wazuh_findings_failed", error=str(e))

                # Name-only package matches do not establish a vulnerable CVE.
                # Keep them out of the Digest and its risk analysis.
        except Exception as e:
            logger.warning("digest_cisa_kev_failed", error=str(e))

        if not cves_available:
            gaps.append("El inventario de CVE no está disponible.")
        if cisa_status != "verified":
            gaps.append("No se pudo comprobar la explotación conocida en CISA KEV.")
        elif not scan_time(cisa_updated) or datetime.now(timezone.utc) - scan_time(cisa_updated) > timedelta(hours=24):
            gaps.append("El catálogo CISA KEV tiene más de 24 h o no tiene fecha verificable.")
        if agents_available and not agents:
            gaps.append("Wazuh no devolvió equipos para evaluar.")
        if any(not s.get("last_syscheck") or not s.get("last_rootcheck") for s in scan_status) or len(scan_status) < len(agents):
            gaps.append("Faltan fechas de escaneo de integridad o Rootcheck.")
        agent_ids = {a.get("id") for a in agents}
        if any(f.get("agent_id") not in agent_ids for f in (current_findings or [])):
            gaps.append("Hay detecciones que no se pudieron asociar a un equipo del listado.")

        # ── 4. Risk score ─────────────────────────────────────────────────────
        risk_score, risk_level, risk_reasoning = _calculate_risk_score(
            delta, cisa_matches, scan_status
        )
        if cisa_status != "verified":
            risk_reasoning += " | CISA KEV sin verificar (catálogo o Wazuh no disponible)"
        if not cves_available:
            risk_reasoning += " | Inventario CVE no disponible; no interpretar 0 como ausencia"

        # ── 5. Classify agents by category ────────────────────────────────────
        previous_date = (today_end.astimezone(ART).date() - timedelta(days=1)).isoformat()
        previous = await self.get_by_date_from_db(previous_date, db) if db else None
        previous_delta = (previous or {}).get("delta", {})
        delta["previous_cves_total"] = (
            previous_delta.get("current_cves_total")
            if previous_delta.get("current_cves_available") else None
        )
        previous_agents = [a for group in (previous or {}).get("agents_by_category", {}).values() for a in group]
        agents_by_category = await self._classify_agents(
            agents, alerts_today, alerts_yesterday, cves_today, overrides, scan_status,
            current_findings, checked_at, previous_agents,
        )

        cases = await read_cases(db) if db is not None else {}
        # A missing roster must not discard known detections or imply current contact.
        unmatched = {}
        for item in current_findings or []:
            aid = item.get("agent_id")
            if not aid or aid in agent_ids or not item.get("cve_id"):
                continue
            agent = unmatched.setdefault(aid, {"agent_id": aid, "agent_name": item.get("agent_name"),
                                               "current_cve_details": []})
            agent["current_cve_details"].append({"cve_id": item["cve_id"], "package": item.get("package_name"),
                                                 "severity": item.get("severity"), "detected_at": item.get("detected_at")})
        summary = build_summary(delta, {**agents_by_category, "unmatched": list(unmatched.values())},
                                previous, cisa_matches, cases, alerts_today)
        delta["summary"] = summary

        # Manual opt-in only. Do not send raw alerts, agent identifiers or the case history.
        ai_summary, ai_model, ai_is_mock, ai_generated_at, ai_payload = None, None, True, None, None
        delta["ai_requested"] = include_ai and method == "manual"
        if delta["ai_requested"] and self._settings.groq_api_key:
            ai_payload = {
                "period_start": delta["period_start"], "period_end": delta["period_end"],
                "alerts": a_count if alerts_available else None,
                "critical": crit_today if alerts_available else None,
                "inventory_at": checked_at, "cves_by_agent": delta["current_cves_total"] if cves_available else None,
                "kev": len(cisa_matches) if cisa_status == "verified" else None,
                "changes": {key: group["count"] for key, group in summary["groups"].items()},
                "priorities": [{key: action[key] for key in ("kind", "severity", "kev", "cve_id")}
                               for action in summary["actions"]],
                "coverage": summary["warnings"],
            }
            try:
                from services.groq_service import GroqService
                text, ai_model, ai_is_mock = await asyncio.wait_for(GroqService().analyze_digest(ai_payload), 60)
                if text and not ai_is_mock:
                    ai_summary = " ".join(text.split()[:90])
                    ai_generated_at = datetime.now(timezone.utc).isoformat()
            except Exception as exc:
                logger.warning("digest_groq_failed", error=type(exc).__name__)

        # ── 8. Persist to SQLite ──────────────────────────────────────────────
        digest_id = 0
        generated_at = datetime.now(timezone.utc)
        if db:
            digest_id = await self._persist(
                generated_at=generated_at,
                db=db,
                date_str=date_str,
                risk_level=risk_level,
                risk_score=risk_score,
                risk_reasoning=risk_reasoning,
                delta=delta,
                agents_by_category=agents_by_category,
                cisa_matches=cisa_matches,
                cisa_possible=cisa_possible,
                cisa_status=cisa_status,
                cisa_total=cisa_total,
                cisa_updated=cisa_updated,
                ai_summary=ai_summary,
                ai_model=ai_model,
                ai_is_mock=ai_is_mock,
                ai_payload=ai_payload,
                ai_generated_at=ai_generated_at,
                detector=detector,
                method=method,
            )

        return {
            "id":                    digest_id,
            "date":                  date_str,
            "risk_level":            risk_level,
            "risk_score":            risk_score,
            "risk_reasoning":        risk_reasoning,
            "delta":                 delta,
            "agents_by_category":    agents_by_category,
            "cisa_kev_matches":      cisa_matches,
            "cisa_kev_possible_matches": cisa_possible,
            "cisa_kev_status":       cisa_status,
            "cisa_kev_total_checked": cisa_total,
            "cisa_kev_last_updated": cisa_updated,
            "ai_summary":            ai_summary,
            "ai_model_used":         ai_model,
            "ai_is_mock":            ai_is_mock,
            "ai_payload_sent":       ai_payload,
            "ai_generated_at":       ai_generated_at,
            "detector_healthy":      detector.get("healthy", True),
            "detector_last_scan":    detector.get("last_scan"),
            "generated_at":          generated_at.isoformat(),
            "generation_method":     method,
        }

    # ── Private helpers ───────────────────────────────────────────────────────

    async def _fetch_alerts_both_periods(
        self,
        today_start: datetime, today_end: datetime,
        yest_start: datetime,  yest_end: datetime,
    ) -> dict[str, Any]:
        from services.wazuh_indexer import get_indexer_client
        indexer = get_indexer_client()
        today, yesterday = await asyncio.gather(
            indexer.get_digest_window(today_start.isoformat(), today_end.isoformat()),
            indexer.get_digest_window(yest_start.isoformat(), yest_end.isoformat()),
        )
        return {"today": today["items"], "yesterday": yesterday["items"],
                "total": today["total"], "prior_total": yesterday["total"],
                "critical": today["critical"], "prior_critical": yesterday["critical"],
                "sampled": today["truncated"] or yesterday["truncated"]}

    async def _fetch_cves_both_periods(
        self,
        today_start: datetime, today_end: datetime,
        yest_start: datetime,  yest_end: datetime,
    ) -> dict[str, Any]:
        from services.wazuh_indexer import get_indexer_client
        indexer = get_indexer_client()
        current = await indexer.get_current_vulnerability_findings()

        def detected_in(finding: dict, start: datetime, end: datetime) -> bool:
            raw = str(finding.get("detected_at") or "")
            try:
                when = datetime.fromisoformat(raw.replace("Z", "+00:00"))
                if when.tzinfo is None:
                    when = when.replace(tzinfo=timezone.utc)
                return start <= when < end
            except ValueError:
                return False

        return {
            "today": [item for item in current if detected_in(item, today_start, today_end)],
            "yesterday": [item for item in current if detected_in(item, yest_start, yest_end)],
            "current": current,
            "checked_at": datetime.now(timezone.utc).isoformat(),
        }

    async def _fetch_agents_and_scans(self) -> dict[str, Any]:
        from services.wazuh_service import get_wazuh_service
        wazuh = get_wazuh_service()
        agents = await wazuh.get_agents()
        now_utc = datetime.now(timezone.utc)

        scan_status: list[dict] = []
        scan_tasks = [
            self._get_agent_scan_status(wazuh, a, now_utc) for a in agents
        ]
        scan_results = await asyncio.gather(*scan_tasks, return_exceptions=True)
        for r in scan_results:
            if isinstance(r, dict):
                scan_status.append(r)

        return {"agents": agents, "scan_status": scan_status}

    async def _get_agent_scan_status(
        self, wazuh, agent: dict, now_utc: datetime
    ) -> dict:
        agent_id   = agent.get("id", "")
        agent_name = agent.get("name", "")
        syscheck_scan  = await wazuh.get_syscheck_last_scan(agent_id)
        rootcheck_scan = await wazuh.get_rootcheck_last_scan(agent_id)

        def hours_ago(ts_str: str | None) -> float | None:
            if not ts_str:
                return None
            try:
                ts = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
                return round((now_utc - ts).total_seconds() / 3600, 1)
            except (ValueError, TypeError):
                return None

        sys_ts  = (syscheck_scan  or {}).get("end") or (syscheck_scan  or {}).get("start")
        root_ts = (rootcheck_scan or {}).get("end") or (rootcheck_scan or {}).get("start")
        sys_h   = hours_ago(sys_ts)
        root_h  = hours_ago(root_ts)
        is_stale = (sys_h is not None and sys_h > 48) or (root_h is not None and root_h > 48)

        return {
            "agent_id":           agent_id,
            "agent_name":         agent_name,
            "last_syscheck":      sys_ts,
            "last_rootcheck":     root_ts,
            "syscheck_hours_ago": sys_h,
            "rootcheck_hours_ago": root_h,
            "is_stale":           is_stale,
        }

    async def _fetch_transient_incidents(
        self, today_start: datetime, today_end: datetime
    ) -> list[dict]:
        from services.wazuh_indexer import get_indexer_client
        indexer = get_indexer_client()
        if not indexer.is_configured():
            raise RuntimeError("Indexer no disponible")
        return await indexer.get_transient_incidents(
            today_start.isoformat(), today_end.isoformat()
        )

    @staticmethod
    def _mitre_delta(today_alerts, yest_alerts):
        def extract_techniques(alerts: list[dict]) -> set[str]:
            techs: set[str] = set()
            for a in alerts:
                rule  = a.get("rule", {}) or {}
                mitre = rule.get("mitre", {}) or {}
                for t in (mitre.get("id") or []):
                    if t:
                        techs.add(t)
            return techs

        today_techs = extract_techniques(today_alerts)
        yest_techs  = extract_techniques(yest_alerts)

        # Top tactic from today
        from collections import Counter
        tactic_counter: Counter[str] = Counter()
        for a in today_alerts:
            rule  = a.get("rule", {}) or {}
            mitre = rule.get("mitre", {}) or {}
            for tac in (mitre.get("tactic") or []):
                if tac:
                    tactic_counter[tac] += 1
        top_tactic = tactic_counter.most_common(1)[0][0] if tactic_counter else None

        return {"today": today_techs, "yesterday": yest_techs, "top_tactic": top_tactic}

    async def _check_detector_health(self) -> dict[str, Any]:
        from services.wazuh_service import get_wazuh_service
        wazuh = get_wazuh_service()
        try:
            health = await wazuh.get_health()
            services_list = health.get("services", [])
            modulesd_ok = any(
                s.get("service_name") == "wazuh-modulesd" and s.get("status") == "running"
                for s in services_list
            )
        except Exception:
            modulesd_ok = False

        # Infer last scan from Indexer (most recent vulnerability doc)
        last_scan: str | None = None
        try:
            from services.wazuh_indexer import get_indexer_client
            indexer = get_indexer_client()
            if indexer.is_configured():
                hits = await indexer._search(
                    "wazuh-states-vulnerabilities-*",
                    query={"match_all": {}},
                    size=1,
                    sort=[{"vulnerability.detected_at": {"order": "desc"}}],
                )
                if hits:
                    last_scan = hits[0].get("vulnerability", {}).get("detected_at")
        except Exception:
            pass

        return {"healthy": modulesd_ok, "last_scan": last_scan}

    async def _build_agent_packages(self, agents: list[dict]) -> dict[str, list[dict]]:
        from services.wazuh_service import get_wazuh_service
        wazuh = get_wazuh_service()
        result: dict[str, list[dict]] = {}
        tasks = [
            self._get_agent_packages(wazuh, a) for a in agents
            if (a.get("status") or "").lower() == "active"
        ]
        gathered = await asyncio.gather(*tasks, return_exceptions=True)
        for item in gathered:
            if isinstance(item, tuple) and len(item) == 2:
                agent_name, pkgs = item
                result[agent_name] = pkgs
        return result

    async def _get_agent_packages(self, wazuh, agent: dict) -> tuple[str, list[dict]]:
        agent_id   = agent.get("id", "")
        agent_name = agent.get("name", "")
        try:
            sc = await wazuh.get_agent_syscollector(agent_id)
            return agent_name, sc.get("packages", [])
        except Exception:
            return agent_name, []

    async def _classify_agents(
        self,
        agents: list[dict],
        alerts_today: list[dict],
        alerts_yesterday: list[dict],
        cves_today: list[dict],
        overrides: dict[str, str],
        scan_status: list[dict] | None = None,
        current_findings: list[dict] | None = None,
        cves_checked_at: str | None = None,
        previous_agents: list[dict] | None = None,
    ) -> dict[str, list[dict]]:
        from services.wazuh_service import get_wazuh_service
        wazuh = get_wazuh_service()
        usage_contexts = await get_usage_contexts(wazuh, current_findings or [])

        # Pre-index alerts and CVEs per agent
        alerts_by_agent_today: dict[str, list[dict]] = defaultdict(list)
        alerts_by_agent_yest:  dict[str, list[dict]] = defaultdict(list)
        current_by_agent:      dict[str, list[dict]] = defaultdict(list)
        prior_by_agent = {str(a.get("agent_id") or ""): a for a in (previous_agents or [])}
        scans_by_agent:        dict[str, dict] = {}

        if scan_status:
            for s in scan_status:
                aid = s.get("agent_id")
                if aid:
                    scans_by_agent[aid] = s

        for a in alerts_today:
            agent = a.get("agent", {}) or {}
            aid   = agent.get("id") or a.get("agent_id", "")
            if aid:
                alerts_by_agent_today[aid].append(a)
        for a in alerts_yesterday:
            agent = a.get("agent", {}) or {}
            aid   = agent.get("id") or a.get("agent_id", "")
            if aid:
                alerts_by_agent_yest[aid].append(a)
        for finding in current_findings or []:
            aid = str(finding.get("agent_id") or "")
            if aid:
                current_by_agent[aid].append(finding)

        result: dict[str, list] = defaultdict(list)
        for agent in agents:
            agent_id   = agent.get("id", "")
            agent_name = agent.get("name", "")

            # Category: override > pattern
            if agent_id in overrides:
                cat    = overrides[agent_id]
                source = "manual_override"
            else:
                cat, source = _classify_agent(agent_name, overrides)

            agent_alerts_today = alerts_by_agent_today.get(agent_id, [])
            agent_alerts_yest = alerts_by_agent_yest.get(agent_id, [])
            a_today = len(agent_alerts_today)
            a_yest = len(agent_alerts_yest)

            scan_info = scans_by_agent.get(agent_id, {})
            last_sys  = scan_info.get("last_syscheck")
            last_root = scan_info.get("last_rootcheck")
            last_keep = agent.get("last_keep_alive") or agent.get("lastKeepAlive")

            # Ports (best-effort, skip if slow)
            ports: list[dict] = []
            ports_scanned_at: str | None = None
            ports_available = False
            try:
                port_snapshot = await asyncio.wait_for(wazuh.get_agent_ports_snapshot(agent_id), timeout=5.0)
                ports = port_snapshot["ports"]
                ports_scanned_at = port_snapshot.get("scanned_at") or None
                ports_available = not port_snapshot.get("truncated", False)
            except Exception:
                pass

            findings = current_by_agent.get(agent_id, [])
            usage_context = usage_contexts.get(agent_id)
            cve_details = []
            seen_cves: set[tuple[str, str, str]] = set()
            for finding in findings:
                cve_id = str(finding.get("cve_id") or "").upper()
                package = str(finding.get("package_name") or "")
                version = str(finding.get("package_version") or "")
                key = (cve_id, package, version)
                if not cve_id or key in seen_cves:
                    continue
                seen_cves.add(key)
                cve_details.append({
                    "cve_id": cve_id, "severity": finding.get("severity"),
                    "package": package, "version": version,
                    "status": finding.get("status") or None,
                    "detected_at": finding.get("detected_at") or None,
                    "published_at": finding.get("published_at") or None,
                    "description": str(finding.get("description") or finding.get("title") or "")[:260],
                    "scanner_condition": str(finding.get("scanner_condition") or "")[:180],
                    **classify_cve_usage(finding, usage_context),
                })
            current_ids = {item["cve_id"] for item in cve_details}
            prior = prior_by_agent.get(agent_id)
            prior_available = bool(prior and prior.get("current_cves_available"))
            prior_ids = {str(item.get("cve_id") or "") for item in (prior or {}).get("current_cve_details", [])}

            result[cat].append({
                "agent_id":        agent_id,
                "agent_name":      agent_name,
                "status":          agent.get("status", ""),
                "category":        cat,
                "category_source": source,
                "alerts_today":    a_today,
                "alerts_yesterday": a_yest,
                "alerts_delta":    a_today - a_yest,
                "alert_details":   _summarize_alert_types(agent_alerts_today, agent_alerts_yest),
                "new_cves":        len({str(c.get("cve_id")) for c in cves_today
                                         if c.get("agent_id") == agent_id and c.get("cve_id")}),
                "current_cves": len(current_ids),
                "current_cves_available": current_findings is not None,
                "current_cves_checked_at": cves_checked_at,
                "current_cve_details": cve_details,
                "new_since_previous": sorted(current_ids - prior_ids) if prior_available and current_findings is not None else None,
                "no_longer_reported": sorted(prior_ids - current_ids) if prior_available and current_findings is not None else None,
                "new_packages":    0,   # populated by syscollector if needed
                "port_changes":    ports,
                "ports_available": ports_available,
                "ports_scanned_at": ports_scanned_at,
                "last_syscheck":   last_sys,
                "last_rootcheck":  last_root,
                "last_keep_alive": last_keep,
            })

        return dict(result)

    async def _persist(
        self,
        db,
        date_str: str,
        risk_level: str,
        risk_score: int,
        risk_reasoning: str,
        delta: dict,
        agents_by_category: dict,
        cisa_matches: list,
        cisa_possible: list,
        cisa_status: str,
        cisa_total: int,
        cisa_updated: str | None,
        ai_summary: str | None,
        ai_model: str | None,
        ai_is_mock: bool,
        ai_payload: dict | None,
        ai_generated_at: str | None,
        detector: dict,
        method: str,
        generated_at: datetime | None = None,
    ) -> int:
        from sqlalchemy import select
        from models.daily_digest import DailyDigest

        # Upsert: replace if same date exists
        result = await db.execute(
            select(DailyDigest).where(DailyDigest.date == date_str)
        )
        row = result.scalar_one_or_none()

        now_utc = generated_at or datetime.now(timezone.utc)
        data = dict(
            date              = date_str,
            risk_level        = risk_level,
            risk_score        = risk_score,
            risk_reasoning    = risk_reasoning,
            delta_json        = json.dumps(delta, default=str),
            agents_json       = json.dumps(agents_by_category, default=str),
            cisa_json         = json.dumps({
                "method": "wazuh_current_inventory_v3",
                "status": cisa_status,
                "matches": cisa_matches,
                "possible_matches": [],
                "total_checked": cisa_total,
                "last_updated": cisa_updated,
            }, default=str),
            ai_summary        = ai_summary,
            ai_model_used     = ai_model,
            ai_is_mock        = ai_is_mock,
            ai_payload_sent   = json.dumps(ai_payload, default=str) if ai_payload else None,
            ai_generated_at   = ai_generated_at,
            detector_healthy  = detector.get("healthy", True),
            detector_last_scan = detector.get("last_scan"),
            generated_at      = now_utc,
            generation_method = method,
        )
        if row:
            for k, v in data.items():
                setattr(row, k, v)
        else:
            row = DailyDigest(**data)
            db.add(row)

        await db.commit()
        await db.refresh(row)
        return row.id

    @staticmethod
    def _row_to_dict(row) -> dict:
        """Convert a DailyDigest SQLAlchemy row to a plain dict."""
        delta  = json.loads(row.delta_json  or "{}")
        agents = json.loads(row.agents_json or "{}")
        cisa   = json.loads(row.cisa_json   or "[]")
        if isinstance(cisa, dict) and cisa.get("method") == "wazuh_current_inventory_v3":
            cisa_matches = cisa.get("matches", [])
            cisa_possible = []
            cisa_status = cisa.get("status", "vulnerability_data_unavailable")
            cisa_total = cisa.get("total_checked", 0)
            cisa_updated = cisa.get("last_updated")
        else:
            # Historical rows used fuzzy name/vendor matches. Never display
            # those as confirmed findings after the matching rule changes.
            cisa_matches = []
            cisa_possible = []
            cisa_status = "needs_regeneration"
            cisa_total = 0
            cisa_updated = None
        risk_score, risk_level, risk_reasoning = (
            (row.risk_score, row.risk_level, row.risk_reasoning)
            if cisa_status != "needs_regeneration" else _calculate_risk_score(
                delta, [], delta.get("agents_scan_status", [])
            )
        )
        payload = json.loads(row.ai_payload_sent or "null")
        return {
            "id":                    row.id,
            "date":                  row.date,
            "risk_level":            risk_level,
            "risk_score":            risk_score,
            "risk_reasoning":        risk_reasoning,
            "delta":                 delta,
            "agents_by_category":    agents,
            "cisa_kev_matches":      cisa_matches,
            "cisa_kev_possible_matches": cisa_possible,
            "cisa_kev_status":       cisa_status,
            "cisa_kev_total_checked": cisa_total,
            "cisa_kev_last_updated": cisa_updated,
            "ai_summary":            row.ai_summary if cisa_status != "needs_regeneration" else None,
            "ai_model_used":         row.ai_model_used,
            "ai_is_mock":            row.ai_is_mock,
            "ai_payload_sent":       payload if cisa_status != "needs_regeneration" else None,
            "ai_generated_at":       row.ai_generated_at,
            "detector_healthy":      row.detector_healthy,
            "detector_last_scan":    row.detector_last_scan,
            "generated_at":          _stored_utc_iso(row.generated_at),
            "generation_method":     row.generation_method,
        }


# ── Singleton accessor ─────────────────────────────────────────────────────────

_digest_service_instance: DigestService | None = None


def get_digest_service() -> DigestService:
    """Get (or create) the DigestService instance."""
    global _digest_service_instance
    if _digest_service_instance is None:
        _digest_service_instance = DigestService()
    return _digest_service_instance
