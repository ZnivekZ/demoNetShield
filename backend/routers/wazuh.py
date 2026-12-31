"""
Wazuh Router - All endpoints for Wazuh SIEM API interaction.
Prefix: /api/wazuh
"""

from __future__ import annotations

import asyncio
import csv
import io
import json
from datetime import datetime, timezone

import structlog

from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy.ext.asyncio import AsyncSession

from database import get_db
from services.audit_service import log_action
from schemas.common import APIResponse
from schemas.wazuh import ActiveResponseRequest
from services.wazuh_service import WazuhService, get_wazuh_service
from config import get_settings
from services.active_cve_inventory import select_active_cves
from services.cve_investigation import investigate
from services.cve_usage import classify_cve_usage, get_usage_contexts
from services.cisa_kev_service import REFRESH_HOURS, get_cisa_kev_service
from services.wazuh_indexer import MAX_FETCH, get_indexer_client

logger = structlog.get_logger(__name__)

router = APIRouter(prefix="/api/wazuh", tags=["Wazuh"])


def get_service() -> WazuhService:
    return get_wazuh_service()


@router.get("/agents")
async def get_agents(
    service: WazuhService = Depends(get_service),
) -> APIResponse:
    """Get all Wazuh agents with their connection status."""
    try:
        data = await service.get_agents()
        return APIResponse.ok(data)
    except Exception as e:
        logger.error("api_get_agents_failed", error=str(e))
        return APIResponse.fail(f"Failed to fetch agents: {str(e)}")


@router.get("/alerts/paginated")
async def get_alerts_paginated(
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=500),
    level_min: int | None = Query(None, ge=1, le=15),
    agent_id: str | None = Query(None),
    rule_id: str | None = Query(None),
    search: str | None = Query(None),
    from_date: str | None = Query(None),
    to_date: str | None = Query(None),
    service: WazuhService = Depends(get_service),
) -> APIResponse:
    """
    Get recent alerts with filters, paginated.
    Mirrors the frontend WazuhAlertsPagination shape:
    {items: [...], pagination: {page, page_size, total, total_pages, has_next, has_prev}}.
    Filters: level_min, agent_id, rule_id, search (description/agent/rule), from_date/to_date.
    """
    try:
        # Paginación y filtros resueltos en el Indexer: total exacto, sin
        # ventana de 500 y sin filtrar en memoria.
        time_from = from_date or ("now-7d" if not to_date else None)
        result = await service.get_alerts_page(
            page=page,
            page_size=page_size,
            level_min=level_min,
            agent_id=agent_id,
            rule_id=rule_id,
            search=search,
            time_from=time_from,
            to_date=to_date,
        )
        page_items = result["items"]
        total = result["total"]
        total_pages = max(1, (total + page_size - 1) // page_size)
        return APIResponse.ok({
            "items": page_items,
            "pagination": {
                "page": page,
                "page_size": page_size,
                "total": total,
                "total_pages": total_pages,
                "has_next": page < total_pages,
                "has_prev": page > 1,
            },
        })
    except Exception as e:
        logger.error("api_get_alerts_paginated_failed", error=str(e))
        return APIResponse.fail(f"Failed to fetch alerts: {str(e)}")


@router.get("/alerts")
async def get_alerts(
    limit: int = Query(50, ge=1, le=500),
    level_min: int | None = Query(None, ge=1, le=15),
    offset: int = Query(0, ge=0),
    agent_id: str | None = Query(None),
    time_from: str | None = Query(None),
    service: WazuhService = Depends(get_service),
) -> APIResponse:
    """
    Get recent alerts with optional severity filtering (plain array — used by
    dashboard widgets and WebSockets). For paginated views use /alerts/paginated.
    """
    try:
        data = await service.get_alerts(
            limit=limit, level_min=level_min, offset=offset,
            agent_id=agent_id, time_from=time_from,
        )
        return APIResponse.ok(data)
    except Exception as e:
        logger.error("api_get_alerts_failed", error=str(e))
        return APIResponse.fail(f"Failed to fetch alerts: {str(e)}")


@router.get("/alerts/agent/{agent_id}")
async def get_alerts_by_agent(
    agent_id: str,
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    service: WazuhService = Depends(get_service),
) -> APIResponse:
    """Get alerts filtered by a specific agent ID."""
    try:
        data = await service.get_alerts_by_agent(
            agent_id=agent_id, limit=limit, offset=offset
        )
        return APIResponse.ok(data)
    except Exception as e:
        logger.error(
            "api_get_alerts_by_agent_failed",
            agent_id=agent_id,
            error=str(e),
        )
        return APIResponse.fail(
            f"Failed to fetch alerts for agent {agent_id}: {str(e)}"
        )


@router.post("/active-response")
async def send_active_response(
    request: ActiveResponseRequest,
    service: WazuhService = Depends(get_service),
    db: AsyncSession = Depends(get_db),
) -> APIResponse:
    """
    Send an active response command to a Wazuh agent.
    Logs the action in the audit trail.
    """
    try:
        data = await service.send_active_response(
            agent_id=request.agent_id,
            command=request.command,
            args=request.args,
        )

        await log_action(
            db,
            action_type="active_response",
            severity="critical",
            details={
                "agent_id": request.agent_id,
                "command": request.command,
                "args": request.args,
            },
            comment=f"Active response: {request.command} on agent {request.agent_id}",
        )

        logger.info(
            "api_active_response_sent",
            agent_id=request.agent_id,
            command=request.command,
        )
        return APIResponse.ok(data)
    except Exception as e:
        logger.error(
            "api_active_response_failed",
            agent_id=request.agent_id,
            error=str(e),
        )
        return APIResponse.fail(f"Failed to send active response: {str(e)}")


# ── New Security Panel Endpoints ──────────────────────────────────


@router.get("/alerts/critical")
async def get_critical_alerts(
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    service: WazuhService = Depends(get_service),
) -> APIResponse:
    """
    [Wazuh API] Get critical alerts (level > 10).
    Includes MITRE ATT&CK technique data with rule_groups fallback.
    """
    try:
        data = await service.get_critical_alerts(limit=limit, offset=offset)
        return APIResponse.ok(data)
    except Exception as e:
        logger.error("api_get_critical_alerts_failed", error=str(e))
        return APIResponse.fail(f"Failed to fetch critical alerts: {str(e)}")


@router.get("/alerts/timeline")
async def get_alerts_timeline(
    level_min: int = Query(5, ge=1, le=15),
    service: WazuhService = Depends(get_service),
) -> APIResponse:
    """
    [Wazuh API] Get alert count grouped by minute for the last 60 minutes.
    Useful for detecting attack spikes in real-time.
    """
    try:
        data = await service.get_alerts_timeline(level_min=level_min)
        return APIResponse.ok(data)
    except Exception as e:
        logger.error("api_get_alerts_timeline_failed", error=str(e))
        return APIResponse.fail(f"Failed to fetch alerts timeline: {str(e)}")


@router.get("/alerts/last-critical")
async def get_last_critical_alert(
    service: WazuhService = Depends(get_service),
) -> APIResponse:
    """
    [Wazuh API] Get the last critical alert (level > 10).
    Includes: agent_name, rule_description, rule_level, src_ip, timestamp, mitre_technique.
    """
    try:
        data = await service.get_last_critical_alert()
        return APIResponse.ok(data)
    except Exception as e:
        logger.error("api_get_last_critical_failed", error=str(e))
        return APIResponse.fail(f"Failed to fetch last critical alert: {str(e)}")


@router.get("/agents/top")
async def get_top_agents(
    limit: int = Query(10, ge=1, le=100),
    service: WazuhService = Depends(get_service),
) -> APIResponse:
    """
    [Wazuh API] Get top N agents with most alerts.
    Includes: agent_id, agent_name, alert_count, last_alert_timestamp, top MITRE technique.
    """
    try:
        data = await service.get_top_agents(limit=limit)
        return APIResponse.ok(data)
    except Exception as e:
        logger.error("api_get_top_agents_failed", error=str(e))
        return APIResponse.fail(f"Failed to fetch top agents: {str(e)}")


@router.get("/agents/summary")
async def get_agents_summary(
    service: WazuhService = Depends(get_service),
) -> APIResponse:
    """
    [Wazuh API] Get agent count by status (active, disconnected, never_connected).
    Uses Wazuh endpoint: GET /agents/summary/status
    """
    try:
        data = await service.get_agents_summary()
        return APIResponse.ok(data)
    except Exception as e:
        logger.error("api_get_agents_summary_failed", error=str(e))
        return APIResponse.fail(f"Failed to fetch agents summary: {str(e)}")


@router.get("/mitre/summary")
async def get_mitre_summary(
    service: WazuhService = Depends(get_service),
) -> APIResponse:
    """
    [Wazuh API] Get detected MITRE ATT&CK techniques grouped by frequency.
    Falls back to rule_groups when MITRE data is unavailable.
    """
    try:
        data = await service.get_mitre_summary()
        return APIResponse.ok(data)
    except Exception as e:
        logger.error("api_get_mitre_summary_failed", error=str(e))
        return APIResponse.fail(f"Failed to fetch MITRE summary: {str(e)}")


@router.get("/health")
async def get_wazuh_health(
    service: WazuhService = Depends(get_service),
) -> APIResponse:
    """
    [Wazuh API] Get Wazuh manager health status.
    Includes: services, version, cluster status.
    """
    try:
        data = await asyncio.wait_for(service.get_health(), timeout=5.0)
        return APIResponse.ok(data)
    except asyncio.TimeoutError:
        logger.warning("api_wazuh_health_timeout", timeout=5.0)
        return APIResponse.fail("Wazuh no respondió en 5s (timeout)")
    except Exception as e:
        logger.error("api_get_wazuh_health_failed", error=str(e))
        return APIResponse.fail(f"Failed to fetch Wazuh health: {str(e)}")


# ── Resource metrics / agent ranking ──────────────────────────


@router.get("/agents/by-vulnerabilities")
async def get_agents_by_vulnerabilities(
    limit: int = Query(default=8, ge=1, le=20),
    service: WazuhService = Depends(get_service),
) -> APIResponse:
    """[Wazuh] Active agents ordered by number of CVEs (Indexer aggregation)."""
    try:
        data = await asyncio.wait_for(
            service.get_agents_by_vulnerabilities(limit), timeout=12.0
        )
        return APIResponse.ok(data)
    except asyncio.TimeoutError:
        logger.warning("api_wazuh_agents_by_vulns_timeout")
        return APIResponse.fail("Wazuh no respondió a tiempo")
    except Exception as e:
        logger.error("api_wazuh_agents_by_vulns_failed", error=str(e))
        return APIResponse.fail(f"Failed to rank agents by vulnerabilities: {str(e)}")


@router.get("/resources")
async def get_wazuh_resources(
    service: WazuhService = Depends(get_service),
) -> APIResponse:
    """[Wazuh Indexer] CPU, OS RAM and JVM heap of the SIEM node."""
    try:
        data = await asyncio.wait_for(service.get_resources(), timeout=10.0)
        return APIResponse.ok(data)
    except asyncio.TimeoutError:
        logger.warning("api_wazuh_resources_timeout")
        return APIResponse.fail("Wazuh Indexer no respondió a tiempo")
    except Exception as e:
        logger.error("api_wazuh_resources_failed", error=str(e))
        return APIResponse.fail(f"Failed to fetch Wazuh resources: {str(e)}")


# ── Extended Wazuh endpoints (new Wazuh UI module) ────────────


@router.get("/stats/summary")
async def get_stats_summary(
    service: WazuhService = Depends(get_service),
) -> APIResponse:
    """[Wazuh API] Aggregate stats for the dashboard hero numbers."""
    try:
        data = await asyncio.wait_for(service.get_stats_summary(), timeout=15.0)
        return APIResponse.ok(data)
    except asyncio.TimeoutError:
        logger.warning("api_wazuh_stats_timeout")
        return APIResponse.fail("Wazuh stats agregadas: timeout")
    except Exception as e:
        logger.error("api_wazuh_stats_failed", error=str(e))
        return APIResponse.fail(f"Failed to fetch Wazuh stats: {str(e)}")


def _apply_vuln_filters(
    items: list[dict], severity: str | None, search: str | None
) -> list[dict]:
    """Filtro de severidad + búsqueda, compartido por la lista y el export."""
    out = items
    if severity:
        out = [v for v in out if v.get("severity") == severity.lower()]
    if search:
        q = search.lower()
        out = [
            v for v in out
            if q in (v.get("cve_id") or "").lower()
            or q in (v.get("package_name") or "").lower()
            or q in (v.get("agent_name") or "").lower()
            or q in (v.get("title") or "").lower()
        ]
    return out


@router.get("/vulnerabilities")
async def get_vulnerabilities(
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=500),
    severity: str | None = Query(None),
    search: str | None = Query(None),
    agent_id: str | None = Query(None),
    service: WazuhService = Depends(get_service),
) -> APIResponse:
    """
    [Wazuh Indexer] List vulnerabilities detected on agents, paginated.
    Mirrors the frontend WazuhVulnerabilitiesPagination shape:
    {items: [...], pagination: {page, page_size, total, total_pages, has_next, has_prev}}.
    """
    try:
        # Paginación, filtros y resumen se resuelven EN el Indexer: el total es
        # exacto (hits.total.value) y deja de estar capeado en 500.
        result = await service.get_vulnerabilities_page(
            agent_id=agent_id,
            severity=severity,
            search=search,
            page=page,
            page_size=page_size,
        )
        page_items = result["items"]
        total = result["total"]
        severity_summary = result["summary"]
        total_pages = max(1, (total + page_size - 1) // page_size)
        return APIResponse.ok({
            "items": page_items,
            "summary": severity_summary,
            "pagination": {
                "page": page,
                "page_size": page_size,
                "total": total,
                "total_pages": total_pages,
                "has_next": page < total_pages,
                "has_prev": page > 1,
            },
        })
    except Exception as e:
        logger.error("api_wazuh_vulnerabilities_failed", error=str(e))
        return APIResponse.fail(f"Failed to fetch vulnerabilities: {str(e)}")


async def _inventory_selection(agent_id: str | None, search: str | None, severity: str | None,
                               kev_only: bool) -> dict:
    try:
        findings = await get_indexer_client().get_current_vulnerability_findings()
    except Exception as exc:
        logger.error("api_wazuh_active_cves_failed", error=str(exc))
        raise RuntimeError("No se pudo consultar el inventario completo de Wazuh") from exc
    checked_at = datetime.now(timezone.utc).isoformat()
    kev = get_cisa_kev_service()
    try:
        if kev.is_loaded():
            await kev.refresh()
        else:
            await kev.initialize()
    except Exception as exc:
        logger.warning("api_wazuh_active_cves_kev_failed", error=str(exc))
    entries = kev.entries_by_cve() if kev.is_loaded() else None
    selection = select_active_cves(findings, entries, agent_id=agent_id, search=search,
                                   severity=severity, kev_only=kev_only)
    agents = sorted({(f["agent_id"], f.get("agent_name") or f["agent_id"])
                     for f in findings if f.get("agent_id")}, key=lambda a: (a[1].lower(), a[0]))
    return {
        **selection, "checked_at": checked_at,
        "kev_available": entries is not None, "kev_updated_at": kev.last_updated() if hasattr(kev, "last_updated") else None,
        "kev_max_age_seconds": REFRESH_HOURS * 3600,
        "contact_max_age_seconds": get_settings().wazuh_agent_contact_max_age_seconds,
        "agents": [{"id": key, "name": name} for key, name in agents],
    }


@router.get("/vulnerabilities/investigate/{cve_id}")
async def investigate_cve(cve_id: str, service: WazuhService = Depends(get_service)) -> APIResponse:
    """Inspect a public CVE against existing read-only Wazuh evidence."""
    try:
        from services.report_scope import remember_investigation
        result = await investigate(cve_id, service, get_indexer_client())
        remember_investigation(result)
        return APIResponse.ok(result)
    except ValueError as exc:
        return APIResponse.fail(str(exc))
    except Exception as exc:
        logger.error("cve_investigation_failed", error=type(exc).__name__)
        return APIResponse.fail("No se pudo completar la investigación de la CVE.")


@router.get("/vulnerabilities/active")
async def get_active_cve_inventory(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=200),
    severity: str | None = Query(None),
    search: str | None = Query(None),
    agent_id: str | None = Query(None),
    kev_only: bool = Query(False),
    include_usage: bool = Query(True),
    service: WazuhService = Depends(get_service),
) -> APIResponse:
    """Current Wazuh CVE inventory, grouped by ID and filterable by agent."""
    try:
        selection = await _inventory_selection(agent_id, search, severity, kev_only)
    except (RuntimeError, ValueError) as exc:
        return APIResponse.fail(str(exc))
    items = selection.pop("items")
    total = len(items)
    total_pages = max(1, (total + page_size - 1) // page_size)
    page = min(page, total_pages)
    start = (page - 1) * page_size
    page_items = items[start:start + page_size]
    if include_usage:
        evidence = [entry for row in page_items for entry in row["agents"]]
        contexts = await get_usage_contexts(service, evidence)
        for entry in evidence:
            entry.update(classify_cve_usage(entry, contexts.get(entry["agent_id"])))
    return APIResponse.ok({
        **selection, "items": page_items,
        "pagination": {
            "page": page,
            "page_size": page_size,
            "total": total,
            "total_pages": total_pages,
            "has_next": page < total_pages,
            "has_prev": page > 1,
        },
    })


@router.get("/vulnerabilities/export")
async def export_vulnerabilities(
    severity: str | None = Query(None),
    search: str | None = Query(None),
    agent_id: str | None = Query(None),
    fmt: str = Query("csv", alias="format", pattern="^(csv)$"),
    kev_only: bool = False,
) -> Response:
    """One CSV row per package in the same filtered active inventory as the UI."""
    try:
        selection = await _inventory_selection(agent_id, search, severity, kev_only)
        items = selection["items"]
        if selection["finding_count"] > MAX_FETCH:
            return Response(
                content=json.dumps({"success": False, "error": f"La exportación supera {MAX_FETCH} filas. Acotá los filtros."}),
                media_type="application/json", status_code=413,
            )

        def safe_cell(value: object) -> str:
            text = "" if value is None else str(value)
            return "'" + text if text.startswith(("=", "+", "-", "@")) else text

        buf = io.StringIO()
        writer = csv.writer(buf, delimiter=";", quoting=csv.QUOTE_MINIMAL)
        writer.writerow([
            "CVE", "Severidad", "CVSS", "Paquete", "Version",
            "Equipo", "Agente ID", "Titulo", "Detectada", "CISA KEV", "Consulta UTC",
        ])
        for row in items:
            for evidence in row["agents"]:
                writer.writerow([safe_cell(value) for value in (
                    row["cve_id"], evidence["severity"], evidence["cvss_score"],
                    evidence["package_name"], evidence["package_version"],
                    evidence["agent_name"], evidence["agent_id"],
                    " ".join(row["description"][:200].split()), evidence["detected_at"],
                    {True: "Sí", False: "No", None: "Sin datos"}[row["is_kev"]], selection["checked_at"],
                )])

        stamp = datetime.now().strftime("%Y%m%d-%H%M")
        tag = f"agente-{agent_id}" if agent_id and agent_id.isalnum() else "todos"
        filename = f"vulnerabilidades_{tag}_{stamp}.csv"

        logger.info("api_vulns_exported", rows=selection["finding_count"], agent=agent_id or "todos")
        return Response(
            content=buf.getvalue().encode("utf-8-sig"),
            media_type="text/csv; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
                "Cache-Control": "no-store",
            },
        )
    except Exception as e:
        logger.error("api_vulns_export_failed", error=str(e))
        return Response(
            content=json.dumps({"success": False, "error": str(e)}),
            media_type="application/json",
            status_code=500,
        )


@router.get("/agents/{agent_id}")
async def get_agent_detail(
    agent_id: str,
    service: WazuhService = Depends(get_service),
) -> APIResponse:
    """[Wazuh API] Detail of a single agent."""
    try:
        data = await service.get_agent_detail(agent_id)
        return APIResponse.ok(data)
    except Exception as e:
        logger.error("api_wazuh_agent_detail_failed", agent_id=agent_id, error=str(e))
        return APIResponse.fail(f"Failed to fetch agent {agent_id}: {str(e)}")


@router.get("/agents/{agent_id}/alerts")
async def get_agent_alerts(
    agent_id: str,
    limit: int = Query(25, ge=1, le=500),
    level_min: int = Query(0, ge=0, le=15),
    service: WazuhService = Depends(get_service),
) -> APIResponse:
    """[Wazuh API] Recent alerts from one specific agent."""
    try:
        data = await service.get_agent_alerts(agent_id=agent_id, limit=limit, level_min=level_min)
        return APIResponse.ok(data)
    except Exception as e:
        logger.error("api_wazuh_agent_alerts_failed", agent_id=agent_id, error=str(e))
        return APIResponse.fail(f"Failed to fetch agent {agent_id} alerts: {str(e)}")


@router.get("/agents/{agent_id}/syscheck")
async def get_agent_syscheck(
    agent_id: str,
    limit: int = Query(50, ge=1, le=500),
    service: WazuhService = Depends(get_service),
) -> APIResponse:
    """[Wazuh API] File integrity monitoring (FIM) events for an agent."""
    try:
        data = await service.get_agent_syscheck(agent_id=agent_id, limit=limit)
        return APIResponse.ok(data)
    except Exception as e:
        logger.error("api_wazuh_agent_syscheck_failed", agent_id=agent_id, error=str(e))
        return APIResponse.fail(f"Failed to fetch syscheck for agent {agent_id}: {str(e)}")


@router.get("/agents/{agent_id}/syscollector")
async def get_agent_syscollector(
    agent_id: str,
    service: WazuhService = Depends(get_service),
) -> APIResponse:
    """[Wazuh API] Hardware/OS/packages inventory for an agent."""
    try:
        data = await service.get_agent_syscollector(agent_id)
        return APIResponse.ok(data)
    except Exception as e:
        logger.error("api_wazuh_agent_syscollector_failed", agent_id=agent_id, error=str(e))
        return APIResponse.fail(f"Failed to fetch syscollector for agent {agent_id}: {str(e)}")


@router.get("/mitre/matrix")
async def get_mitre_matrix(
    service: WazuhService = Depends(get_service),
) -> APIResponse:
    """[Wazuh API] MITRE ATT&CK matrix: tactics → techniques → count."""
    try:
        data = await service.get_mitre_matrix()
        return APIResponse.ok(data)
    except Exception as e:
        logger.error("api_wazuh_mitre_matrix_failed", error=str(e))
        return APIResponse.fail(f"Failed to fetch MITRE matrix: {str(e)}")

