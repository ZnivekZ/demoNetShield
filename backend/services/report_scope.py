"""Resolve bounded report evidence from the selected snapshot, before row limits."""

from datetime import date, datetime, timedelta, timezone
import html
import json

from cachetools import TTLCache
from fastapi import HTTPException
from sqlalchemy import select

from models.ai_diagnosis import FindingEvent, FindingVerification, SecurityFinding
from models.daily_digest import DailyDigest

# Context-only sources cannot be scheduled or selected without their identifiers.
SNAPSHOTS = {"digest": "Resumen diario", "trend": "Evolución de resúmenes diarios",
             "finding": "Hallazgo de diagnóstico", "investigation": "Investigación de CVE"}
TEAM_SOURCES = {"wazuh_agents", "wazuh_alerts", "wazuh_cves", "wazuh_kev"}
_investigations = TTLCache(maxsize=32, ttl=1800)


def remember_investigation(result):
    # Reuse the read-only result. Never trust rows supplied by the browser or repeat the scan.
    _investigations[result["cve_id"], result["checked_at"]] = result


def utc(stamp):
    return (stamp if stamp.tzinfo else stamp.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)


def validate_scope(request):
    scope = request.scope
    if not scope:
        return
    required, optional = {
        "agent": ({"agent_id"}, {"at"}),
        "inventory": ({"cve_id", "at"}, {"agent_id"}),
        "investigation": ({"cve_id", "at"}, {"agent_id", "status", "search"}),
        "finding": ({"agent_id", "finding_id", "run_id"}, set()),
        "trend": (set(), set()),
        "digest": ({"at"}, set()),
    }[scope.kind]
    fields = set(scope.model_dump(exclude_none=True)) - {"kind"}
    allowed = TEAM_SOURCES if scope.kind == "agent" else (
        {"wazuh_cves"} if scope.kind == "inventory" else {scope.kind})
    if not required <= fields <= required | optional or not set(request.data_sources) <= allowed:
        raise HTTPException(422, "Fuentes o identificadores incompatibles con el alcance elegido.")
    dates = request.date_range
    try:
        if scope.at is not None and not datetime.fromisoformat(scope.at).tzinfo:
            raise ValueError
        if scope.kind in ("digest", "trend"):
            if not dates:
                raise ValueError
            days = (date.fromisoformat(dates.to_date) - date.fromisoformat(dates.from_date)).days + 1
            if days not in ((1,) if scope.kind == "digest" else (7, 30)):
                raise ValueError
        elif dates and scope.kind != "agent":
            raise ValueError
    except ValueError as exc:
        raise HTTPException(422, "Revisá las fechas del alcance elegido.") from exc


def _daily_point(day, row):
    point = {"date": day.isoformat(), "coverage": "sin resumen"}
    if not row:
        return point
    try:
        delta = json.loads(row.delta_json)
    except (ValueError, TypeError):
        delta = None
    if not isinstance(delta, dict):
        return {**point, "coverage": "resumen ilegible"}
    point["generated_at"] = utc(row.generated_at).isoformat()
    # The digest closes at 08:00 Argentina (11:00 UTC). Legacy/incomplete windows
    # cannot be used as zeroes or compared to these full 24-hour totals.
    end = datetime(day.year, day.month, day.day, 11, tzinfo=timezone.utc)
    start = end - timedelta(days=1)
    try:
        comparable = (datetime.fromisoformat(delta["period_start"]) == start
                      and datetime.fromisoformat(delta["period_end"]) == end
                      and utc(row.generated_at) >= end and delta.get("alerts_available") is True
                      and all(type(delta.get(k)) is int and delta[k] >= 0
                              for k in ("alerts_today", "critical_today")))
    except (ValueError, TypeError, KeyError):
        comparable = False
    if comparable:
        point.update(coverage="completa", alerts=delta["alerts_today"], critical=delta["critical_today"],
                     period_start=start.isoformat(), period_end=end.isoformat())
    else:
        point["coverage"] = "sin ventana comparable de alertas"
    return point


async def _daily_rows(request, db):
    dates = request.date_range
    first, last = date.fromisoformat(dates.from_date), date.fromisoformat(dates.to_date)
    records = await db.execute(select(DailyDigest.date, DailyDigest.delta_json, DailyDigest.generated_at)
                               .where(DailyDigest.date.between(dates.from_date, dates.to_date)))
    by_date = {row.date: row for row in records}
    if request.scope.kind == "trend":
        days = [first + timedelta(days=i) for i in range((last - first).days + 1)]
        return [_daily_point(day, by_date.get(day.isoformat())) for day in days], False
    row = by_date.get(first.isoformat())
    if not row or utc(row.generated_at) != datetime.fromisoformat(request.scope.at):
        raise HTTPException(409, "El resumen cambió o ya no está disponible. Volvé a abrirlo.")
    point = _daily_point(first, row)
    if point["coverage"] == "resumen ilegible":
        raise HTTPException(409, "No se pudo leer el resumen seleccionado.")
    delta = json.loads(row.delta_json)
    summary = delta.get("summary") or {}
    point.update(warnings=summary.get("warnings", []), gaps=delta.get("coverage_gaps", []),
                 priorities=summary.get("actions", []),
                 counts={k: g["count"] for k, g in summary.get("groups", {}).items()})
    if delta.get("current_cves_available"):
        point["inventory_snapshot"] = {"at": delta.get("current_cves_checked_at"),
                                       "agent_cve_pairs": delta.get("current_cves_total")}
    return [point], bool(delta.get("alerts_sampled"))


async def _finding_rows(scope, db):
    pair = (await db.execute(select(SecurityFinding, FindingEvent)
            .join(FindingEvent, FindingEvent.finding_id == SecurityFinding.id)
            .where(SecurityFinding.id == scope.finding_id, SecurityFinding.agent_id == scope.agent_id,
                   FindingEvent.run_id == scope.run_id))).one_or_none()
    if not pair:
        raise HTTPException(404, "El hallazgo no corresponde al equipo y la consulta elegidos.")
    case, event = pair
    row = {"agent_id": case.agent_id, "finding_id": case.id, "run_id": event.run_id,
           "observed_at": utc(event.created_at).isoformat(), "event": event.event, "details": event.details}
    check = await db.scalar(select(FindingVerification).where(
        FindingVerification.finding_id == case.id, FindingVerification.run_id == event.run_id,
        FindingVerification.intervention_at.is_not_distinct_from(case.intervention_at))
        .order_by(FindingVerification.id.desc()).limit(1))
    if check and case.last_run_id == event.run_id:
        row["subsequent_check"] = {"status": check.status, "at": utc(check.checked_at).isoformat()}
    return [row], False


def _investigation_rows(scope):
    result = _investigations.get((scope.cve_id, scope.at))
    if result is None:
        raise HTTPException(410, "La investigación venció. Volvé a investigar la CVE antes de preparar.")
    search = (scope.search or "").strip().lower()
    agents = [a for a in result["agents"] if (not scope.agent_id or a["agent_id"] == scope.agent_id)
              and (not scope.status or a["status"] == scope.status)
              and search in f"{a['name']} {a['agent_id']} {a['os']}".lower()]
    if scope.agent_id and not agents:
        raise HTTPException(404, "El equipo no figura en esta investigación.")
    overview = {k: result.get(k) for k in ("cve_id", "checked_at", "score", "severity", "action", "sources",
                                          "warnings", "agents_available", "index_available")}
    overview["matching_agents"] = len(agents)
    description = result.get("description") or ""
    overview["description"] = description[:600]
    limited = len(agents) > 40 or len(description) > 600
    rows = [overview]
    for agent in agents[:40]:
        limited |= len(agent["evidence"]) > 5
        rows.append({**agent, "evidence": agent["evidence"][:5]})
    return rows, limited


async def snapshot_source(request, db):
    scope = request.scope
    if scope.kind == "finding":
        rows, truncated = await _finding_rows(scope, db)
    elif scope.kind == "investigation":
        rows, truncated = _investigation_rows(scope)
    else:
        rows, truncated = await _daily_rows(request, db)
    return {"id": scope.kind, "label": SNAPSHOTS[scope.kind], "group": "Instantáneas", "historical": True,
            "status": "ok", "observed_at": datetime.now(timezone.utc).isoformat(), "truncated": truncated,
            "rows": [{"id": f"{scope.kind}:{i}", "data": row} for i, row in enumerate(rows)]}


def provenance(request, sources, selected):
    """Kept in editable HTML so history, TipTap and PDF share the frozen scope."""
    scope = request.get("scope") or {}
    dates = request.get("date_range")
    labels = {"agent_id": "Equipo", "cve_id": "CVE", "run_id": "Consulta", "finding_id": "Hallazgo",
              "at": "Origen", "search": "Filtro", "status": "Estado"}
    lines = [f"{label} {scope[k]}" for k, label in labels.items() if scope.get(k)]
    if dates:
        unit = "Cortes diarios a las 08 h de Argentina" if scope.get("kind") in ("trend", "digest") else "Período histórico UTC"
        lines.append(f"{unit} del {dates['from_date']} al {dates['to_date']}")
    if not dates and any(s["id"] == "wazuh_alerts" for s in sources):
        lines.append("Alertas de las 24 horas previas a la consulta")
    if not lines:
        lines.append("Fuentes seleccionadas")
    result = ["<h2>Alcance y fuentes</h2>", "<p>" + html.escape(" · ".join(lines)) + "</p><ul>"]
    for source in sources:
        indexes = selected.get(source["id"], [])
        data = [source["rows"][i]["data"] for i in indexes]
        mode = "histórico" if source["historical"] else "consulta actual"
        status = f"{len(indexes)} de {len(source['rows'])} filas" if source["status"] == "ok" else "sin datos disponibles"
        text = f"{source['label']} ({mode}) · {source['observed_at']} · {status}"
        if source["truncated"]:
            text += " · muestra limitada"
        if source["id"] in ("trend", "digest"):
            gaps = [r["date"] for r in data if r["coverage"] != "completa"]
            if gaps:
                text += " · Sin cobertura comparable el " + ", ".join(gaps)
            excluded = [r["data"]["date"] for i, r in enumerate(source["rows"]) if i not in indexes]
            if excluded:
                text += " · Cortes excluidos en la revisión " + ", ".join(excluded)
        if source["id"] == "finding" and data:
            text += " · Observado el " + data[0]["observed_at"]
        result.append("<li>" + html.escape(text) + "</li>")
    return "".join(result) + "</ul>"
