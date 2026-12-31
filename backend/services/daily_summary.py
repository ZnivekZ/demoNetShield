"""Freeze daily priorities and changes without creating or modifying diagnosis cases."""
import json
from collections import defaultdict
from datetime import datetime, timezone

from sqlalchemy import select

from config import get_settings
from models.ai_diagnosis import FindingEvent, FindingVerification, SecurityFinding
from services.finding_service import iso
from services.package_inventory import scan_time

SEVERITY = {"critical": 4, "high": 3, "medium": 2, "low": 1}
LABEL = {4: "Crítica", 3: "Alta", 2: "Media", 1: "Baja", 0: "Sin clasificar"}
GROUPS = ("new", "worse", "improved", "pending", "verified")


async def read_cases(db):
    """Only the last positive observation and its still applicable verification."""
    latest = (select(FindingVerification.id).where(FindingVerification.finding_id == SecurityFinding.id)
              .order_by(FindingVerification.id.desc()).limit(1).correlate(SecurityFinding).scalar_subquery())
    rows = await db.execute(
        select(SecurityFinding, FindingEvent.details, FindingEvent.event,
               FindingVerification.status, FindingVerification.checked_at)
        .join(FindingEvent, (FindingEvent.finding_id == SecurityFinding.id)
              & (FindingEvent.run_id == SecurityFinding.last_run_id))
        .outerjoin(FindingVerification, (FindingVerification.id == latest)
                   & (FindingVerification.run_id == SecurityFinding.last_run_id)
                   & FindingVerification.intervention_at.is_not_distinct_from(SecurityFinding.intervention_at)))
    cases = {}
    for case, details, event, status, checked_at in rows:
        component = json.loads(case.component)
        key = (case.agent_id, case.kind, tuple(component) if isinstance(component, list) else component)
        cases[key] = dict(finding_id=case.id, run_id=case.last_run_id, first_seen=iso(case.first_seen),
                          last_seen=iso(case.last_seen), title=details.get("title") or "Hallazgo en seguimiento",
                          step=(details.get("steps") or ["Revisar el caso."])[0],
                          high=case.priority == "high", status=status, checked_at=iso(checked_at),
                          exposed=details.get("exposure_confirmed") is True,
                          reappeared=event == "reappeared")
    return cases


def _agents(categories):
    return {a["agent_id"]: a for group in categories.values() for a in group if a.get("agent_id")}


def _fresh(agent, at):
    seen = scan_time(agent.get("last_keep_alive"))
    return bool(agent.get("status") == "active" and seen and at
                and 0 <= (at - seen).total_seconds() <= get_settings().wazuh_agent_contact_max_age_seconds)


def _packages(agent):
    packages = {}
    for item in agent.get("current_cve_details") or []:
        key = (item["cve_id"], item.get("package") or "")
        level = SEVERITY.get((item.get("severity") or "").lower(), 0)
        if key not in packages or packages[key][0] < level:
            packages[key] = level, item
    return packages


def build_summary(delta, categories, previous, kev_matches, cases, alerts, now=None):
    """Separate period signals from inventory changes since the preceding snapshot."""
    now = now or datetime.now(timezone.utc)
    previous = previous or {}
    prior_at = scan_time(previous.get("generated_at"))
    since = prior_at or scan_time(delta["period_start"])
    agents, prior = _agents(categories), _agents(previous.get("agents_by_category") or {})
    kev = {m["cve_id"] for m in kev_matches}
    previous_kev = {m["cve_id"] for m in previous.get("cisa_kev_matches", [])}
    warnings = list(delta.get("coverage_gaps", []))
    rows = []
    used = set()
    active = {aid for aid, agent in agents.items() if _fresh(agent, now)}
    offline = set(agents) - active
    missing = set(prior) - set(agents)
    if offline:
        warnings.append(f"{len(offline)} {'equipo' if len(offline) == 1 else 'equipos'} sin contacto vigente. Sus datos pueden estar desactualizados.")
    if missing and delta.get("agents_available", True):
        warnings.append("Un equipo del resumen anterior ya no figura en el listado." if len(missing) == 1
                        else f"{len(missing)} equipos del resumen anterior ya no figuran en el listado.")
    stale_scans = {s["agent_id"] for s in delta.get("agents_scan_status", []) if s.get("is_stale")}
    if stale_scans:
        warnings.append(f"{len(stale_scans)} {'equipo' if len(stale_scans) == 1 else 'equipos'} con escaneos de integridad o Rootcheck de más de 48 h.")
    if not prior_at:
        warnings.append("Sin resumen del día anterior. No se infieren mejoras respecto de otra instantánea.")

    def add(key, group, reason, step, level=0, at=None, *, known=False, action=True, origin="inventory", name=None):
        aid, kind, component = key
        case = cases.get(key, {})
        used.add(key)
        stamps = [scan_time(case.get("first_seen")), scan_time(at)]
        instant = min((t for t in stamps if t and t <= now), default=None)
        age = int((now - instant).total_seconds() / 3600) if instant else None
        row = dict(agent_id=aid, name=agents.get(aid, {}).get("agent_name") or name or aid,
                   kind=kind, reason=reason, step=step, severity=LABEL[level], kev=known,
                   exposed=bool(case.get("exposed")), age_hours=age, origin=origin, at=at,
                   cve_id=component[0] if kind == "cve" else None,
                   finding_id=case.get("finding_id"), run_id=case.get("run_id"))
        rank = (-int(known), -level, -int(row["exposed"]), -(age or 0), aid, reason)
        rows.append((rank, group, action, row))

    for aid, agent in agents.items():
        before = prior.get(aid, {})
        was_online = _fresh(before, prior_at)
        if aid in offline:
            add((aid, "coverage", "contact"), "worse" if was_online else "pending",
                "Sin contacto vigente con Wazuh", "Restablecer el contacto y actualizar el inventario.",
                3, agent.get("last_keep_alive"))
        elif (prior_at and before.get("status") == "disconnected"
              and cases.get((aid, "coverage", "contact"), {}).get("status") != "corrected"):
            add((aid, "coverage", "contact"), "improved", "El agente recuperó el contacto",
                "Revisar la vigencia del inventario.", at=agent.get("last_keep_alive"), action=False)
        if aid in stale_scans:
            add((aid, "scan", "integrity"), "pending", "Escaneo de seguridad atrasado",
                "Revisar las fechas de FIM y Rootcheck.", 2, agent.get("last_syscheck"))
        old = _packages(before)
        comparable = bool(was_online and aid in active and before.get("current_cves_available")
                          and agent.get("current_cves_available"))
        for component, (level, item) in _packages(agent).items():
            cve, package = component
            key = (aid, "cve", component)
            case = cases.get(key, {})
            known = cve in kev
            group = "pending"
            detected = scan_time(item.get("detected_at"))
            if comparable and component in old:
                prior_level = old[component][0]
                if ((known and previous.get("cisa_kev_status") == "verified" and cve not in previous_kev)
                        or (prior_level and level > prior_level)):
                    group = "worse"
                elif level and level < prior_level and not known:
                    group = "improved"
            elif (comparable or (detected and since and since <= detected <= now)):
                group = "new"
            title = f"{cve} · {package or 'paquete sin identificar'}"
            step = case.get("step") or "Revisar el paquete y el aviso del proveedor."
            if case.get("status") == "corrected":
                group, step = "worse", "Wazuh vuelve a informar el paquete. Contrastar la corrección anterior."
            elif case.get("reappeared") and since and scan_time(case["last_seen"]) >= since:
                group, step = "worse", "El caso reapareció. Revisar su historial y la versión actual."
            elif case.get("status") in ("waiting", "partial", "insufficient"):
                step = "Revisar los controles pendientes y verificar nuevamente."
            if aid in offline:
                step = "Recuperar el contacto antes de comprobar la versión."
            add(key, group, title, step, level, item.get("detected_at"), known=known)

    # The period may contain many events for a given rule. Present it once per agent.
    by_rule = {}
    for event in alerts:
        agent, rule = event.get("agent") or {}, event.get("rule") or {}
        aid, rid = agent.get("id"), str(rule.get("id") or "")
        try:
            level = int(rule.get("level") or 0)
        except (TypeError, ValueError):
            continue
        if aid and level >= 8:
            key = (aid, "alert", rid)
            if key not in by_rule or by_rule[key][0] < level:
                by_rule[key] = level, event
    for key, (level, event) in by_rule.items():
        case = cases.get(key, {})
        checked = scan_time(case.get("checked_at"))
        event_time = scan_time(event.get("timestamp"))
        if case.get("status") == "corrected" and checked and event_time and event_time <= checked:
            continue
        rule = event["rule"]
        detail = next((r for r in agents.get(key[0], {}).get("alert_details", [])
                       if r["rule_id"] == key[2]), None)
        group = "pending"
        if detail and not delta.get("alerts_sampled") and detail["today_count"] > detail["yesterday_count"]:
            group = "worse" if detail["yesterday_count"] else "new"
        add(key, group, f"Regla {key[2]} · nivel {level} · {str(rule.get('description') or '')[:120]}",
            "Contrastar la alerta con la actividad esperada del equipo.", 4 if level >= 12 else 3,
            event.get("timestamp"), origin="period", name=event["agent"].get("name"))

    for key, case in cases.items():
        aid, kind, component = key
        if key in used:
            continue
        status, checked = case["status"], scan_time(case["checked_at"])
        if status == "corrected":
            comparable = (kind != "cve" or delta.get("current_cves_available"))
            if comparable and checked and since and since <= checked <= now and aid in active:
                add(key, "verified", case["title"], "Consultar la evidencia de la verificación.",
                    at=case["checked_at"], origin="verification", action=False)
            continue
        if kind == "coverage" and component == "contact" and aid in active:
            continue
        step = "Verificar el estado actual del caso."
        if kind == "cve" and delta.get("current_cves_available") and aid in active:
            step = "Ya no informado. Comprobar la corrección con inventario posterior al cambio."
        if status == "waiting":
            step = "Esperar un inventario posterior y volver a verificar."
        elif status == "partial":
            step = "Completar los controles pendientes de la verificación."
        if aid not in active:
            step = "Comprobar la identidad y el contacto del equipo antes de verificar."
        seen = scan_time(case["first_seen"])
        group = "new" if seen and since and since <= seen <= now else "pending"
        add(key, group, case["title"], step, 3 if case["high"] else 2,
            case["last_seen"], origin="case")

    rows.sort(key=lambda row: row[0])
    groups = defaultdict(list)
    actions = []
    for _, group, action, row in rows:
        groups[group].append(row)
        if action and len(actions) < 5:
            actions.append(row)
    return dict(actions=actions, warnings=warnings, previous_at=previous.get("generated_at"),
                comparison_start=since.isoformat() if since else None,
                groups={key: {"count": len(groups[key]), "items": groups[key][:50]} for key in GROUPS})
