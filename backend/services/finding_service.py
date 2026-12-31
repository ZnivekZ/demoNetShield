"""Team follow-up and immutable, run-scoped evidence for equipment diagnostics."""

import json
from collections import defaultdict
from datetime import datetime, timezone

from sqlalchemy import select

from models.ai_diagnosis import AiDiagnosisRun, FindingEvent, FindingVerification, SecurityFinding, utc_now
from services.package_inventory import scan_time
from services.remediation_sources import CVE_PATTERN, correction_for_package


def iso(value):
    return value.replace(tzinfo=timezone.utc).isoformat() if value else None


def build_findings(snapshot, sources):
    """One component per case. Package versions and IPs belong to evidence."""
    result = []
    by_id = {s["cve_id"]: s for s in sources}
    groups = defaultdict(list)
    for item in snapshot["cves"]:
        groups[(item["cve_id"], item.get("package") or "")].append(item)

    def add(kind, component, title, priority, evidence, explanation, steps, checks, **extra):
        result.append(dict(kind=kind, component=json.dumps(component, ensure_ascii=False),
                           title=title, priority=priority, evidence=evidence, explanation=explanation,
                           steps=steps, checks=checks, links=[], **extra))

    for (cve, package), entries in groups.items():
        primary = entries[0]
        priority = "high" if any(v["high_priority"] for v in entries) else "review"
        context = by_id.get(cve, {})
        versions = list(dict.fromkeys(v["version"] or "sin versión" for v in entries))
        conditions = list(dict.fromkeys(v["scanner_condition"] for v in entries if v["scanner_condition"]))
        severity = {"critical": "Crítica", "high": "Alta", "medium": "Media",
                    "low": "Baja"}.get(primary["severity"], "Sin clasificar")
        evidence = [f"Wazuh · {package or 'paquete sin identificar'} · {', '.join(versions)}",
                    f"Gravedad · {severity}", *conditions]
        if primary["is_kev"]:
            evidence.append("Incluida en CISA KEV. No confirma explotación local.")
        if primary.get("usage_evidence"):
            evidence.append(primary["usage_evidence"])
        links = [{"kind": src["kind"], "url": src["url"], "checked_at": src.get("checked_at")}
                 for src in context.get("sources", [])]
        if not links and CVE_PATTERN.fullmatch(cve):
            links.append({"kind": "Consultar NVD", "url": "https://nvd.nist.gov/vuln/detail/" + cve})
        correction = correction_for_package(snapshot, entries, context)
        if correction and snapshot["contact_current"]:
            steps = [f"Confirmar en el aviso de {correction['provider']} que el paquete y la edición coinciden.",
                     f"Planificar la actualización de {package} a la revisión corregida {correction['fixed']} o posterior."]
        else:
            steps = ["Revisar el aviso del proveedor para la edición y arquitectura instaladas.",
                     "Confirmar manualmente el parche aplicable antes de modificar el equipo."]
        checks = ["Comparar la versión instalada con la corrección del proveedor en un escaneo posterior.",
                  "Revisar el estado en Wazuh y confirmar el reinicio del componente si corresponde."]
        if any(v.get("usage_status", "").startswith("kernel_") for v in entries):
            checks.append("Comparar también el kernel en ejecución con el instalado.")
        add("cve", [cve, package], f"{cve} · {package or 'sin paquete'}", priority, evidence,
            primary.get("description") or "Wazuh informa una versión potencialmente vulnerable. Falta confirmar su uso.",
            steps, checks, cve_id=cve, versions=versions, observed_at=snapshot["cves_checked_at"])
        result[-1]["links"] = links

    for gap in snapshot["gaps"]:
        if "contacto" in gap or "desconectado" in gap:
            component = "contact"
            steps = ["Revisar el estado del agente y su comunicación con el manager."]
            checks = ["Comprobar que el agente esté activo y tenga un contacto posterior a la intervención."]
        elif "puertos" in gap:
            component = "ports"
            steps = ["Revisar la configuración y el último escaneo de Syscollector."]
            checks = ["Confirmar una nueva lectura de puertos completa y con fecha reciente."]
        else:
            component = "cves" if "CVE" in gap else "alerts"
            steps = ["Revisar la disponibilidad del índice y los permisos de lectura de Wazuh."]
            checks = ["Repetir la consulta y comprobar que la fuente responda sin errores ni recortes."]
        if any(f["kind"] == "coverage" and f["component"] == json.dumps(component) for f in result):
            continue
        add("coverage", component, gap, "review", [f"Wazuh · {gap}"],
            "La información disponible limita el diagnóstico de este equipo.", steps, checks)

    alerts = snapshot.get("alerts") or {}
    level, count = alerts.get("max_level", 0), alerts.get("observed_count", 0)
    if level >= 8 or (count >= 200 and level >= 5):
        relevant = [r for r in alerts.get("top_rules", []) if r.get("level", 0) >= 8]
        known = {r["rule_id"] for r in relevant}
        for rule in alerts.get("highlights", []):
            if rule.get("level", 0) >= 8 and rule.get("rule_id") not in known:
                relevant.append(rule)
                known.add(rule["rule_id"])
        if not any(r.get("level") == level for r in relevant):
            relevant.append({"rule_id": "", "level": level})
        for rule in relevant:
            key = rule["rule_id"]
            title = f"Alerta de Wazuh · regla {key}" if key else "Actividad de alertas en 24 h"
            add("alert", key, title, "high" if rule["level"] >= 12 else "review",
                [f"Wazuh · nivel {rule['level']} · {count} eventos totales del equipo en 24 h",
                 rule.get("description") or "Revisar el detalle de alertas."],
                "El nivel o el volumen requiere revisión. Una alerta aislada no acredita un incidente.",
                ["Contrastar los eventos de la ventana con la actividad esperada del equipo."],
                ["Comparar ventanas equivalentes y confirmar que la telemetría siga disponible."],
                observed_at=snapshot["alerts_window"]["to"])

    for nat in (snapshot.get("router") or {}).get("configured_dstnat", []):
        component = [nat.get(k) or "" for k in ("protocol", "dst_port", "to_ports", "in_interface")]
        add("nat", component, f"Revisar redirección · {component[0]} {component[1]}", "review",
            [f"MikroTik · {component[3] or 'interfaz sin indicar'} · destino {snapshot['ip']} · puerto {component[2] or component[1]}"],
            "Existe una redirección configurada. La accesibilidad desde Internet sigue sin confirmar.",
            ["Revisar con el responsable del servicio si la redirección continúa autorizada."],
            ["Contrastar la regla efectiva, el filtrado y la asignación actual de la IP."],
            observed_at=snapshot["router"]["observed_at"])

    unique = {}
    for item in result:
        item.setdefault("observed_at", snapshot["observed_at"])
        unique.setdefault((item["kind"], item["component"]), item)
    return sorted(unique.values(), key=lambda f: f["priority"] != "high")


async def stored_snapshot(db, run_id, agent_id):
    payload = await db.scalar(select(AiDiagnosisRun.snapshot_json).where(AiDiagnosisRun.id == run_id))
    return next((s for s in json.loads(payload or "[]") if isinstance(s, dict)
                 and s.get("agent_id") == agent_id), None)


def port_details(port):
    address, protocol, number = str(port["local_ip"]), str(port["protocol"]).lower(), str(port["local_port"])
    label = f"{address} · {number}/{protocol}"
    return dict(kind="port", component=json.dumps([address, protocol, number]), priority="review",
                title=f"Escucha en seguimiento · {label}", observed_at=port.get("scan_time"),
                evidence=[f"Syscollector · {label} · {port.get('process') or 'proceso desconocido'}"],
                explanation="Escucha seleccionada para revisión. Su presencia local no demuestra acceso externo.",
                steps=["Confirmar con el responsable si el servicio debe escuchar en esa interfaz."],
                checks=["Comprobar la interfaz, el protocolo y el puerto en un inventario posterior completo."])


async def track_port(db, run_id, agent_id, index):
    snapshot = await stored_snapshot(db, run_id, agent_id)
    if not snapshot or not 0 <= index < len(snapshot.get("ports", [])):
        raise ValueError("La escucha no figura en esta instantánea.")
    item = port_details(snapshot["ports"][index])
    stamp = scan_time(item["observed_at"])
    if not stamp or stamp > datetime.now(timezone.utc):
        raise ValueError("La escucha no tiene una fecha verificable.")
    stamp = stamp.replace(tzinfo=None)
    case = await db.scalar(select(SecurityFinding).filter_by(
        agent_id=agent_id, kind="port", component=item["component"]))
    if case:
        event = await db.scalar(select(FindingEvent.id).filter_by(finding_id=case.id, run_id=run_id))
        if not event:
            db.add(FindingEvent(finding_id=case.id, run_id=run_id, event="observed", created_at=stamp, details=item))
            case.first_seen = min(stamp, case.first_seen)
            if stamp > case.last_seen:
                case.last_seen, case.last_run_id = stamp, run_id
                case.observation = "observed"
            await db.flush()
        return case_info(case)
    case = SecurityFinding(agent_id=agent_id, kind="port", component=item["component"], priority="review",
                           first_seen=stamp, last_seen=stamp, last_run_id=run_id)
    db.add(case)
    await db.flush()
    db.add(FindingEvent(finding_id=case.id, run_id=run_id, event="first", created_at=stamp, details=item))
    await db.flush()
    return case_info(case)


def _comparable(kind, snapshot):
    if kind == "port":
        return (snapshot["contact_current"] and not snapshot.get("ports_truncated")
                and bool(snapshot.get("ports_scanned_at")) and not any("puertos" in g for g in snapshot["gaps"]))
    if kind == "coverage":
        return True
    if kind == "cve":
        return snapshot["cves_available"] and snapshot["contact_current"]
    if kind == "alert":
        alerts = snapshot.get("alerts")
        return bool(alerts and not alerts.get("truncated") and alerts.get("max_level", 0) < 8
                    and snapshot["contact_current"])
    return bool(snapshot.get("nat_complete"))


async def record_findings(db, run_id, snapshot, items):
    """Called in the transaction that stores this agent's original snapshot."""
    agent_id = snapshot["agent_id"]
    existing = (await db.scalars(select(SecurityFinding).where(
        SecurityFinding.agent_id == agent_id))).all()
    cases = {(f.kind, f.component): f for f in existing}
    if any(f.kind == "port" for f in existing):
        watched = {}
        for port in snapshot["ports"]:
            details = port_details(port)
            if ("port", details["component"]) in cases:
                watched[details["component"]] = details
        items = [*items, *watched.values()]
    stamp = datetime.fromisoformat(snapshot["observed_at"]).astimezone(timezone.utc).replace(tzinfo=None)
    events = []
    for item in items:
        key = (item["kind"], item["component"])
        case = cases.pop(key, None)
        event = "observed"
        if case is None:
            case = SecurityFinding(agent_id=agent_id, kind=key[0], component=key[1], first_seen=stamp)
            db.add(case)
            event = "first"
        elif case.observation == "not_reported":
            case.reappearances += 1
            case.follow_up = "pending"
            event = "reappeared"
        case.last_seen, case.last_run_id = stamp, run_id
        case.observation, case.priority = "observed", item["priority"]
        events.append((case, event, item))
    for case in cases.values():
        if case.last_run_id == run_id:
            continue
        event = "not_reported" if _comparable(case.kind, snapshot) else "unknown"
        if event == "not_reported":
            case.observation = event
        events.append((case, event, {}))
    await db.flush()
    for case, event, item in events:
        db.add(FindingEvent(finding_id=case.id, run_id=run_id, created_at=stamp,
                            event=event, details=item))


def case_info(case):
    return {"id": case.id, "kind": case.kind, "first_seen": iso(case.first_seen),
            "last_seen": iso(case.last_seen), "reappearances": case.reappearances,
            "follow_up": case.follow_up, "intervention_at": iso(case.intervention_at)}


async def list_findings(db, run_id, agent_id):
    latest = (select(FindingVerification.id).where(FindingVerification.finding_id == SecurityFinding.id)
              .order_by(FindingVerification.id.desc()).limit(1).correlate(SecurityFinding).scalar_subquery())
    pairs = (await db.execute(select(SecurityFinding, FindingEvent, FindingVerification.status)
             .join(FindingEvent, FindingEvent.finding_id == SecurityFinding.id)
             .outerjoin(FindingVerification, (FindingVerification.id == latest)
                        & (FindingVerification.run_id == SecurityFinding.last_run_id)
                        & FindingVerification.intervention_at.is_not_distinct_from(SecurityFinding.intervention_at))
             .where(SecurityFinding.agent_id == agent_id, FindingEvent.run_id == run_id)
             .order_by(FindingEvent.id))).all()
    return [{**case_info(case), "event": event.event, "details": event.details,
             "verification_status": status, "component": json.loads(case.component)}
            for case, event, status in pairs]


async def history(db, finding_id):
    events = (await db.scalars(select(FindingEvent).where(FindingEvent.finding_id == finding_id)
                               .order_by(FindingEvent.id.desc()))).all()
    return [{"at": iso(row.created_at), "event": row.event, "run_id": row.run_id,
             "versions": row.details.get("versions", []), "follow_up": row.details.get("follow_up"),
             "intervention_at": row.details.get("intervention_at")} for row in events]


async def update_follow_up(db, case, follow_up, intervention_at):
    if intervention_at:
        if not intervention_at.tzinfo:
            raise ValueError("La fecha debe incluir zona horaria.")
        intervention_at = intervention_at.astimezone(timezone.utc).replace(tzinfo=None)
        if intervention_at > utc_now():
            raise ValueError("La fecha de intervención no puede ser futura.")
    case.follow_up = follow_up
    if intervention_at:
        case.intervention_at = intervention_at
    db.add(FindingEvent(finding_id=case.id, event="follow_up",
                        details={"follow_up": follow_up, "intervention_at": iso(case.intervention_at)}))
    await db.flush()
    return case_info(case)
