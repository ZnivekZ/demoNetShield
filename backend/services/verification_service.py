"""Read-only technical checks. Only the local verification history is written."""

import asyncio
import ipaddress
import json
from datetime import datetime, timedelta, timezone

import structlog
from sqlalchemy import select

from config import get_settings
from models.ai_diagnosis import FindingEvent, FindingVerification, SecurityFinding
from services.cve_investigation import _match_package, _platform
from services.cve_usage import classify_cve_usage, is_versioned_kernel_package
from services.finding_service import iso, stored_snapshot
from services.mikrotik_service import get_mikrotik_service
from services.package_inventory import scan_time
from services.remediation_sources import CVE_PATTERN, correction_for_package, diagnosis_context
from services.wazuh_indexer import get_indexer_client
from services.wazuh_service import get_wazuh_service

logger = structlog.get_logger(__name__)


def _now():
    return datetime.now(timezone.utc)


def _result(status, summary, *pending):
    return dict(status=status, summary=summary, pending=list(pending))


def _unknown(reason):
    return _result("insufficient", "Faltan datos comparables.", reason)


def _inventory_gate(stamp, cutoff, max_age):
    when = scan_time(stamp)
    if not when or when > _now():
        return _unknown("Comprobar la fecha del escaneo en Syscollector.")
    if when <= cutoff:
        return _result("waiting", "El escaneo es anterior o igual a la referencia.",
                       "Esperar un escaneo posterior y volver a verificar.")
    if (_now() - when).total_seconds() > max_age:
        return _unknown("El escaneo ya perdió vigencia. Esperar el próximo inventario.")


async def _kernel(wazuh, agent_id, name, previous, packages, detections, cutoff, evidence):
    context = await wazuh.get_agent_cve_usage_context(agent_id, include_processes=False)
    release = context.get("kernel_release")
    stamp = context.get("os_scanned_at")
    evidence["kernel_scanned_at"] = stamp
    evidence["after"].append(f"Kernel en ejecución · {release or 'desconocido'}")
    gate = _inventory_gate(stamp, cutoff, 2 * get_settings().wazuh_syscollector_interval_seconds)
    if gate or not release:
        return gate or _unknown("Consultar la versión del kernel en ejecución.")

    def running(package, version):
        return classify_cve_usage({"package_name": package, "version": version}, context)["usage_status"] == "kernel_running"

    if any(running(name, v.get("version")) for v in previous):
        return _result("partial", "Cambió el paquete, pero sigue en uso la misma versión de kernel.",
                       "Comprobar el reinicio y la versión que arrancó.")
    active = [p for p in packages if running(p["name"], p["version"])]
    if not active:
        return _unknown("El kernel en ejecución no coincide con una imagen del inventario.")
    evidence["after"].append("Imagen instalada en uso · " + ", ".join(p["name"] for p in active))
    if any(hit.get("package_name") in {p["name"] for p in active} for hit in detections):
        return _result("partial", "La CVE también figura en la imagen en uso.",
                       "Revisar la detección de la imagen que arrancó.")
    return _result("corrected", "La imagen anterior fue retirada y el kernel activo coincide con otra imagen instalada.")


async def _cve(case, component, host, snapshot, cutoff, evidence, restart):
    cve, name = component
    evidence["rule"] = "Inventario posterior completo, estado de Wazuh y versión corregida o retirada del paquete."
    previous = [v for v in snapshot.get("cves", []) if v.get("cve_id") == cve and v.get("package") == name]
    if not name or not CVE_PATTERN.fullmatch(cve) or not previous or any(not v.get("version") for v in previous):
        return _unknown("Identificar la CVE y el paquete original.")
    wazuh = get_wazuh_service()
    inv = await wazuh.get_agent_packages(case.agent_id, refresh=True)
    stamp = inv.get("packages_scanned_at")
    evidence["scanned_at"] = stamp
    packages = inv.get("packages") or []
    if (inv.get("packages_status") not in ("current", "stale") or not packages
            or inv.get("packages_expected") != len(packages)):
        return _unknown("Obtener un inventario completo y fechado de paquetes.")
    current = [p for p in packages if p["name"] == name]
    versions = {p["version"] for p in current}
    evidence["after"].append(f"Syscollector · {name} · " + (", ".join(sorted(versions)[:32]) if current else "ausente"))
    gate = _inventory_gate(stamp, cutoff, 2 * get_settings().wazuh_syscollector_interval_seconds)
    if gate:
        return gate
    if inv["packages_status"] != "current":
        return _unknown("El escaneo perdió vigencia.")
    hits = await get_indexer_client().get_current_vulnerability_findings(cve_id=cve, agent_id=case.agent_id)
    if any(h.get("agent_id") != case.agent_id or h.get("cve_id") != cve or not h.get("package_name") for h in hits):
        return _unknown("El Indexer devolvió datos sin una asociación fiable al equipo y paquete.")
    matching = [h for h in hits if h["package_name"] == name]
    evidence["after"].append("Wazuh Indexer · " + ("detección activa" if matching else "sin detección para este paquete"))
    if matching:
        if not any(h.get("package_version") and h["package_version"] in versions for h in matching):
            return _unknown("Wazuh y Syscollector discrepan. Esperar la sincronización del índice.")
        return _result("persists", "Wazuh sigue informando la CVE en una versión instalada.",
                       "Revisar la versión detectada y el aviso del proveedor.")

    if (_platform(snapshot) != _platform(host) or snapshot.get("os_arch") != host.get("os_arch")
            or (not _platform(host)[1] and snapshot.get("os_version") != host.get("os_version"))
            or not host.get("os_arch") or not host.get("os_name") or host["os_name"] != snapshot.get("os_name")):
        return _unknown("Revisar la edición y arquitectura del sistema original y el actual.")
    if current:
        if len(current) > 32:
            return _unknown("Revisar manualmente las múltiples instalaciones del paquete.")
        context = await diagnosis_context(cve)
        fix = correction_for_package(snapshot, previous, context)
        if not fix:
            return _unknown("Confirmar una revisión corregida aplicable en el aviso del proveedor.")
        evidence["after"].append(f"{fix['provider']} · versión corregida {fix['fixed']}")
        evidence["source_url"] = next(s["url"] for s in context["sources"] if s["kind"] == fix["provider"])
        platform, release, code = _platform(host)
        rules = [r for r in context["rules"] if r["platform"] == platform and r["name"] == name
                 and (r.get("release") == release or (code and r.get("codename") == code))]
        states = {_match_package(p, rule, host["os_arch"].lower()) for p in current for rule in rules}
        if states != {"unaffected"}:
            return _unknown("La versión instalada no acredita la corrección aunque el índice dejó de informar la CVE.")
    else:
        formats = {(p.get("format") or "").lower() for p in packages}
        if any(not v.get("format") or v["format"].lower() not in formats for v in previous):
            return _unknown("Confirmar que el inventario sigue cubriendo el formato del paquete retirado.")
    if is_versioned_kernel_package(name):
        evidence["rule"] += " Comprobar además la imagen instalada y la que está en ejecución."
        return await _kernel(wazuh, case.agent_id, name, previous, packages, hits, cutoff, evidence)
    if name.startswith(("linux-image", "kernel-")):
        return _unknown("Identificar la imagen concreta y el kernel en ejecución.")
    evidence["rule"] += " Revisar el reinicio del servicio cuando corresponda."
    if restart == "unknown":
        return _result("partial", "Se acreditó la actualización o retirada del paquete.",
                       "Confirmar si el servicio requiere reinicio y si se realizó después del cambio.")
    evidence["restart"] = restart
    evidence["after"].append("Declaración del operador · " + (
        "reinicio posterior confirmado" if restart == "confirmed" else "el componente no requiere reinicio"))
    return _result("corrected", "Versión corregida o retirada comprobada, sin detección activa para el paquete.")


async def _ports(case, component, cutoff, evidence):
    evidence["rule"] = "Escaneo completo, vigente y posterior al cambio."
    data = await get_wazuh_service().get_agent_ports_snapshot(case.agent_id)
    evidence["scanned_at"] = data.get("scanned_at")
    if data.get("truncated") is not False or not isinstance(data.get("ports"), list):
        return _unknown("Completar el inventario de puertos de Syscollector.")
    gate = _inventory_gate(data.get("scanned_at"), cutoff, 3 * 3600)
    if gate:
        return gate
    evidence["after"].append(f"Syscollector · {len(data['ports'])} escuchas en el inventario completo")
    if case.kind == "coverage":
        return _result("corrected", "El inventario de puertos volvió a estar disponible y vigente.")
    address, protocol, port = component
    evidence["rule"] += f" Buscar {address} · {port}/{protocol}, incluyendo escuchas en todas las interfaces."
    for p in data["ports"]:
        if str(p["local_port"]) != port or p["protocol"].lower() != protocol:
            continue
        local = p.get("local_ip")
        if not local:
            return _unknown("Falta la interfaz de una escucha del mismo puerto.")
        if local == address or local in ("0.0.0.0", "::", "*") or address in ("0.0.0.0", "::", "*"):
            evidence["after"].append(f"Escucha actual · {local} · {port}/{protocol}")
            return _result("persists", "La escucha continúa en la interfaz o en una dirección general.",
                           "Revisar la configuración y el alcance de la escucha.")
    return _result("corrected", "La escucha ya no figura en la interfaz y protocolo seleccionados.")


async def _alerts(case, component, cutoff, evidence):
    end = _now()
    start = end - timedelta(hours=24)
    evidence["rule"] = "Comparar una ventana completa de 24 h posterior a la referencia, con telemetría disponible."
    if case.kind == "alert" and start <= cutoff:
        return _unknown("Esperar a que transcurran 24 h completas desde la referencia.")
    rule = component if case.kind == "alert" and component else None
    index = get_indexer_client()
    data = await index.get_agent_alert_summary(case.agent_id, start.isoformat(), end.isoformat())
    if data.get("truncated") is not False:
        return _unknown("El índice devolvió una ventana incompleta.")
    total = data["observed_count"]
    evidence["after"].append(f"Wazuh · {total} eventos del equipo en las últimas 24 h")
    if case.kind == "coverage":
        return _result("corrected", "El índice volvió a responder con una ventana completa.")
    if not total:
        return _unknown("No hay eventos que acrediten la continuidad de la telemetría.")
    if rule:
        data = await index.get_agent_alert_summary(case.agent_id, start.isoformat(), end.isoformat(), rule_id=rule)
        if data.get("truncated") is not False:
            return _unknown("Verificar la cobertura de la regla.")
        evidence["after"].append(f"Regla {rule} · {data['observed_count']} eventos")
    if data["max_level"] >= 8 or (not rule and total >= 200 and data["max_level"] >= 5):
        return _result("persists", "La señal volvió a superar el umbral en una ventana posterior.",
                       "Revisar la causa de los eventos.")
    return _unknown("La baja de eventos no prueba la corrección. Revisar la causa y la continuidad de la telemetría.")


async def _nat(case, component, host, snapshot, contact, evidence):
    evidence["rule"] = "Misma IP privada, única y reciente. Contrastar NAT y filtros de reenvío de MikroTik."
    ip = host.get("ip")
    if (not ip or ip != snapshot.get("ip") or not ipaddress.ip_address(ip).is_private
            or _now() - contact > timedelta(minutes=10)
            or not await get_wazuh_service().has_unique_agent_ip(case.agent_id, ip)):
        return _unknown("Confirmar la asignación actual de la IP antes de atribuir reglas al equipo.")
    router = get_mikrotik_service()
    nat, filters = await asyncio.gather(router.get_nat_rules(), router.get_firewall_rules())
    found = any(not n.get("disabled") and not n.get("invalid") and n.get("chain") == "dstnat"
                and n.get("to_addresses") == ip and
                [n.get(k) or "" for k in ("protocol", "dst_port", "to_ports", "in_interface")] == component for n in nat)
    forward = [f for f in filters if f.get("chain") == "forward" and not f.get("disabled")]
    evidence["after"].extend([f"Destino · {ip} · redirección {'presente' if found else 'no encontrada'}",
                              f"Reglas forward habilitadas · {len(forward)}"])
    for position, rule in enumerate(forward[:8], 1):
        evidence["after"].append(f"Orden {position} · {rule.get('action') or 'acción no informada'} · "
                                 f"{rule.get('protocol') or 'cualquier protocolo'} · "
                                 f"destino {rule.get('dst_address') or 'sin dirección indicada'}")
    pending = "Revisar manualmente el orden y las condiciones de las reglas. La accesibilidad externa sigue sin confirmar."
    return (_result("persists", "La redirección continúa configurada.", pending) if found else _unknown(pending))


async def _check(case, snapshot, evidence, restart):
    host = await get_wazuh_service().get_agent_detail(case.agent_id)
    component = json.loads(case.component)
    cutoff = scan_time(evidence["reference_at"])
    if not host or host.get("error") or host.get("id") != case.agent_id:
        return _unknown("No se pudo identificar al agente en Wazuh.")
    if host.get("date_add") and (not scan_time(host["date_add"])
                                 or scan_time(host["date_add"]) > scan_time(iso(case.first_seen))):
        return _unknown("El ID del agente fue registrado de nuevo. Revisar la identidad del equipo.")
    contact = scan_time(host.get("last_keep_alive"))
    evidence["contact_at"] = host.get("last_keep_alive")
    evidence["after"].append(f"Agente Wazuh · {host.get('status') or 'sin estado'}")
    if case.kind == "coverage" and component == "contact":
        evidence["rule"] = "Agente activo y contacto reciente posterior a la referencia."
        if host.get("status") in ("disconnected", "never_connected"):
            return _result("persists", "Wazuh sigue indicando que el agente está desconectado.",
                           "Revisar la comunicación del agente.")
    if (host.get("status") != "active" or not contact
            or not 0 <= (_now() - contact).total_seconds() <= get_settings().wazuh_agent_contact_max_age_seconds):
        return _unknown("Esperar un contacto vigente del agente posterior a la referencia.")
    if contact <= cutoff:
        if case.kind in ("cve", "port") or (case.kind == "coverage" and component == "ports"):
            return _result("waiting", "El último contacto aún no es posterior a la referencia.",
                           "Esperar un nuevo contacto y un escaneo posterior al cambio.")
        return _unknown("Esperar un contacto del agente posterior a la referencia.")
    if case.kind == "cve":
        return await _cve(case, component, host, snapshot, cutoff, evidence, restart)
    if case.kind == "port" or (case.kind == "coverage" and component == "ports"):
        return await _ports(case, component, cutoff, evidence)
    if case.kind == "nat":
        return await _nat(case, component, host, snapshot, contact, evidence)
    if case.kind == "alert" or (case.kind == "coverage" and component == "alerts"):
        return await _alerts(case, component, cutoff, evidence)
    if case.kind == "coverage" and component == "contact":
        return _result("corrected", "Se recuperó el contacto con el agente.")
    if case.kind == "coverage" and component == "cves":
        evidence["rule"] = "Lectura completa del índice de vulnerabilidades del agente."
        rows = await get_indexer_client().get_current_vulnerability_findings(agent_id=case.agent_id)
        evidence["after"].append(f"Indexer · {len(rows)} registros")
        return _result("corrected", "El índice volvió a responder. Este control solo evalúa la disponibilidad.")
    return _unknown("Este tipo de hallazgo requiere revisión manual.")


def present(row, case):
    return {"id": row.id, "run_id": row.run_id, "status": row.status, "checked_at": iso(row.checked_at),
            "intervention_at": iso(row.intervention_at), "current": (
                row.run_id == case.last_run_id and row.intervention_at == case.intervention_at),
            **row.evidence}


async def verification_history(db, case):
    rows = (await db.scalars(select(FindingVerification).filter_by(finding_id=case.id)
                             .order_by(FindingVerification.id.desc()))).all()
    return [present(row, case) for row in rows]


async def verify(db, case, restart="unknown"):
    run_id, changed = case.last_run_id, case.intervention_at
    snapshot = await stored_snapshot(db, run_id, case.agent_id)
    original = await db.scalar(select(FindingEvent).filter_by(finding_id=case.id, run_id=run_id))
    reference = max(case.last_seen, changed) if changed else case.last_seen
    evidence = dict(reference_at=iso(reference), observed_at=iso(case.last_seen),
                    rule="Comprobar identidad y contacto del agente antes de comparar evidencia.",
                    before=original.details.get("evidence", []) if original else [], after=[])
    try:
        if not snapshot or not original:
            outcome = _unknown("Falta la instantánea original del equipo.")
        else:
            outcome = await asyncio.wait_for(_check(case, snapshot, evidence, restart), timeout=75)
    except Exception as exc:
        logger.warning("verification_unavailable", finding_id=case.id, error=type(exc).__name__)
        outcome = _unknown("Una fuente no respondió o devolvió datos incompletos. Volver a verificar.")
    status = outcome.pop("status")
    evidence.update(outcome)
    await db.refresh(case)
    if (case.last_run_id, case.intervention_at) != (run_id, changed):
        raise ValueError("Cambió la evidencia del caso. Actualizá la ficha y volvé a verificar.")
    previous = await db.scalar(select(FindingVerification).filter_by(finding_id=case.id)
                               .order_by(FindingVerification.id.desc()).limit(1))
    if (previous and previous.run_id == run_id and previous.intervention_at == changed
            and evidence.get("scanned_at") and previous.status == status
            and {k: v for k, v in evidence.items() if k != "contact_at"}
            == {k: v for k, v in previous.evidence.items() if k != "contact_at"}):
        return {**present(previous, case), "reused": True}
    record = FindingVerification(finding_id=case.id, run_id=run_id, intervention_at=changed,
                                 status=status, evidence=evidence)
    db.add(record)
    if status == "corrected":
        case.observation = "not_reported"
    await db.flush()
    return present(record, case)
