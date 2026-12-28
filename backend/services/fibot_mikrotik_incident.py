"""Bounded incident timeline from retained MikroTik logs, current RouterOS and Wazuh alerts."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Literal
from uuid import uuid4

import structlog
from pydantic import Field, model_validator

from config import get_settings
from services.fibot_mikrotik import MikroTikRead, read_mikrotik
from services.fibot_mikrotik_history import MikroTikLogSearch, read_stored_mikrotik_logs, time_bounds
from services.fibot_queries import Arguments, Search, agent_counts, compile_search, index_search, result
from services.mikrotik_log_collector import iso_utc, router_key
from services.mikrotik_wan_snapshot import read_stored_wan_snapshots


logger = structlog.get_logger(__name__)
MIKROTIK_ALERT_RULE_IDS = ("110501", "110502", "110503", "110504")
LIVE_RESOURCES = (
    ("interfaces", "MikroTik · interfaces actuales", None,
     ("name", "type", "running", "disabled", "comment")),
    ("routes", "MikroTik · ruta IPv4 por defecto actual", "0.0.0.0/0",
     ("dst_address", "gateway", "gateway_status", "active", "disabled", "distance", "routing_mark")),
    ("system_resource", "MikroTik · recursos actuales", None,
     ("uptime", "cpu_percent", "temperature", "board_name", "version")),
    ("dhcp_clients", "MikroTik · clientes DHCP actuales", None,
     ("interface", "status", "address", "gateway", "dhcp_server", "expires_after",
      "primary_dns", "secondary_dns", "disabled", "add_default_route", "use_peer_dns")),
    ("pppoe_clients", "MikroTik · clientes PPPoE actuales", None,
     ("name", "interface", "status", "running", "disabled", "add_default_route", "use_peer_dns")),
    ("dns_settings", "MikroTik · DNS actual", None,
     ("servers", "dynamic_servers", "doh_enabled", "verify_doh_cert", "allow_remote_requests")),
)
WAN_HISTORY_NAMES = {
    "dhcp_clients": "MikroTik · muestras DHCP cliente",
    "pppoe_clients": "MikroTik · muestras PPPoE",
    "dns_settings": "MikroTik · muestras DNS",
    "routes": "MikroTik · muestras ruta por defecto",
}


class MikroTikIncidentInvestigation(Arguments):
    period: Literal["5m", "15m", "1h", "24h", "7d", "hoy", "ayer"] | None = Field(
        None, description="Ventana histórica; sin otro tiempo se usan los últimos 15 minutos.")
    start: datetime | None = Field(None, description="Inicio inclusivo con zona horaria de un intervalo explícito.")
    end: datetime | None = Field(None, description="Fin exclusivo con zona horaria de un intervalo explícito.")
    incident_minutes_ago: int | None = Field(
        None, ge=0, le=43200, description="Para 'hace N minutos': centro de la investigación N minutos antes de ahora.")
    context_minutes: int = Field(5, ge=1, le=60, description="Minutos antes y después del centro, solo con incident_minutes_ago.")
    limit: int = Field(10, ge=1, le=20, description="Máximo de evidencias por fuente mostradas a Fibot.")

    @model_validator(mode="after")
    def valid_time(self):
        if self.incident_minutes_ago is not None:
            if self.period is not None or self.start is not None or self.end is not None:
                raise ValueError("Usá incident_minutes_ago o period/start/end, no ambos")
        else:
            if self.context_minutes != 5:
                raise ValueError("context_minutes requiere incident_minutes_ago")
            search = MikroTikLogSearch(period=self.period, start=self.start, end=self.end, limit=1)
            if search.start and not timedelta(0) < search.end - search.start <= timedelta(days=31):
                raise ValueError("La investigación con Wazuh admite hasta 31 días")
        return self


def incident_bounds(q: MikroTikIncidentInvestigation, anchor: datetime) -> tuple[datetime, datetime]:
    if q.incident_minutes_ago is not None:
        if anchor.tzinfo is None:
            raise ValueError("La hora de referencia requiere zona horaria")
        center = anchor - timedelta(minutes=q.incident_minutes_ago)
        start = center - timedelta(minutes=q.context_minutes)
        end = min(anchor, center + timedelta(minutes=q.context_minutes))
        if end <= start:
            raise ValueError("Intervalo de incidente vacío")
        search = MikroTikLogSearch(start=start, end=end, limit=1)
    else:
        search = MikroTikLogSearch(period=(q.period or "15m") if q.start is None else None,
                                  start=q.start, end=q.end, limit=1)
    return time_bounds(search, anchor)


def _source(name: str, status: str, count: int | None = None, shown: int = 0,
            note: str = "", coverage: dict | None = None) -> dict:
    return {"name": name, "status": status, "total_documents": count, "shown": shown,
            "note": note, "coverage": coverage or {}}


def _row(source: str, when: str | None, time_kind: str, details: dict) -> dict:
    return {"fuente": source, "momento": when, "tipo_hora": time_kind, "datos": details}


def _moment_key(row: dict) -> datetime:
    if not isinstance(row.get("momento"), str):
        return datetime.max.replace(tzinfo=timezone.utc)
    try:
        value = datetime.fromisoformat(row["momento"].replace("Z", "+00:00"))
        return value.astimezone(timezone.utc) if value.tzinfo else value.replace(tzinfo=timezone.utc)
    except ValueError:
        return datetime.max.replace(tzinfo=timezone.utc)


def _log_signal(row: dict) -> str | None:
    message = row["message"].lower()
    topics = set(row["topics"].lower().split(","))
    if "system" in topics and message.startswith("router rebooted without proper shutdown"):
        return "reinicio_no_ordenado"
    if "interface" in topics and message.endswith(" link down"):
        return "enlace_caido"
    if "interface" in topics and " link up" in message:
        return "enlace_levantado"
    if message.startswith("login failure for user ") or message.endswith(" authentication failed"):
        return "acceso_fallido"
    if message.startswith("denied winbox/dude connect from "):
        return "conexion_rechazada"
    return None


def _selected_logs(rows: list[dict], limit: int) -> list[dict]:
    priority = {"reinicio_no_ordenado": 5, "enlace_caido": 4, "enlace_levantado": 3,
                "acceso_fallido": 2, "conexion_rechazada": 1}
    ranked = sorted(rows, key=lambda row: (priority.get(_log_signal(row), 0), row["event_at"]), reverse=True)
    return sorted(ranked[:limit], key=lambda row: (row["event_at"], row["sequence"]))


async def investigate_mikrotik_incident(q: MikroTikIncidentInvestigation, agents: list[str], anchor: datetime, *,
                                        history_reader=None, wan_reader=None, mikrotik_reader=None, wazuh_reader=None,
                                        settings=None, step=None) -> dict:
    """Expose evidence and coverage, without declaring a cause from coincident events."""
    history_reader = history_reader or read_stored_mikrotik_logs
    wan_reader = wan_reader or read_stored_wan_snapshots
    mikrotik_reader = mikrotik_reader or read_mikrotik
    wazuh_reader = wazuh_reader or index_search
    settings = settings or get_settings()
    start, end = incident_bounds(q, anchor)
    utc_start, utc_end = start.replace(tzinfo=timezone.utc), end.replace(tzinfo=timezone.utc)
    sources: list[dict] = []
    event_rows: list[dict] = []
    current_rows: list[dict] = []
    signals: list[dict] = []
    failures: list[str] = []

    name = "MikroTik · logs locales"
    try:
        history_query = MikroTikLogSearch(start=utc_start, end=utc_end, limit=50)
        history = await history_reader(history_query, anchor)
        candidates = {row["sequence"]: row for row in history["rows"]}
        focus_failed = False
        if history.get("truncated"):
            for topic in ("system", "interface"):
                try:
                    focus = await history_reader(MikroTikLogSearch(start=utc_start, end=utc_end,
                                                                    topic=topic, limit=50), anchor)
                    candidates.update({row["sequence"]: row for row in focus["rows"]})
                except Exception as exc:
                    logger.warning("fibot_incident_focus_failed", topic=topic, error_type=type(exc).__name__)
                    focus_failed = True
        chosen = _selected_logs(list(candidates.values()), q.limit)
        for row in chosen:
            signal = _log_signal(row)
            details = {key: row[key] for key in ("sequence", "topics", "message", "received_at", "srcip") if key in row}
            if signal:
                details["señal"] = signal
                signals.append({"fuente": name, "momento": row["event_at"], "señal": signal,
                                "sequence": row["sequence"], "message": row["message"]})
            event_rows.append(_row(name, row["event_at"], row["time_basis"], details))
        coverage = history["coverage"]
        stale = bool(coverage.get("last_success_at") and
                     datetime.fromisoformat(coverage["last_success_at"].replace("Z", "+00:00"))
                     < utc_end - timedelta(seconds=max(60, 3 * getattr(settings, "mikrotik_log_poll_seconds", 30))))
        partial = (bool(history.get("error_parcial")) or bool(coverage.get("gaps_in_window")) or
                   not coverage.get("collector_enabled", False) or
                   not coverage.get("within_retention", True) or not coverage.get("last_success_at") or
                   stale or history.get("truncated", False) or focus_failed)
        status = ("not_checked" if not coverage.get("last_success_at") and not history["total_documents"] else
                  "partial" if partial else "observed" if history["total_documents"] else "no_matches")
        note = history["scope"] + " Muestra priorizada por señales; no representa todos los mensajes."
        if history.get("truncated"):
            note += " La lectura general se limitó a 50 eventos; se consultaron además system e interface."
        if focus_failed:
            note += " Una lectura adicional por tema falló."
        sources.append(_source(name, status, history["total_documents"], len(chosen), note, coverage))
        if history.get("error_parcial"):
            failures.append(name + ": " + history["error_parcial"])
        if focus_failed:
            failures.append(name + ": lectura adicional por tema incompleta")
    except Exception as exc:
        logger.warning("fibot_incident_source_failed", source="mikrotik_history", error_type=type(exc).__name__)
        sources.append(_source(name, "error", note="Histórico local no disponible."))
        failures.append(name)

    try:
        wan_history = await wan_reader(start, end, anchor, limit=q.limit)
        for item in wan_history["sources"]:
            name = WAN_HISTORY_NAMES[item["resource"]]
            for snapshot in item["rows"]:
                event_rows.append(_row(name, snapshot["sampled_at"], "muestra local",
                                       {"estado_lectura": snapshot["read_status"],
                                        "filas": snapshot["rows"], "total_filas": snapshot["total_rows"],
                                        "truncado": snapshot["truncated"],
                                        "hueco_previo_segundos": snapshot["gap_seconds"],
                                        "cambio": snapshot["changed"]}))
            for transition in item.get("transitions", []):
                signal = {"fuente": name, "momento": transition["hasta"], **transition}
                signals.append(signal)
                event_rows.append(_row(name, transition["hasta"], "cambio entre muestras",
                                       {"señal": transition["señal"], "desde": transition["desde"],
                                        "hasta": transition["hasta"],
                                        "identificador": transition.get("identificador"),
                                        "anterior": transition["anterior"], "actual": transition["actual"],
                                        "cobertura_incompleta": transition["cobertura_incompleta"]}))
            sources.append(_source(name, item["status"], item["total_documents"], len(item["rows"]),
                                   item["scope"], item["coverage"]))
            if item["status"] == "error":
                failures.append(name)
    except Exception as exc:
        logger.warning("fibot_incident_source_failed", source="wan_history", error_type=type(exc).__name__)
        for name in WAN_HISTORY_NAMES.values():
            sources.append(_source(name, "error", note="No se pudieron leer las muestras locales WAN/DNS."))
            failures.append(name)

    for resource, name, destination, fields in LIVE_RESOURCES:
        try:
            query = MikroTikRead(resource=resource, destination=destination, limit=50)
            live = await mikrotik_reader(query)
            rows = live["rows"]
            if resource == "interfaces":
                rows = sorted(rows, key=lambda row: (bool(row.get("running")), row.get("name", "")))
            for item in rows[:q.limit]:
                current_rows.append(_row(name, live["fetched_at"], "consulta actual",
                                         {key: item[key] for key in fields if key in item}))
            note = live["scope"] + " No reconstruye el estado durante el incidente."
            if not live["total_documents"] and resource in ("dhcp_clients", "pppoe_clients"):
                note += " No hay clientes configurados en este menú; el acceso WAN puede usar otro método."
            if not live["total_documents"] and resource == "dns_settings":
                note += " El router no devolvió una fila DNS; su configuración no quedó comprobada."
            status = ("partial" if live["truncated"] else "observed" if live["total_documents"] else
                      "not_applicable" if resource in ("dhcp_clients", "pppoe_clients") else
                      "not_checked" if resource == "dns_settings" else "no_matches")
            sources.append(_source(name, status,
                                   live["total_documents"], min(len(rows), q.limit), note,
                                   {"fetched_at": live["fetched_at"], "truncated": live["truncated"]}))
        except Exception as exc:
            logger.warning("fibot_incident_source_failed", source=resource, error_type=type(exc).__name__)
            sources.append(_source(name, "error", note="No se pudo leer el estado actual del router."))
            failures.append(name)

    name = "Wazuh · alertas MikroTik"
    if not agents:
        sources.append(_source(name, "not_checked", note="Seleccioná el agente Wazuh del host exportador para consultar alertas."))
    else:
        try:
            query = Search(source="alerts", group="documents", start=utc_start, end=utc_end, limit=q.limit)
            index, body = compile_search(query, agents, anchor, settings.fibot_alert_time_field)
            body["query"]["bool"]["filter"].append({"terms": {"rule.id": list(MIKROTIK_ALERT_RULE_IDS)}})
            body["query"]["bool"]["filter"].append({"term": {"data.router": router_key(settings)}})
            body["_source"] = list(dict.fromkeys([*body["_source"], "data.integration", "data.router",
                                                   "data.sequence", "data.topics", "data.message"]))
            query_id = str(uuid4())
            if step:
                await step("Consulta a Wazuh", {"query_id": query_id, "source": "mikrotik_alerts", "index": index,
                                                "body": body, "params": {"allow_no_indices": False,
                                                                          "allow_partial_search_results": False},
                                                "devtools": f"POST /{index}/_search\n"
                                                + json.dumps(body, ensure_ascii=False, indent=2)})
            raw = await wazuh_reader(index, body)
            found = result(query, raw)
            if step:
                await step("Respuesta de Wazuh", {"query_id": query_id, "total": raw["hits"]["total"],
                                                  "shards": raw.get("_shards"), "took_ms": raw.get("took")})
            for item in found["rows"]:
                details = {key: item[key] for key in ("agent.id", "agent.name", "rule.id", "rule.level",
                             "rule.description", "data.router", "data.sequence", "data.topics",
                             "data.message", "data.srcip") if key in item}
                timestamp = item.get(settings.fibot_alert_time_field) or item.get("timestamp")
                event_rows.append(_row(name, timestamp, "alerta Wazuh", details))
            note = (f"Solo reglas {', '.join(MIKROTIK_ALERT_RULE_IDS)} del router configurado, "
                    f"en {len(agents)} agentes seleccionados. "
                    "Cero alertas no comprueba que el agente, las reglas o la ingesta estén activos.")
            sources.append(_source(name, "observed" if found["total_documents"] else "no_matches",
                                   found["total_documents"], len(found["rows"]), note,
                                   {"selected_agents": len(agents), "agents_sample": agents[:10],
                                              "agent_counts": agent_counts(raw, agents),
                                    "time_field": settings.fibot_alert_time_field, "query_id": query_id}))
        except Exception as exc:
            logger.warning("fibot_incident_source_failed", source="wazuh_alerts", error_type=type(exc).__name__)
            sources.append(_source(name, "error", note="No se pudo consultar Wazuh o la respuesta fue incompleta."))
            failures.append(name)

    event_rows.sort(key=lambda row: (_moment_key(row), row["fuente"]))
    signals.sort(key=lambda item: (_moment_key(item), item["fuente"]))
    counts = [item["total_documents"] for item in sources if item["total_documents"] is not None]
    scope = ("Logs, muestras locales WAN/DNS y alertas corresponden a la ventana; interfaces, ruta, recursos, clientes DHCP/PPPoE y DNS son lecturas actuales. "
             "Se muestran muestras acotadas, priorizando señales en los logs. El total suma registros de "
             "fuentes diferentes, no incidentes únicos. Coincidencia temporal no demuestra causa. "
             "Sin eventos no se descarta un corte: puede faltar cobertura o instrumentación.")
    if not agents:
        scope += " Wazuh no se consultó porque no hay agentes seleccionados."
    if failures:
        scope += " Fuentes incompletas: " + ", ".join(failures) + "."
    data = {"source": "Investigación temporal MikroTik", "resource": "mikrotik_incident", "group": "documents",
            "window": {"event_at": {"gte": iso_utc(start), "lt": iso_utc(end)}},
            "scope": scope, "sources": sources, "signals": signals, "rows": event_rows + current_rows,
            "total_documents": sum(counts),
            "truncated": any(item["total_documents"] is not None and item["total_documents"] > item["shown"]
                             for item in sources)}
    if failures:
        data["error_parcial"] = "Investigación incompleta: " + ", ".join(failures)
    return data
