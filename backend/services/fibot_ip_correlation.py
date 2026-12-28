"""Read-only IP investigation across local MikroTik and selected Wazuh sources."""

from __future__ import annotations

import ipaddress
from datetime import datetime, timedelta, timezone
from typing import Literal
from uuid import uuid4

import httpx
import structlog
from pydantic import Field, field_validator, model_validator

from config import get_settings
from services.fibot_mikrotik import MikroTikRead, read_mikrotik
from services.fibot_mikrotik_history import MikroTikLogSearch, read_stored_mikrotik_logs, time_bounds
from services.fibot_queries import Arguments, Search, agent_counts, compile_search, index_search, result
from services.mikrotik_log_collector import iso_utc
from services.ip_reputation import get_reputation_service


logger = structlog.get_logger(__name__)


class IPInvestigation(Arguments):
    ip: str = Field(description="IP exacta que se quiere investigar, IPv4 o IPv6.")
    period: Literal["5m", "15m", "1h", "24h", "7d", "hoy", "ayer"] | None = Field(
        None, description="Ventana común para logs y Wazuh; por defecto, 24 h.")
    start: datetime | None = Field(None, description="Inicio inclusivo con zona horaria para un intervalo explícito.")
    end: datetime | None = Field(None, description="Fin exclusivo con zona horaria para un intervalo explícito.")
    limit: int = Field(5, ge=1, le=10, description="Máximo de ejemplos por fuente.")
    summary_page: int = Field(1, ge=1, le=200, description="Página de grupos HTTP por dominio, ruta, método, estado y agente; 500 grupos por página.")

    @field_validator("ip")
    @classmethod
    def valid_ip(cls, value):
        return str(ipaddress.ip_address(value))

    @model_validator(mode="after")
    def valid_interval(self):
        MikroTikLogSearch(ip=self.ip, period=self.period, start=self.start, end=self.end, limit=self.limit)
        if self.start and self.end and not timedelta(0) < self.end - self.start <= timedelta(days=31):
            raise ValueError("El cruce con Wazuh requiere un intervalo mayor a cero y de hasta 31 días")
        return self


def _source(name: str, status: str, *, count: int | None = None, shown: int = 0,
            note: str = "", coverage: dict | None = None) -> dict:
    return {"name": name, "status": status, "total_documents": count,
            "shown": shown, "note": note, "coverage": coverage or {}}


def _evidence(source: str, when: str | None, time_kind: str, details: dict) -> dict:
    return {"fuente": source, "momento": when, "tipo_hora": time_kind, "datos": details}


async def investigate_ip(q: IPInvestigation, agents: list[str], anchor: datetime, *,
                         history_reader=None, mikrotik_reader=None, wazuh_reader=None,
                         settings=None, step=None) -> dict:
    """Keep each source's outcome separate; a failure never becomes a zero count."""
    history_reader = history_reader or read_stored_mikrotik_logs
    mikrotik_reader = mikrotik_reader or read_mikrotik
    wazuh_reader = wazuh_reader or index_search
    settings = settings or get_settings()
    history_query = MikroTikLogSearch(ip=q.ip, period=q.period, start=q.start, end=q.end, limit=q.limit)
    start, end = time_bounds(history_query, anchor)
    utc_start, utc_end = start.replace(tzinfo=timezone.utc), end.replace(tzinfo=timezone.utc)
    sources: list[dict] = []
    rows: list[dict] = []
    failures: list[str] = []
    access_summary: list[dict] = []
    access_summary_complete = True
    access_groups = 0

    history_name = "MikroTik · logs locales"
    try:
        history = await history_reader(history_query, anchor)
        history_rows = history["rows"]
        rows.extend(_evidence(history_name, row["event_at"], row["time_basis"],
                              {"topics": row["topics"], "message": row["message"],
                               "sequence": row["sequence"], **({"srcip": row["srcip"]} if "srcip" in row else {})})
                    for row in history_rows)
        coverage = history["coverage"]
        status = ("partial" if history.get("error_parcial") else
                  "observed" if history["total_documents"] else
                  "not_checked" if not coverage["last_success_at"] else
                  "partial" if coverage.get("gaps_in_window") or not coverage.get("within_retention", True)
                  or not coverage.get("collector_enabled", True) else "no_matches")
        sources.append(_source(history_name, status, count=history["total_documents"],
                               shown=len(history_rows), note=history["scope"], coverage=coverage))
        if history.get("error_parcial"):
            failures.append(history_name + ": " + history["error_parcial"])
    except Exception as exc:
        logger.warning("fibot_ip_source_failed", source="mikrotik_history", error_type=type(exc).__name__)
        sources.append(_source(history_name, "error", note="Histórico local no disponible."))
        failures.append(history_name)

    for resource, name, fields in (
        ("dhcp_leases", "MikroTik · DHCP actual",
         ("address", "mac-address", "host-name", "status", "server", "expires-after", "last-seen")),
        ("arp", "MikroTik · ARP actual", ("address", "mac-address", "interface", "dynamic", "complete")),
    ):
        if ipaddress.ip_address(q.ip).version != 4:
            sources.append(_source(name, "not_applicable", note="Esta lectura de RouterOS admite solo IPv4."))
            continue
        try:
            live = await mikrotik_reader(MikroTikRead(resource=resource, ip=q.ip, limit=q.limit))
            live_rows = live["rows"]
            rows.extend(_evidence(name, live["fetched_at"], "consulta actual",
                                  {key: row[key] for key in fields if key in row}) for row in live_rows)
            sources.append(_source(name, "observed" if live["total_documents"] else "no_matches",
                                   count=live["total_documents"], shown=len(live_rows),
                                   note=live["scope"] + " La IP puede cambiar de equipo con el tiempo.",
                                   coverage={"fetched_at": live["fetched_at"]}))
        except Exception as exc:
            logger.warning("fibot_ip_source_failed", source=resource, error_type=type(exc).__name__)
            sources.append(_source(name, "error", note="No se pudo consultar el estado actual del router."))
            failures.append(name)

    for resource, name in (("alerts", "Wazuh · alertas"), ("archives", "Wazuh · accesos NPM")):
        if not agents:
            sources.append(_source(name, "not_checked", note="Seleccioná agentes Wazuh para consultar esta fuente."))
            continue
        try:
            query = Search(source=resource, group="documents", ips=[q.ip], start=utc_start,
                           end=utc_end, limit=q.limit)
            index, body = compile_search(query, agents, anchor, settings.fibot_alert_time_field)
            query_id = str(uuid4())
            if step:
                await step("Consulta a Wazuh", {"query_id": query_id, "source": resource, "index": index,
                                                "body": body, "params": {"allow_no_indices": False,
                                                                          "allow_partial_search_results": False}})
            raw = await wazuh_reader(index, body)
            found = result(query, raw)
            if step:
                await step("Respuesta de Wazuh", {"query_id": query_id, "total": raw["hits"]["total"],
                                                  "shards": raw.get("_shards"), "took_ms": raw.get("took")})
            for item in found["rows"]:
                timestamp = item.get("timestamp") or item.get(settings.fibot_alert_time_field)
                if resource == "alerts":
                    details = {key: item[key] for key in ("agent.id", "agent.name", "rule.id", "rule.level",
                                                         "rule.description", "data.srcip", "location") if key in item}
                else:
                    details = {key: item[key] for key in ("agent.id", "agent.name", "data.http_method",
                                                         "data.http_host", "data.url", "data.http_status",
                                                         "data.srcip", "location") if key in item}
                rows.append(_evidence(name, timestamp, "evento Wazuh", details))
            note = (f"Solo alertas de {len(agents)} agentes seleccionados con data.srcip exacta." if resource == "alerts"
                    else f"Solo accesos NPM de {len(agents)} agentes seleccionados con data.srcip exacta; no son todos los archivos Wazuh.")
            sources.append(_source(name, "observed" if found["total_documents"] else "no_matches",
                                   count=found["total_documents"], shown=len(found["rows"]), note=note,
                                   coverage={"selected_agents": len(agents), "agents_sample": agents[:10],
                                              "agent_counts": agent_counts(raw, agents),
                                             "time_field": "timestamp" if resource == "archives"
                                             else settings.fibot_alert_time_field}))
            if resource == "archives" and found["total_documents"]:
                summary_body = {**body, "size": 0, "track_total_hits": True}
                summary_body.pop("sort", None)
                summary_body["aggs"] = {"groups": {"composite": {"size": 500, "sources": [
                    {"agent": {"terms": {"field": "agent.id"}}},
                    {"host": {"terms": {"field": "data.http_host", "missing_bucket": True}}},
                    {"url": {"terms": {"field": "data.url", "missing_bucket": True}}},
                    {"method": {"terms": {"field": "data.http_method", "missing_bucket": True}}},
                    {"status": {"terms": {"field": "data.http_status", "missing_bucket": True}}},
                ]}, "aggs": {"first": {"min": {"field": "timestamp"}},
                              "last": {"max": {"field": "timestamp"}}}}}
                processed = 0
                after = None
                try:
                    while True:
                        if after:
                            summary_body["aggs"]["groups"]["composite"]["after"] = after
                        try:
                            page = await wazuh_reader(index, summary_body)
                        except httpx.HTTPStatusError as exc:
                            # Retry a mapping mismatch once. Transport, quota and authentication failures are final.
                            detail = exc.response.text[:4096].lower()
                            if (processed or exc.response.status_code != 400 or "data.url" not in detail
                                    or not any(word in detail for word in ("fielddata", "keyword", "aggregat"))):
                                raise
                            summary_body["aggs"]["groups"]["composite"]["sources"][2]["url"]["terms"]["field"] = "data.url.keyword"
                            page = await wazuh_reader(index, summary_body)
                        groups = page.get("aggregations", {}).get("groups", {})
                        buckets = groups.get("buckets", [])
                        if not buckets and processed == 0:
                            access_summary_complete = False
                            failures.append("Resumen de rutas NPM")
                        processed += len(buckets)
                        for bucket in buckets:
                            access_groups += 1
                            if (q.summary_page - 1) * 500 < access_groups <= q.summary_page * 500:
                                access_summary.append({**bucket["key"], "peticiones": bucket["doc_count"],
                                    "primera": bucket.get("first", {}).get("value_as_string"),
                                    "ultima": bucket.get("last", {}).get("value_as_string")})
                        after = groups.get("after_key")
                        if not after or not buckets:
                            break
                        if processed >= 100_000:
                            access_summary_complete = False
                            break
                except Exception as exc:
                    logger.warning("fibot_ip_summary_failed", error_type=type(exc).__name__)
                    access_summary_complete = False
                    failures.append("Resumen de rutas NPM")
        except Exception as exc:
            logger.warning("fibot_ip_source_failed", source="wazuh_" + resource, error_type=type(exc).__name__)
            sources.append(_source(name, "error", note="No se pudo consultar el Indexer o la respuesta fue incompleta."))
            failures.append(name)

    if ipaddress.ip_address(q.ip).is_global:
        try:
            reputation = await get_reputation_service().lookup(q.ip)
            for key, label in (("abuseipdb", "AbuseIPDB"), ("virustotal", "VirusTotal")):
                info = reputation["sources"].get(key) or {}
                status = "observed" if info.get("ok") else "error" if info.get("configured") else "not_checked"
                sources.append(_source(label, status, note=info.get("error") or "Reputación pública consultada",
                                       coverage={"fetched_at": reputation.get("checked_at")}))
                rows.append(_evidence(label, reputation.get("checked_at"), "consulta externa", info))
        except Exception as exc:
            logger.warning("fibot_ip_reputation_failed", error_type=type(exc).__name__)
            sources.append(_source("Reputación pública", "error", note="No se pudo consultar."))
            failures.append("Reputación pública")

    counts = [source["total_documents"] for source in sources if source["total_documents"] is not None]
    scope = ("Cruce por IP exacta. Logs y Wazuh usan el intervalo indicado; DHCP y ARP muestran solo estado actual. "
             "La misma IP en dos fuentes no demuestra que se trate del mismo equipo o incidente. "
             "El total suma registros de fuentes distintas, no incidentes únicos. "
             "La ausencia de coincidencias no garantiza cobertura.")
    if not agents:
        scope += " Wazuh no se consultó porque no hay agentes seleccionados."
    if failures:
        scope += " Fuentes con error o búsqueda incompleta: " + ", ".join(failures) + "."
    data = {"source": "Cruce por IP", "resource": "ip_correlation", "group": "documents", "ip": q.ip,
            "window": {"event_at": {"gte": iso_utc(start), "lt": iso_utc(end)}},
            "scope": scope, "sources": sources, "rows": rows,
            "access_summary": access_summary, "access_summary_complete": access_summary_complete,
            "access_summary_page": q.summary_page,
            "access_summary_next_page": q.summary_page + 1 if access_groups > q.summary_page * 500 else None,
            "access_summary_truncated": access_groups > len(access_summary),
            "total_documents": sum(counts), "truncated": any(
                source["total_documents"] is not None and source["total_documents"] > source["shown"]
                for source in sources)}
    if failures:
        data["error_parcial"] = "Cruce incompleto: " + ", ".join(failures)
    return data
