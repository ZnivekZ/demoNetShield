"""Paginated NPM access aggregation with local GeoIP classification."""

from __future__ import annotations

import ipaddress
from datetime import datetime, timedelta, timezone

from pydantic import Field, model_validator

from services.fibot_queries import Arguments, Search, agent_counts, compile_search, index_search
from services.geoip_service import GeoIPService


class ForeignIPs(Arguments):
    minutes: int = Field(10, ge=1, le=1440)
    start: datetime | None = None
    end: datetime | None = None
    home_country: str = Field("AR", pattern=r"^[A-Z]{2}$")
    limit: int = Field(500, ge=1, le=500)
    page: int = Field(1, ge=1, le=200)

    @model_validator(mode="after")
    def valid_window(self):
        if bool(self.start) != bool(self.end):
            raise ValueError("Se necesitan inicio y fin juntos")
        if self.start and (not self.start.tzinfo or not self.end.tzinfo or
                           not timedelta(0) < self.end - self.start <= timedelta(days=31)):
            raise ValueError("Intervalo inválido o mayor a 31 días")
        return self


async def list_foreign_ips(q: ForeignIPs, agents: list[str], anchor: datetime) -> dict:
    if not agents:
        raise ValueError("Seleccioná explícitamente los agentes Wazuh a consultar")
    start = q.start or anchor - timedelta(minutes=q.minutes)
    end = q.end or anchor
    query = Search(source="archives", group="documents", start=start, end=end, limit=1)
    index, body = compile_search(query, agents, anchor)
    window = next(f["range"] for f in body["query"]["bool"]["filter"] if "range" in f)
    body["size"] = 0
    body.pop("sort", None)
    body["aggs"] = {**body.get("aggs", {}), "groups": {"composite": {"size": 500, "sources": [
        {"ip": {"terms": {"field": "data.srcip"}}},
        {"agent": {"terms": {"field": "agent.id"}}},
        {"host": {"terms": {"field": "data.http_host", "missing_bucket": True}}},
    ]}, "aggs": {"first": {"min": {"field": "timestamp"}},
                  "last": {"max": {"field": "timestamp"}}}}}
    rows = []
    foreign_count = 0
    unknown_count = 0
    processed = 0
    after = None
    total_accesses = None
    counts = {}
    complete = True
    while True:
        if after:
            body["aggs"]["groups"]["composite"]["after"] = after
        raw = await index_search(index, body)
        total = raw["hits"]["total"]
        if isinstance(total, dict) and total.get("relation", "eq") != "eq":
            raise ValueError("El Indexer no devolvió un total exacto")
        if total_accesses is None:
            counts = agent_counts(raw, agents)
            total_accesses = total.get("value") if isinstance(total, dict) else total
        groups = raw.get("aggregations", {}).get("groups", {})
        buckets = groups.get("buckets", [])
        for bucket in buckets:
            processed += 1
            key = bucket["key"]
            try:
                ip = ipaddress.ip_address(key["ip"])
            except (ValueError, TypeError, KeyError):
                continue
            if not ip.is_global:
                continue
            geo = GeoIPService.lookup(str(ip))
            country = geo.get("country_code") or ""
            if not country:
                unknown_count += 1
                continue
            if country == q.home_country:
                continue
            foreign_count += 1
            if (q.page - 1) * q.limit < foreign_count <= q.page * q.limit:
                rows.append({"ip": str(ip), "pais": country,
                             "pais_nombre": geo.get("country_name"), "agente": key.get("agent"),
                             "dominio_solicitado": key.get("host"), "peticiones": bucket["doc_count"],
                             "primera_actividad": bucket.get("first", {}).get("value_as_string"),
                             "ultima_actividad": bucket.get("last", {}).get("value_as_string")})
        after = groups.get("after_key")
        if not after or not buckets:
            break
        if processed >= 100_000:
            complete = False
            break
    return {"source": "archives", "resource": "foreign_ips", "group": "documents",
            "rows": rows, "total_documents": total_accesses, "agent_counts": counts,
            "foreign_groups": foreign_count, "unknown_country_groups": unknown_count,
            "page": q.page, "next_page": q.page + 1 if foreign_count > q.page * q.limit else None,
            "truncated": not complete or foreign_count > len(rows),
            "window": window,
            "scope": f"Accesos NPM de {len(agents)} agentes seleccionados; país de referencia {q.home_country}. "
                     f"Página {q.page}, hasta {q.limit} grupos. El dominio solicitado puede diferir del servidor final; GeoIP es una estimación. "
                     + ("Agrupación completa." if complete else "Agrupación incompleta por límite de seguridad."),
            "geoip_available": GeoIPService.get_db_status()["city_db"]["loaded"]}
