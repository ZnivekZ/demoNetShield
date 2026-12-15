"""Read-only proxy observability over Wazuh Archives and Alerts.

The Indexer does the aggregation. NetShield only merges small buckets from
different decoded log formats and never treats an alert as an HTTP request.
"""
from __future__ import annotations

import asyncio
import httpx
import ipaddress
import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import select

from config import get_settings
from database import async_session_factory
from models.agent_category_override import AgentCategoryOverride
from services.fibot_queries import index_search
from services.wazuh_service import get_wazuh_service

ARCHIVES = "wazuh-archives-*"
ALERTS = "wazuh-alerts-4.x-*"
FIELD_OPTIONS = {
    "domain": ("http_host", "vhost", "virtual_host", "server_name", "hostname"),
    "status": ("http_status", "status", "status_code"),
    "ip": ("srcip", "src_ip", "client_ip", "remote_addr"),
    "url": ("url", "uri", "request_uri"),
    "method": ("http_method", "method"),
    "upstream": ("upstream_status",),
}
_source_cache: tuple[datetime, dict[str, Any]] | None = None
_historical_source_cache: tuple[datetime, dict[str, Any]] | None = None
_source_lock = asyncio.Lock()
_historical_source_lock = asyncio.Lock()
_catalog_cache: tuple[datetime, dict[str, Any]] | None = None
_catalog_lock = asyncio.Lock()
_overview_cache: dict[int, tuple[datetime, dict[str, Any]]] = {}
_overview_lock = asyncio.Lock()
_ip_cache: dict[int, tuple[datetime, dict[str, Any]]] = {}
_ip_lock = asyncio.Lock()


def domain_name(value: str) -> str:
    value = value.strip().lower().rstrip(".")
    if value.startswith("[") or value in {"", "-", "localhost", "sin identificar"}:
        return ""
    return value.rsplit(":", 1)[0] if value.count(":") == 1 and value.rsplit(":", 1)[1].isdigit() else value


def path_name(value: str) -> str:
    if not value:
        return "/"
    path = urlsplit(value).path if value.startswith(("http://", "https://")) else value.split("?", 1)[0].split("#", 1)[0]
    return path[:300] if path.startswith("/") else "/"


def source_kind(name: str, location: str) -> str:
    text = f"{name} {location}".lower()
    if "apache" in text or "httpd" in text:
        return "Apache"
    if "npm" in text or "proxy-host-" in text or "default-host_" in text:
        return "Nginx Proxy Manager"
    if "nginx" in text:
        return "Nginx"
    return "Proxy"


def is_proxy_agent(agent: dict[str, Any]) -> bool:
    name = str(agent.get("name") or "").lower()
    groups = agent.get("group") or []
    if isinstance(groups, str):
        groups = [groups]
    return bool(re.search(r"npm|nginx|apache|httpd|proxy", name) or
                any("proxy" in str(group).lower() for group in groups))


async def category_overrides() -> dict[str, str]:
    try:
        async with async_session_factory() as db:
            rows = (await db.scalars(select(AgentCategoryOverride))).all()
            return {str(row.agent_id): str(row.category) for row in rows}
    except Exception:
        return {}


def is_proxy_access(name: str, location: str) -> bool:
    leaf = location.rsplit("/", 1)[-1].lower()
    return "access" in leaf and bool(re.search(
        r"npm|nginx|apache|httpd|proxy|default-host|^access(?:[._-]|$)",
        f"{name} {location}".lower(),
    ))


def detect_fields(sample: dict[str, Any]) -> dict[str, str]:
    data = sample.get("data") or {}
    if not isinstance(data, dict):
        data = {}
    decoder = str((sample.get("decoder") or {}).get("name") or "")
    result = {}
    for role, choices in FIELD_OPTIONS.items():
        result[role] = next((f"data.{name}" for name in choices if data.get(name) is not None), "")
    if not result["status"] and decoder == "web-accesslog" and data.get("id") is not None:
        result["status"] = "data.id"
    if not result["method"] and decoder == "web-accesslog" and data.get("protocol") is not None:
        result["method"] = "data.protocol"
    status_value = data.get(result["status"][5:]) if result["status"] else None
    result["status_kind"] = "numeric" if isinstance(status_value, (int, float)) else "text"
    return result


def window(minutes: int) -> dict[str, str]:
    end = datetime.now(timezone.utc)
    return {"gte": (end - timedelta(minutes=minutes)).isoformat(), "lt": end.isoformat()}


def alert_time_filter(bounds: dict[str, str]) -> dict[str, Any]:
    """Existing Wazuh queries use both date names; accept either on an alert."""
    preferred = get_settings().fibot_alert_time_field
    names = list(dict.fromkeys((preferred, "timestamp", "@timestamp")))
    return {"bool": {"should": [{"range": {name: bounds}} for name in names],
                     "minimum_should_match": 1}}


def source_filter(sources: list[dict[str, Any]]) -> dict[str, Any]:
    return {"bool": {"should": [
        {"bool": {"filter": [{"term": {"agent.id": source["agent_id"]}},
                              {"term": {"location": source["location"]}}]}}
        for source in sources
    ], "minimum_should_match": 1}}


def filters(sources: list[dict[str, Any]], bounds: dict[str, str], *,
            domain_field: str = "", hosts: list[str] | None = None,
            ip_field: str = "", ip: str = "") -> dict[str, Any]:
    clauses: list[dict[str, Any]] = [
        {"range": {"timestamp": bounds}}, source_filter(sources),
    ]
    if domain_field:
        clauses.append({"exists": {"field": domain_field}})
    if hosts:
        clauses.append({"terms": {domain_field: hosts}})
    if ip_field:
        clauses.append({"exists": {"field": ip_field}})
    if ip:
        clauses.append({"term": {ip_field: ip}})
    return {"bool": {"filter": clauses}}


def status_aggs(field: str, kind: str = "text") -> dict[str, Any]:
    return {"filters": {"filters": {
        key: ({"range": {field: {"gte": int(key[1]) * 100, "lt": (int(key[1]) + 1) * 100}}}
              if kind == "numeric" else {"prefix": {field: key[1]}})
        for key in ("s2", "s3", "s4", "s5")
    }}}


def statuses(bucket: dict[str, Any]) -> dict[str, int]:
    parts = ((bucket.get("statuses") or {}).get("buckets") or {})
    return {key: int((parts.get(key) or {}).get("doc_count") or 0) for key in ("s2", "s3", "s4", "s5")}


async def discover_sources(*, all_history: bool = False) -> dict[str, Any]:
    global _source_cache, _historical_source_cache
    now = datetime.now(timezone.utc)
    cache = _historical_source_cache if all_history else _source_cache
    cache_seconds = 300 if all_history else 60
    if cache and (now - cache[0]).total_seconds() < cache_seconds:
        return cache[1]
    async with (_historical_source_lock if all_history else _source_lock):
        now = datetime.now(timezone.utc)
        cache = _historical_source_cache if all_history else _source_cache
        if cache and (now - cache[0]).total_seconds() < cache_seconds:
            return cache[1]
        agents: list[dict[str, Any]] = []
        manager_error = None
        try:
            agents = await get_wazuh_service().get_agents()
        except Exception as exc:
            manager_error = str(exc)[:180]
        by_agent = {str(a.get("id")): a for a in agents}
        overrides = await category_overrides()
        sources: list[dict[str, Any]] = []
        after = None
        archives_error = None
        discovery_filters: list[dict[str, Any]] = [{"wildcard": {"location": "*access*"}}]
        if not all_history:
            discovery_filters.insert(0, {"range": {"timestamp": window(7 * 24 * 60)}})
        for _ in range(100):
            composite: dict[str, Any] = {"size": 500, "sources": [
                {"agent_id": {"terms": {"field": "agent.id"}}},
                {"location": {"terms": {"field": "location"}}},
            ]}
            if after:
                composite["after"] = after
            try:
                raw = await index_search(ARCHIVES, {
                "size": 0,
                "query": {"bool": {"filter": discovery_filters}},
                "aggs": {"sources": {"composite": composite, "aggs": {
                    "last": {"max": {"field": "timestamp"}},
                    "recent": {"filter": {"range": {"timestamp": {"gte": "now-15m"}}}},
                    "week": {"filter": {"range": {"timestamp": {"gte": "now-7d"}}}},
                    "sample": {"top_hits": {"size": 1, "sort": [{"timestamp": "desc"}],
                                           "_source": ["agent", "location", "decoder.name", "data"]}},
                }}},
                })
            except httpx.HTTPStatusError as exc:
                if exc.response.status_code == 404:
                    archives_error = "No se encontró wazuh-archives-* en el Indexer"
                    break
                raise
            page = (raw.get("aggregations") or {}).get("sources") or {}
            buckets = page.get("buckets") or []
            for bucket in buckets:
                key = bucket.get("key") or {}
                agent_id = str(key.get("agent_id") or "")
                location = str(key.get("location") or "")
                sample_hits = (((bucket.get("sample") or {}).get("hits") or {}).get("hits") or [])
                sample = (sample_hits[0].get("_source") or {}) if sample_hits else {}
                agent_name = str((sample.get("agent") or {}).get("name") or
                                 by_agent.get(agent_id, {}).get("name") or agent_id)
                if overrides.get(agent_id) not in (None, "proxy"):
                    continue
                if not is_proxy_access(agent_name, location):
                    continue
                fields = detect_fields(sample)
                ready = bool(fields["domain"] and fields["status"])
                recent = int((bucket.get("recent") or {}).get("doc_count") or 0)
                sources.append({
                    "id": f"{agent_id}:{location}", "agent_id": agent_id,
                    "agent_name": agent_name, "agent_status": by_agent.get(agent_id, {}).get("status", "unknown"),
                    "location": location, "kind": source_kind(agent_name, location),
                    "fields": fields, "events_7d": int(((bucket.get("week") or {}).get("doc_count")
                                                         if all_history else bucket.get("doc_count")) or 0),
                    "last_at": (bucket.get("last") or {}).get("value_as_string"),
                    "status": "unparsed" if not ready else "receiving" if recent else "stale",
                })
            if not buckets or not page.get("after_key"):
                break
            after = page["after_key"]
        else:
            raise RuntimeError("Demasiadas fuentes de acceso para completar el inventario")
        seen_agents = {source["agent_id"] for source in sources}
        for agent in agents:
            agent_id = str(agent.get("id") or "")
            if agent_id not in seen_agents and (overrides.get(agent_id) == "proxy" or
                (agent_id not in overrides and is_proxy_agent(agent))):
                sources.append({"id": f"{agent_id}:pending", "agent_id": agent_id,
                                "agent_name": agent.get("name") or agent_id,
                                "agent_status": agent.get("status", "unknown"),
                                "location": None, "kind": source_kind(agent.get("name") or "", ""),
                                "fields": {}, "events_7d": 0, "last_at": None,
                                "status": "no_access_logs" if agent.get("status") == "active" else "disconnected"})
        value = {"sources": sorted(sources, key=lambda row: (row["agent_name"], row["location"] or "")),
                 "manager_error": manager_error, "archives_error": archives_error}
        if all_history:
            _historical_source_cache = (datetime.now(timezone.utc), value)
        else:
            _source_cache = (datetime.now(timezone.utc), value)
        return value


def usable(sources: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [s for s in sources if s.get("location") and s.get("fields", {}).get("domain")
            and s.get("fields", {}).get("status")]


def grouped(sources: list[dict[str, Any]], roles: tuple[str, ...]) -> list[tuple[dict[str, str], list[dict[str, Any]]]]:
    result: dict[tuple[str, ...], list[dict[str, Any]]] = defaultdict(list)
    for source in sources:
        fields = source["fields"]
        key = tuple(fields.get(role, "text" if role == "status_kind" else "") for role in roles)
        if all(key):
            result[key].append(source)
    return [(dict(zip(roles, key)), rows) for key, rows in result.items()]


def proxy_inventory(sources: list[dict[str, Any]], totals: dict[str, int] | None = None) -> dict[str, dict[str, Any]]:
    totals = totals or {}
    proxies: dict[str, dict[str, Any]] = {}
    for source in sources:
        agent_id = source["agent_id"]
        proxies.setdefault(agent_id, {"agent_id": agent_id, "agent_name": source["agent_name"],
                                     "kind": source.get("kind") or "Proxy",
                                     "requests": totals.get(agent_id, 0), "sites": {}})
    return proxies


async def site_catalog() -> dict[str, Any]:
    """Domains seen anywhere in retained Wazuh archives, independent of the traffic period."""
    global _catalog_cache
    now = datetime.now(timezone.utc)
    if _catalog_cache and (now - _catalog_cache[0]).total_seconds() < 300:
        return _catalog_cache[1]
    async with _catalog_lock:
        now = datetime.now(timezone.utc)
        if _catalog_cache and (now - _catalog_cache[0]).total_seconds() < 300:
            return _catalog_cache[1]
        inventory = await discover_sources(all_history=True)
        proxies = proxy_inventory(inventory["sources"])
        catalog_sources = [source for source in inventory["sources"]
                           if source.get("location") and source.get("fields", {}).get("domain")]
        for fields, rows in grouped(catalog_sources, ("domain",)):
            after = None
            for _ in range(100):
                composite: dict[str, Any] = {"size": 500, "sources": [
                    {"agent_id": {"terms": {"field": "agent.id"}}},
                    {"domain": {"terms": {"field": fields["domain"]}}},
                ]}
                if after:
                    composite["after"] = after
                raw = await index_search(ARCHIVES, {"size": 0,
                    "query": {"bool": {"filter": [source_filter(rows),
                                                 {"exists": {"field": fields["domain"]}}]}},
                    "aggs": {"domains": {"composite": composite,
                        "aggs": {"last": {"max": {"field": "timestamp"}}}}}})
                page = (raw.get("aggregations") or {}).get("domains") or {}
                buckets = page.get("buckets") or []
                for bucket in buckets:
                    key = bucket.get("key") or {}
                    agent_id = str(key.get("agent_id") or "")
                    domain = domain_name(str(key.get("domain") or ""))
                    if not domain or agent_id not in proxies:
                        continue
                    last = (bucket.get("last") or {}).get("value_as_string")
                    entry = proxies[agent_id]["sites"].setdefault(domain, {"domain": domain, "last_at": None})
                    if last and (not entry["last_at"] or last > entry["last_at"]):
                        entry["last_at"] = last
                if not buckets or not page.get("after_key"):
                    break
                after = page["after_key"]
            else:
                raise RuntimeError("Demasiados dominios históricos para completar el catálogo")
        value = {"proxies": [
            {"agent_id": item["agent_id"], "agent_name": item["agent_name"],
             "kind": item["kind"], "domains": sorted(item["sites"].values(), key=lambda row: row["domain"])}
            for item in sorted(proxies.values(), key=lambda row: (row["agent_name"], row["agent_id"]))
        ], "manager_error": inventory.get("manager_error"),
            "archives_error": inventory.get("archives_error")}
        _catalog_cache = (datetime.now(timezone.utc), value)
        return value


async def overview(minutes: int = 5) -> dict[str, Any]:
    cached = _overview_cache.get(minutes)
    if cached and (datetime.now(timezone.utc) - cached[0]).total_seconds() < 30:
        return cached[1]
    async with _overview_lock:
        cached = _overview_cache.get(minutes)
        if cached and (datetime.now(timezone.utc) - cached[0]).total_seconds() < 30:
            return cached[1]
        result = await _build_overview(minutes)
        _overview_cache[minutes] = (datetime.now(timezone.utc), result)
        return result


async def _build_overview(minutes: int) -> dict[str, Any]:
    inventory = await discover_sources()
    sources = usable(inventory["sources"])
    observed_sources = [s for s in inventory["sources"] if s.get("location")]
    bounds = window(minutes)
    if not observed_sources:
        empty_proxies = proxy_inventory(inventory["sources"])
        return {"minutes": minutes, "period_start": bounds["gte"], "period_end": bounds["lt"],
                "total_requests": 0, "unidentified_requests": 0,
                "sites": [], "proxies": [{**item, "sites": [], "sites_count": 0}
                                          for item in empty_proxies.values()],
                "timeline": [], "sources": inventory["sources"],
                "manager_error": inventory["manager_error"],
                "archives_error": inventory.get("archives_error"), "alerts_error": None}
    interval = "1m" if minutes <= 360 else "1h"
    global_raw = await index_search(ARCHIVES, {"size": 0, "track_total_hits": True,
        "query": filters(observed_sources, bounds),
        "aggs": {"timeline": {"date_histogram": {"field": "timestamp",
            "fixed_interval": interval, "min_doc_count": 1}},
            "agents": {"terms": {"field": "agent.id", "size": 2000}}}})
    total = int(((global_raw.get("hits") or {}).get("total") or {}).get("value") or 0)
    proxy_totals = {str(bucket["key"]): int(bucket["doc_count"])
                    for bucket in ((global_raw.get("aggregations") or {}).get("agents") or {}).get("buckets", [])}
    proxies = proxy_inventory(inventory["sources"], proxy_totals)
    timeline = {str(b.get("key_as_string")): {"at": b.get("key_as_string"),
                 "requests": int(b.get("doc_count") or 0), "s4": 0, "s5": 0}
                for b in ((global_raw.get("aggregations") or {}).get("timeline") or {}).get("buckets", [])}
    for fields, rows in grouped(sources, ("status", "status_kind")):
        status_raw = await index_search(ARCHIVES, {"size": 0,
            "query": filters(rows, bounds),
            "aggs": {"timeline": {"date_histogram": {"field": "timestamp",
                "fixed_interval": interval, "min_doc_count": 1},
                "aggs": {"statuses": status_aggs(fields["status"], fields["status_kind"])}}}})
        for bucket in ((status_raw.get("aggregations") or {}).get("timeline") or {}).get("buckets", []):
            key = str(bucket.get("key_as_string"))
            point = timeline.get(key)
            if point:
                parts = statuses(bucket)
                point["s4"] += parts["s4"]
                point["s5"] += parts["s5"]
    sites: dict[str, dict[str, Any]] = {}
    identified = 0
    for fields, rows in grouped(sources, ("domain", "status", "status_kind")):
        after = None
        for _ in range(100):
            composite: dict[str, Any] = {"size": 500, "sources": [
                {"agent_id": {"terms": {"field": "agent.id"}}},
                {"domain": {"terms": {"field": fields["domain"]}}},
            ]}
            if after:
                composite["after"] = after
            raw = await index_search(ARCHIVES, {"size": 0,
                "query": filters(rows, bounds, domain_field=fields["domain"]),
                "aggs": {"sites": {"composite": composite, "aggs": {
                    "statuses": status_aggs(fields["status"], fields["status_kind"]),
                    "last": {"max": {"field": "timestamp"}},
                }}}})
            page = (raw.get("aggregations") or {}).get("sites") or {}
            buckets = page.get("buckets") or []
            for bucket in buckets:
                key = bucket.get("key") or {}
                name = domain_name(str(key.get("domain") or ""))
                if not name:
                    continue
                agent_id = str(key.get("agent_id") or "")
                count = int(bucket.get("doc_count") or 0)
                identified += count
                site = sites.setdefault(name, {"domain": name, "requests": 0,
                    "s2": 0, "s3": 0, "s4": 0, "s5": 0, "last_at": None,
                    "raw_hosts": [], "alerts_security": 0, "alerts_warning": 0,
                    "alerts_error": 0})
                site["requests"] += count
                for code, amount in statuses(bucket).items():
                    site[code] += amount
                raw_host = str((bucket.get("key") or {}).get("domain") or "")
                if raw_host not in site["raw_hosts"]:
                    site["raw_hosts"].append(raw_host)
                last = (bucket.get("last") or {}).get("value_as_string")
                if last and (not site["last_at"] or last > site["last_at"]):
                    site["last_at"] = last
                if agent_id in proxies:
                    by_proxy = proxies[agent_id]["sites"].setdefault(name, {
                        "domain": name, "requests": 0, "s2": 0, "s3": 0,
                        "s4": 0, "s5": 0, "last_at": None,
                    })
                    by_proxy["requests"] += count
                    for code, amount in statuses(bucket).items():
                        by_proxy[code] += amount
                    if last and (not by_proxy["last_at"] or last > by_proxy["last_at"]):
                        by_proxy["last_at"] = last
            if not buckets or not page.get("after_key"):
                break
            after = page["after_key"]
        else:
            raise RuntimeError("Demasiados dominios para completar el resumen")
    alerts_error = None
    try:
        alert_counts = await _alert_summary(observed_sources, bounds)
        for name, counts in alert_counts.items():
            if name in sites:
                sites[name].update(counts)
    except Exception as exc:
        alerts_error = str(exc)[:180]
    ordered = sorted(sites.values(), key=lambda row: (-row["requests"], row["domain"]))
    for site in ordered:
        site["percent"] = round(100 * site["requests"] / total, 2) if total else 0.0
    ordered_proxies = []
    for item in proxies.values():
        proxy_sites = sorted(item["sites"].values(), key=lambda row: (-row["requests"], row["domain"]))
        for site in proxy_sites:
            site["percent"] = round(100 * site["requests"] / item["requests"], 2) if item["requests"] else 0.0
        ordered_proxies.append({**item, "sites": proxy_sites, "sites_count": len(proxy_sites)})
    ordered_proxies.sort(key=lambda row: (-row["requests"], row["agent_name"], row["agent_id"]))
    return {"minutes": minutes, "period_start": bounds["gte"], "period_end": bounds["lt"],
            "total_requests": total,
            "unidentified_requests": max(0, total - identified), "sites": ordered,
            "proxies": ordered_proxies,
            "timeline": list(timeline.values()),
            "sources": inventory["sources"], "manager_error": inventory["manager_error"],
            "archives_error": inventory.get("archives_error"),
            "alerts_error": alerts_error}


async def _alert_summary(sources: list[dict[str, Any]], bounds: dict[str, str]) -> dict[str, dict[str, int]]:
    agents = sorted({s["agent_id"] for s in sources})
    script = """if (params._source == null) return 'Sin identificar';
      def d = params._source.data;
      if (d != null) {
        for (def key : ['http_host','vhost','virtual_host','server_name','hostname']) {
          if (d.containsKey(key) && d[key] != null) return d[key].toString();
        }
      }
      def line = params._source.full_log;
      if (line == null) return 'Sin identificar';
      int start = line.indexOf(', server: ');
      if (start < 0) return 'Sin identificar';
      start += 10;
      int end = line.indexOf(',', start);
      if (end < 0) end = line.length();
      return line.substring(start, end).trim();"""
    raw = await index_search(ALERTS, {"size": 0,
        "query": {"bool": {"filter": [
            alert_time_filter(bounds),
            {"terms": {"agent.id": agents}},
            {"bool": {"should": [{"wildcard": {"location": "*proxy-host*"}},
                                {"wildcard": {"location": "*nginx*"}},
                                {"wildcard": {"location": "*apache*"}},
                                {"wildcard": {"location": "*httpd*"}}],
                      "minimum_should_match": 1}},
        ]}},
        "aggs": {"domains": {"terms": {"script": {"lang": "painless", "source": script},
                                      "size": 1000}, "aggs": {
            "security": {"filter": {"terms": {"rule.groups": ["attack", "web_scan", "recon"]}}},
            "warning": {"filter": {"term": {"rule.id": "31302"}}},
            "error": {"filter": {"term": {"rule.id": "31301"}}},
        }}}})
    if (((raw.get("aggregations") or {}).get("domains") or {}).get("sum_other_doc_count") or 0) > 0:
        raise RuntimeError("Las alertas superan el límite de dominios de la agregación")
    result = {}
    for bucket in (((raw.get("aggregations") or {}).get("domains") or {}).get("buckets") or []):
        name = domain_name(str(bucket.get("key") or ""))
        if name:
            result[name] = {"alerts_security": int((bucket.get("security") or {}).get("doc_count") or 0),
                            "alerts_warning": int((bucket.get("warning") or {}).get("doc_count") or 0),
                            "alerts_error": int((bucket.get("error") or {}).get("doc_count") or 0)}
    return result


async def site_detail(domain: str, minutes: int = 5) -> dict[str, Any]:
    summary = await overview(minutes)
    site = next((s for s in summary["sites"] if s["domain"] == domain_name(domain)), None)
    if site is None:
        return {"domain": domain, "found": False}
    sources = usable(summary["sources"])
    bounds = ({"gte": summary["period_start"], "lt": summary["period_end"]}
              if summary.get("period_start") and summary.get("period_end") else window(minutes))
    codes: dict[str, int] = defaultdict(int)
    routes: dict[str, int] = defaultdict(int)
    clients: dict[str, int] = defaultdict(int)
    proxies: dict[tuple[str, str], int] = defaultdict(int)
    recent: list[dict[str, Any]] = []
    routes_partial = False
    for fields, rows in grouped(sources, ("domain", "status", "status_kind")):
        urls = {s["fields"].get("url") for s in rows}
        ips = {s["fields"].get("ip") for s in rows}
        for url_field, ip_field in {(u, i) for u in urls for i in ips}:
            subset = [s for s in rows if s["fields"].get("url") == url_field
                      and s["fields"].get("ip") == ip_field]
            if not subset:
                continue
            aggs: dict[str, Any] = {
                "codes": {"terms": {"field": fields["status"], "size": 100}},
                "sources": {"multi_terms": {"terms": [{"field": "agent.id"},
                                                     {"field": "location"}], "size": 500}},
                "recent": {"top_hits": {"size": 10, "sort": [{"timestamp": "desc"}],
                    "_source": ["timestamp", "agent.id", "agent.name", "location",
                                fields["status"], url_field, ip_field]}},
            }
            if url_field:
                aggs["routes"] = {"terms": {"field": url_field, "size": 1000}}
            if ip_field:
                aggs["clients"] = {"terms": {"field": ip_field, "size": 10}}
            raw = await index_search(ARCHIVES, {"size": 0,
                "query": filters(subset, bounds, domain_field=fields["domain"], hosts=site["raw_hosts"]),
                "aggs": aggs})
            data = raw.get("aggregations") or {}
            for bucket in (data.get("codes") or {}).get("buckets") or []:
                codes[str(bucket["key"])] += int(bucket["doc_count"])
            route_data = data.get("routes") or {}
            routes_partial |= bool(route_data.get("sum_other_doc_count"))
            for bucket in route_data.get("buckets") or []:
                routes[path_name(str(bucket["key"]))] += int(bucket["doc_count"])
            for bucket in (data.get("clients") or {}).get("buckets") or []:
                clients[str(bucket["key"])] += int(bucket["doc_count"])
            for bucket in (data.get("sources") or {}).get("buckets") or []:
                key = bucket.get("key") or []
                if len(key) == 2:
                    proxies[(str(key[0]), str(key[1]))] += int(bucket["doc_count"])
            for hit in (((data.get("recent") or {}).get("hits") or {}).get("hits") or []):
                src = hit.get("_source") or {}
                event_data = src.get("data") or {}
                recent.append({"at": src.get("timestamp"), "ip": event_data.get(ip_field[5:]) if ip_field else None,
                               "status": event_data.get(fields["status"][5:]),
                               "path": path_name(str(event_data.get(url_field[5:]) or "")) if url_field else None,
                               "agent_id": (src.get("agent") or {}).get("id")})
    alerts_recent: list[dict[str, Any]] = []
    alerts_recent_partial = False
    try:
        agent_ids = sorted({agent for agent, _ in proxies})
        if agent_ids:
            time_field = get_settings().fibot_alert_time_field
            raw_alerts = await index_search(ALERTS, {
                "size": 200, "track_total_hits": True,
                "sort": [{time_field: {"order": "desc", "unmapped_type": "date", "missing": "_last"}}],
                "_source": [time_field, "timestamp", "@timestamp", "agent", "data", "rule", "full_log"],
                "query": {"bool": {"filter": [
                    alert_time_filter(bounds), {"terms": {"agent.id": agent_ids}},
                ]}},
            })
            block = raw_alerts.get("hits") or {}
            hits = block.get("hits") or []
            alerts_recent_partial = int((block.get("total") or {}).get("value") or 0) > len(hits)
            for hit in hits:
                src = hit.get("_source") or {}
                alert_data = src.get("data") or {}
                raw_name = next((str(alert_data[key]) for key in FIELD_OPTIONS["domain"]
                                 if alert_data.get(key)), "")
                if not raw_name:
                    line = str(src.get("full_log") or "")
                    match = re.search(r", server: ([^,\s]+)", line)
                    raw_name = match.group(1) if match else ""
                if domain_name(raw_name) != site["domain"]:
                    continue
                rule = src.get("rule") or {}
                alerts_recent.append({"at": src.get(time_field) or src.get("timestamp") or src.get("@timestamp"),
                                      "agent_id": (src.get("agent") or {}).get("id"),
                                      "rule_id": str(rule.get("id") or ""),
                                      "description": str(rule.get("description") or "")[:180],
                                      "level": rule.get("level"),
                                      "ip": alert_data.get("srcip") or alert_data.get("src_ip")})
                if len(alerts_recent) >= 8:
                    break
    except Exception:
        alerts_recent_partial = True
    return {"domain": site["domain"], "found": True,
            "codes": sorted(({"code": code, "count": count} for code, count in codes.items()),
                            key=lambda item: (-item["count"], item["code"])),
            "routes": sorted(({"path": path, "count": count} for path, count in routes.items()),
                             key=lambda item: (-item["count"], item["path"]))[:10],
            "routes_partial": routes_partial,
            "clients": sorted(({"ip": ip, "count": count} for ip, count in clients.items()),
                              key=lambda item: (-item["count"], item["ip"]))[:10],
            "proxies": sorted(({"agent_id": agent, "location": location, "count": count}
                               for (agent, location), count in proxies.items()),
                              key=lambda item: -item["count"]),
            "recent": sorted(recent, key=lambda item: item["at"] or "", reverse=True)[:12],
            "alerts_recent": alerts_recent, "alerts_recent_partial": alerts_recent_partial}


async def multi_site_ips(minutes: int = 5, page: int = 1, page_size: int = 25) -> dict[str, Any]:
    cached = _ip_cache.get(minutes)
    if cached and (datetime.now(timezone.utc) - cached[0]).total_seconds() < 60:
        result = cached[1]
        return {"minutes": minutes, "total": result["total"], "page": page,
                "page_size": page_size, "items": result["items"][(page - 1) * page_size:page * page_size]}
    async with _ip_lock:
        cached = _ip_cache.get(minutes)
        if cached and (datetime.now(timezone.utc) - cached[0]).total_seconds() < 60:
            result = cached[1]
        else:
            result = await _build_multi_site_ips(minutes)
            _ip_cache[minutes] = (datetime.now(timezone.utc), result)
        return {"minutes": minutes, "total": result["total"], "page": page,
                "page_size": page_size, "items": result["items"][(page - 1) * page_size:page * page_size]}


async def _build_multi_site_ips(minutes: int) -> dict[str, Any]:
    inventory = await discover_sources()
    sources = usable(inventory["sources"])
    agent_names = {source["agent_id"]: source["agent_name"] for source in inventory["sources"]}
    bounds = window(minutes)
    by_ip: dict[str, dict[str, Any]] = {}
    for fields, rows in grouped(sources, ("domain", "status", "status_kind", "ip")):
        after = None
        for _ in range(100):
            composite: dict[str, Any] = {"size": 500, "sources": [
                {"agent_id": {"terms": {"field": "agent.id"}}},
                {"ip": {"terms": {"field": fields["ip"]}}},
                {"domain": {"terms": {"field": fields["domain"]}}},
            ]}
            if after:
                composite["after"] = after
            raw = await index_search(ARCHIVES, {"size": 0,
                "query": filters(rows, bounds, domain_field=fields["domain"], ip_field=fields["ip"]),
                "aggs": {"pairs": {"composite": composite,
                    "aggs": {"statuses": status_aggs(fields["status"], fields["status_kind"])}}}})
            page = (raw.get("aggregations") or {}).get("pairs") or {}
            buckets = page.get("buckets") or []
            for bucket in buckets:
                key = bucket.get("key") or {}
                agent_id = str(key.get("agent_id") or "")
                name = domain_name(str(key.get("domain") or ""))
                ip = str(key.get("ip") or "")
                if not name:
                    continue
                try:
                    ip = str(ipaddress.ip_address(ip.removeprefix("::ffff:")))
                except ValueError:
                    continue
                entry = by_ip.setdefault(ip, {"ip": ip, "requests": 0, "s4": 0,
                                              "s5": 0, "domains": {}, "proxies": {}})
                count = int(bucket.get("doc_count") or 0)
                s = statuses(bucket)
                entry["requests"] += count
                entry["s4"] += s["s4"]
                entry["s5"] += s["s5"]
                proxy_row = entry["proxies"].setdefault(agent_id, {"agent_id": agent_id,
                    "agent_name": agent_names.get(agent_id, agent_id), "requests": 0})
                proxy_row["requests"] += count
                domain = entry["domains"].setdefault(name, {"domain": name, "requests": 0,
                                                              "s4": 0, "s5": 0, "proxies": {}})
                domain["requests"] += count
                domain["s4"] += s["s4"]
                domain["s5"] += s["s5"]
                domain_proxy = domain["proxies"].setdefault(agent_id, {"agent_id": agent_id,
                    "agent_name": agent_names.get(agent_id, agent_id), "requests": 0})
                domain_proxy["requests"] += count
            if not buckets or not page.get("after_key"):
                break
            after = page["after_key"]
        else:
            raise RuntimeError("Demasiados pares IP/dominio para completar la búsqueda")
    result = []
    for item in by_ip.values():
        if len(item["domains"]) < 2:
            continue
        domains = sorted(({**domain, "proxies": sorted(domain["proxies"].values(),
                           key=lambda row: (-row["requests"], row["agent_name"]))}
                          for domain in item["domains"].values()),
                         key=lambda row: (-row["requests"], row["domain"]))
        result.append({"ip": item["ip"], "requests": item["requests"],
                       "s4": item["s4"], "s5": item["s5"],
                       "proxies": sorted(item["proxies"].values(),
                                         key=lambda row: (-row["requests"], row["agent_name"])),
                       "domain_count": len(domains),
                       "failed_domain_count": sum(1 for row in domains if row["s4"]),
                       "domains": domains})
    result.sort(key=lambda row: (-row["failed_domain_count"], -row["requests"], row["ip"]))
    return {"minutes": minutes, "items": result, "total": len(result)}
