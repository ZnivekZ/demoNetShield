"""Typed read-only queries. Only this module translates user filters to OpenSearch."""
from contextvars import ContextVar
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from typing import Literal
from zoneinfo import ZoneInfo
import json
import re

from pydantic import BaseModel, ConfigDict, Field, field_validator

from services.wazuh_indexer import ALERTS_INDEX, VULNS_INDEX, get_indexer_client

# One counter per tool invocation, including pagination and concurrent source readers.
index_calls = ContextVar("fibot_index_calls", default=None)

ART = ZoneInfo("America/Argentina/Buenos_Aires")
INDEX = {"archives": "wazuh-archives-*", "alerts": ALERTS_INDEX,
         "packages": "wazuh-states-inventory-packages-*", "cves": VULNS_INDEX}
FIELDS = {
    "archives": ["timestamp", "agent.id", "agent.name", "data.srcip", "location", "data.http_host",
                 "data.http_method", "data.url", "data.http_status", "data.upstream_status"],
    "alerts": ["agent.id", "agent.name", "data.srcip", "rule.id", "rule.level", "rule.description", "location"],
    "packages": ["agent.id", "agent.name", "package.name", "package.version"],
    "cves": ["agent.id", "agent.name", "package.name", "package.version", "vulnerability.id",
             "vulnerability.severity", "vulnerability.detected_at", "vulnerability.status"],
}
DIMENSIONS = {"ip": "data.srcip", "agent": "agent.id", "host": "data.http_host",
              "status": "data.http_status", "rule": "rule.id", "package": "package.name"}
EVENT_SOURCES = {"archives", "alerts"}
GROUPS_BY_SOURCE = {
    source: ("documents", *(group for group, field in DIMENSIONS.items() if field in fields),
             *(("hour", "day") if source in EVENT_SOURCES else ()),
             *(("proxy_host",) if source == "archives" else ()))
    for source, fields in FIELDS.items()
}


class Arguments(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Search(Arguments):
    source: Literal["archives", "alerts", "packages", "cves"]
    group: Literal["documents", "ip", "agent", "host", "status", "rule", "package", "hour", "day", "proxy_host"] = "documents"
    period: Literal["ayer", "hoy", "24h", "7d"] | None = Field(
        None, description="Solo Archives o Alerts. 'ayer' es el día calendario de Buenos Aires. "
                          "Usá start/end únicamente para un intervalo explícito o un seguimiento."
    )
    start: datetime | None = None
    end: datetime | None = None
    ips: list[str] = Field(default_factory=list, max_length=20)
    status: str | None = Field(None, pattern=r"^[1-5](?:[0-9]{2}|xx)$|^errors$")
    upstream: bool = False
    rule: str | None = Field(None, pattern=r"^\d{1,10}$")
    cve: str | None = Field(None, pattern=r"^CVE-\d{4}-\d{4,}$")
    package: str | None = Field(None, pattern=r"^[\w.+:-]{1,80}$")
    host: str | None = Field(None, max_length=200)
    location: str | None = Field(None, max_length=200)
    path: str | None = Field(None, pattern=r"^/[^?#\s]*$", max_length=240)
    phrase: str | None = Field(None, max_length=160)
    limit: int = Field(10, ge=1, le=50)

    @field_validator("ips")
    @classmethod
    def valid_ips(cls, ips):
        return [str(ip_address(ip)) for ip in ips]


def bounds(s: Search, anchor: datetime):
    local = anchor.astimezone(ART)
    midnight = local.replace(hour=0, minute=0, second=0, microsecond=0)
    if s.start or s.end:
        if not (s.start and s.end and s.start.tzinfo and s.end.tzinfo):
            raise ValueError("El intervalo requiere inicio y fin con zona horaria")
        start, end = s.start, s.end
    elif s.period == "ayer":
        start, end = midnight - timedelta(days=1), midnight
    elif s.period == "hoy":
        start, end = midnight, local
    else:
        start, end = local - timedelta(days=7 if s.period == "7d" else 1), local
    if not timedelta(0) < end - start <= timedelta(days=31):
        raise ValueError("Usá un período mayor a cero y de hasta 31 días")
    return {"gte": start.astimezone(timezone.utc).isoformat(), "lt": end.astimezone(timezone.utc).isoformat()}


def compile_search(s: Search, agents: list[str], anchor: datetime, alert_time="timestamp"):
    if not agents:
        raise ValueError("Seleccioná al menos un agente")
    if len(agents) > 5000 or any(not re.fullmatch(r"[0-9]{1,10}", agent) for agent in agents):
        raise ValueError("Alcance de agentes inválido")
    groups = GROUPS_BY_SOURCE[s.source]
    if s.group not in groups:
        raise ValueError(f"Agrupación '{s.group}' no disponible en {s.source}. Opciones: {', '.join(groups)}")
    fields = list(FIELDS[s.source])
    timefield = "timestamp" if s.source == "archives" else alert_time
    filters = [{"terms": {"agent.id": agents}}]
    if s.source in EVENT_SOURCES:
        fields = list(dict.fromkeys([timefield, *fields]))
        filters.append({"range": {timefield: bounds(s, anchor)}})
    elif s.start or s.end or s.period not in (None, "24h"):
        raise ValueError("Paquetes y CVE representan el inventario actual")
    if s.source == "archives":
        filters.extend([{"term": {"decoder.name": "npm-proxy-access"}},
                        {"wildcard": {"location": "/data/logs/proxy-host-*_access.log"}}])
    if s.source == "cves":
        filters.append({"bool": {"should": [{"term": {"vulnerability.status": "Active"}},
                                            {"term": {"vulnerability.status": "active"}},
                                            {"bool": {"must_not": {"exists": {"field": "vulnerability.status"}}}}],
                                 "minimum_should_match": 1}})
    def add(field, clause):
        if field not in fields:
            raise ValueError(f"El campo {field} no corresponde a {s.source}")
        filters.append(clause)
    for field, value in [("rule.id", s.rule), ("vulnerability.id", s.cve),
                         ("data.http_host", s.host), ("location", s.location)]:
        if value:
            add(field, {"term": {field: value}})
    if s.path:
        add("data.url", {"bool": {"should": [{"term": {"data.url": s.path}},
                                             {"prefix": {"data.url": s.path + "?"}}], "minimum_should_match": 1}})
    if s.package:
        add("package.name", {"wildcard": {"package.name": f"*{s.package}*"}})
    if s.ips:
        add("data.srcip", {"terms": {"data.srcip": s.ips}})
    if s.status:
        field = "data.upstream_status" if s.upstream else "data.http_status"
        if s.status == "errors":
            add(field, {"bool": {"should": [{"prefix": {field: n}} for n in ("4", "5")], "minimum_should_match": 1}})
        elif s.status.endswith("xx"):
            add(field, {"prefix": {field: s.status[0]}})
        else:
            add(field, {"term": {field: s.status}})
    if s.phrase:
        if s.source == "alerts":
            filters.append({"multi_match": {"query": s.phrase, "type": "phrase", "fields": ["rule.description", "full_log"]}})
        elif s.source == "archives":
            filters.append({"match_phrase": {"full_log": s.phrase}})
        else:
            raise ValueError("La búsqueda textual requiere Archives o Alerts")
    body = {"size": s.limit if s.group == "documents" else 3, "_source": fields,
            "track_total_hits": True, "query": {"bool": {"filter": filters}}}
    if s.source == "cves":
        body["aggs"] = {
            "affected_agents": {"terms": {"field": "agent.id", "size": len(agents)}},
            "latest_detection": {"max": {"field": "vulnerability.detected_at"}},
        }
    if s.source in EVENT_SOURCES:
        body["sort"] = [{timefield: "desc"}]
    if len(agents) > 1 and s.source != "cves":
        body.setdefault("aggs", {})["agent_counts"] = {"terms": {"field": "agent.id", "size": len(agents)}}
    if s.group in ("hour", "day"):
        agg = {"date_histogram": {"field": timefield, "calendar_interval": s.group, "time_zone": str(ART)}}
    elif s.group == "proxy_host":
        agg = {"multi_terms": {"terms": [{"field": "agent.id"}, {"field": "location"}], "size": s.limit}}
    elif s.group == "status" and s.upstream and s.source == "archives":
        agg = {"terms": {"field": "data.upstream_status", "size": s.limit}}
    elif s.group == "documents":
        return INDEX[s.source], body
    else:
        size = 10 if s.group == "ip" and s.limit == 1 else s.limit
        agg = {"terms": {"field": DIMENSIONS[s.group], "size": size}}
    if s.group == "agent":
        # One bounded sample per returned group. Never attribute global hits to a bucket.
        agg["aggs"] = {"sample": {"top_hits": {"size": 1, "_source": fields}}}
    body.setdefault("aggs", {})["groups"] = agg
    return INDEX[s.source], body


SECRET_KEY = re.compile(r"(?i)^(?:password|passwd|token|access_token|refresh_token|api[_-]?key|authorization|cookie|set-cookie)$")
SECRET = re.compile(r"(?i)(?:authorization\s*[:=]\s*)?(?:bearer|basic)\s+[\w.+/=-]+|\b(?:gsk_|sk-)[\w-]+|(?:password|passwd|token|api[_-]?key|authorization|cookie)\s*[:=]\s*[^\s&,;]+")
QUERY_STRING = re.compile(r"""((?:https?://|/)[^\s?#"'<>]*)\?[^\s"'<>]*""")


def clean(value):
    if isinstance(value, str):
        if value.startswith(("{", "[")):
            try:
                decoded = json.loads(value)
            except ValueError:
                pass
            else:
                return json.dumps(clean(decoded), ensure_ascii=False, separators=(",", ":"))
        return SECRET.sub("[oculto]", QUERY_STRING.sub(r"\1?[oculto]", value))
    if isinstance(value, list):
        return [clean(item) for item in value]
    if isinstance(value, dict):
        return {key: "[oculto]" if SECRET_KEY.fullmatch(key) else clean(item) for key, item in value.items()}
    return value


async def index_search(index, body):
    client = get_indexer_client()
    if not client.is_configured():
        raise ValueError("Wazuh Indexer sin configurar")
    async with client._get_request_lock():
        counter = index_calls.get()
        if counter is not None:
            counter["requests"] += 1
        response = await client._get_client().post(f"/{index}/_search",
            params={"allow_no_indices": "false", "allow_partial_search_results": "false"}, json=body)
        response.raise_for_status()
        raw = response.json()
    if raw.get("timed_out") or raw.get("_shards", {}).get("failed") or raw.get("_shards", {}).get("total") == 0 or "hits" not in raw:
        raise ValueError("Wazuh devolvió una búsqueda incompleta")
    return raw


def flatten(obj, prefix=""):
    out = {}
    for key, value in obj.items():
        name = prefix + key
        if isinstance(value, dict):
            out.update(flatten(value, name + "."))
        elif isinstance(value, (str, int, float)):
            out[name] = clean(value)[:500] if isinstance(value, str) else value
    return out


def result(s, raw):
    hits = raw["hits"]
    total = hits["total"]
    examples = [dict(flatten(h["_source"]), _id=h.get("_id"), _index=h.get("_index")) for h in hits["hits"]]
    aggregations = raw.get("aggregations", {})
    groups = aggregations.get("groups", {})
    rows = examples if s.group == "documents" else [
        {s.group: b.get("key_as_string", b["key"]) if s.group in ("hour", "day") else b["key"],
         "cantidad": b["doc_count"]} for b in groups["buckets"]]
    affected = aggregations.get("affected_agents")
    data = {"source": s.source, "group": s.group,
            "affected_agents": len(affected["buckets"]) if affected is not None else None, "total_documents": total["value"] if isinstance(total, dict) else total,
            "rows": rows, "evidence": examples, "other_documents": groups.get("sum_other_doc_count"),
            "count_error_bound": groups.get("doc_count_error_upper_bound")}
    if isinstance(total, dict) and total.get("relation", "eq") != "eq":
        raise ValueError("El Indexer no devolvió un total exacto")
    if s.group == "agent":
        data["agent_samples"] = {}
        for bucket in groups["buckets"]:
            for hit in bucket.get("sample", {}).get("hits", {}).get("hits", []):
                sample = flatten(hit["_source"])
                if sample.get("agent.id") == str(bucket["key"]):
                    data["agent_samples"][str(bucket["key"])] = sample
    if s.source not in EVENT_SOURCES:
        data["scope"] = "Inventario actual de los agentes consultados, sin intervalo temporal."
    if s.source == "cves":
        data["latest_detection_at"] = aggregations.get("latest_detection", {}).get("value_as_string")
    if s.group == "ip" and rows:
        leaders = [row["ip"] for row in rows if row["cantidad"] == rows[0]["cantidad"]]
        data["leading_ips"] = leaders
        data["leading_count"] = rows[0]["cantidad"]
        if s.limit == 1:
            data["rows"] = rows[:len(leaders)]
            data["other_documents"] = (data["other_documents"] or 0) + sum(
                row["cantidad"] for row in rows[len(leaders):])
    return data


def agent_counts(raw, agents):
    """None means no exact breakdown. Missing buckets imply zero only with complete counts."""
    total = raw["hits"]["total"]
    total = total["value"] if isinstance(total, dict) else total
    if len(agents) == 1:
        return {agents[0]: total}
    aggregations = raw.get("aggregations", {})
    agg = aggregations.get("agent_counts") or aggregations.get("affected_agents") or {}
    counts = {str(b["key"]): b["doc_count"] for b in agg.get("buckets", [])}
    if (agg.get("sum_other_doc_count") or agg.get("doc_count_error_upper_bound")
            or sum(counts.values()) != total or not counts.keys() <= set(agents)):
        return {agent: None for agent in agents}
    return {agent: counts.get(agent, 0) for agent in agents}


def _service_filter(service):
    return {"bool": {"minimum_should_match": 1, "should": [
        {"term": {key: service}} for key in ("rule.groups", "decoder.name", "predecoder.program_name")]}}


def security_search(plan, agents, anchor, field, *, auth=False, service=None):
    """Select a bounded sample per host, even when a single rule dominates the index."""
    index, body = compile_search(plan, agents, anchor, field)
    filters = body["query"]["bool"]["filter"]
    if auth:
        filters.append({"bool": {"minimum_should_match": 1, "should": [
            {"terms": {"rule.groups": ["authentication_failed", "authentication_failures",
                                       "authentication_success", "pam", "sshd"]}},
            {"terms": {"data.win.system.eventID": ["4624", "4625", "4634"]}},
            {"exists": {"field": "data.session_id"}},
            *[{"match_phrase": {"rule.description": phrase}} for phrase in
              ("authentication", "login", "session opened", "session closed", "failed password", "accepted password")]
        ]}})
    if service:
        filters.append(_service_filter(service))
    fields = list(dict.fromkeys(body["_source"] + [
        "timestamp", "@timestamp", "received_at", "event.ingested", "id", "manager.name",
        "rule.groups", "rule.version", "decoder.name", "predecoder.program_name",
        "data.srcuser", "data.dstuser", "data.user", "data.session_id", "data.srcport",
        "data.win.system.eventID", "data.win.eventdata.targetUserName", "data.win.eventdata.targetLogonId",
        "data.win.eventdata.ipAddress", "data.win.eventdata.targetDomainName"]))
    hits = {"size": min(50, max(1, 200 // len(agents))), "sort": body.pop("sort"), "_source": fields}
    body.pop("_source")
    body.update(size=0, aggs={"agent_counts": {"terms": {"field": "agent.id", "size": len(agents)},
                                             "aggs": {"sample": {"top_hits": hits}}}})
    return index, body


def baseline_search(plan, agents, anchor, field, after=None, service=None):
    """Page all agent/rule pairs by key. Test activity independently of the requested rule."""
    index, body = compile_search(plan, agents, anchor, field)
    span = bounds(plan, anchor)
    start, end = (datetime.fromisoformat(span[key]) for key in ("gte", "lt"))
    duration = end - start
    if duration > timedelta(days=31) / 4:
        raise ValueError("El histórico requiere cuatro períodos dentro de 31 días. Elegí hasta 7 días.")
    def period(a, b):
        return {"range": {field: {"gte": a.isoformat(), "lt": b.isoformat()}}}
    periods = [(start - i * duration, end - i * duration) for i in range(4)]
    halves = [period(x, x + duration / 2) for a, b in periods for x in (a, a + duration / 2)]
    # Coverage describes activity of this host, not the frequency of the filtered rule or IP.
    filters = body["query"]["bool"]["filter"]
    if service:
        filters.append(_service_filter(service))
    key = {"size": 150, "sources": [{"agent": {"terms": {"field": "agent.id"}}},
                                    {"rule": {"terms": {"field": "rule.id"}}}]}
    if after:
        key["after"] = after
    aggs = {"pairs": {"composite": key, "aggs": {
        "counts": {"filters": {"filters": [period(a, b) for a, b in periods]}}}}}
    if not after:
        aggs["activity"] = {"terms": {"field": "agent.id", "size": len(agents)},
                            "aggs": {"halves": {"filters": {"filters": halves}}}}
    # Only the per-rule counts carry the additional IP, rule and service filters.
    if filters[2:]:
        aggs["pairs"]["aggs"]["counts"]["filters"]["filters"] = [
            {"bool": {"filter": [period(a, b), *filters[2:]]}} for a, b in periods]
    return index, {"size": 0, "query": {"bool": {"filter": [filters[0], period(periods[-1][0], end)]}},
                   "aggs": aggs}


class ServiceRead(Arguments):
    channel: Literal["mail_alerts", "mail_logs", "web_access", "web_alerts", "server", "suricata"]
    agent: str = Field(pattern=r"^[0-9]{1,10}$")
    start: datetime
    end: datetime
    rule: str | None = Field(default=None, pattern=r"^\d{1,10}$")
    ip: str | None = None
    status: str | None = Field(default=None, pattern=r"^[1-5]\d\d$")


def compile_service(read: ServiceRead, allowed, anchor, alert_time):
    """Compile only fixed service filters. Archives here include formats beyond NPM."""
    from services.mail_observability import KNOWN_MAIL_RULES
    from services.proxy_observability import FIELD_OPTIONS

    if read.agent not in allowed:
        raise ValueError("Equipo fuera del alcance")
    channel = read.channel
    source = "archives" if channel in {"mail_logs", "web_access"} else "alerts"
    field = "timestamp" if source == "archives" else alert_time
    plan = Search(source=source, start=read.start, end=read.end, rule=read.rule,
                  ips=[read.ip] if read.ip else [])
    clauses = [{"term": {"agent.id": read.agent}}, {"range": {field: bounds(plan, anchor)}}]
    fields = [field, "timestamp", "agent.id", "agent.name", "rule.id", "rule.groups", "rule.description",
              "rule.level", "decoder.name", "location", "data.srcip", "predecoder.program_name"]
    if read.rule:
        clauses.append({"term": {"rule.id": read.rule}})
    def one_of(options):
        return {"bool": {"minimum_should_match": 1, "should": options}}
    ip_fields = ["data.srcip"]
    if channel.startswith("mail"):
        fields.extend(["full_log", "data.srcuser", "data.dstuser", "data.user", "data.session_id",
                       "data.srcport", "id", "manager.name", "event.ingested", "received_at"])
        clauses.append(one_of([
            {"terms": {"rule.id": list(KNOWN_MAIL_RULES)}},
            {"terms": {"rule.groups": ["postfix", "dovecot", "pam"]}},
            *[{"prefix": {key: service}} for service in ("postfix", "dovecot", "pam")
              for key in ("decoder.name", "predecoder.program_name")],
            *[{"match_phrase": {"full_log": token}} for token in ("postfix", "dovecot", "pam_unix")],
        ]))
    elif channel.startswith("web"):
        def choices(role):
            return ["data." + name for name in FIELD_OPTIONS[role]]
        ip_fields = choices("ip")
        status_fields = [*choices("status"), "data.id"]
        fields.extend([*choices("domain"), *ip_fields, *status_fields, *choices("method")])
        if channel == "web_access":
            clauses.append(one_of([
                {"terms": {"decoder.name": ["npm-proxy-access", "web-accesslog", "nginx-access", "zoraxy-access"]}},
                {"wildcard": {"location": "*access*"}},
                {"exists": {"field": "data.http_status"}},
                {"bool": {"filter": [{"exists": {"field": "data.status_code"}},
                                     {"exists": {"field": "data.http_method"}}]}},
            ]))
            if read.status:
                clauses.append(one_of([{"term": {key: read.status}} for key in status_fields]))
        else:
            clauses.append(one_of([
                {"terms": {"rule.groups": ["web", "nginx", "apache", "proxy", "zoraxy"]}},
                *[{"wildcard": {"location": pattern}} for pattern in
                  ("*proxy-host-*", "*nginx*", "*apache*", "*zoraxy*", "*access.log", "*error.log")],
                {"exists": {"field": "data.http_host"}},
            ]))
    elif channel == "server":
        fields.extend(["data.state", "data.status", "data.output", "full_log"])
    elif channel == "suricata":
        ip_fields += ["data.src_ip", "data.dest_ip", "data.dstip"]
        fields.extend([*ip_fields, "data.alert.signature", "data.alert.signature_id", "data.alert.severity"])
        clauses.append(one_of([{"term": {"rule.groups": "suricata"}}, {"prefix": {"decoder.name": "suricata"}},
                               {"wildcard": {"location": "*/suricata/eve.json"}}]))
    if read.ip:
        clauses.append(one_of([{"term": {key: plan.ips[0]}} for key in ip_fields]))
    return INDEX[source], {"size": 50, "track_total_hits": True, "_source": list(dict.fromkeys(fields)),
                           "sort": [{field: "desc"}], "query": {"bool": {"filter": clauses}}}
