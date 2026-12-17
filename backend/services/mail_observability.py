"""Read-only mail server observability over Wazuh Indexer.

Supports one or multiple mail servers (patora + future servers), unifies Dovecot
and Postfix authentication failure rules (including 3332 SASL failures, without
mixing OS sshd events), targets only daily indices (YYYY.MM.DD) to protect
low-RAM Wazuh Indexer nodes, and caches short-lived responses in RAM.
"""
from __future__ import annotations

import asyncio
import ipaddress
import re
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx

from config import get_settings
from services.wazuh_indexer import get_indexer_client

ALERTS = "wazuh-alerts-4.x-*"
ALERTS_PREFIX = "wazuh-alerts-4.x-"
ARCHIVES = "wazuh-archives-4.x-*"
ARCHIVES_PREFIX = "wazuh-archives-4.x-"
TIMEZONE_OFFSET = "-03:00"
CACHE_TTL_SECONDS = 45.0

AUTH_FAILURE_RULES = ("9705", "9707", "3332")
CORRELATION_RULES = ("9751", "100101")
AUTH_ALL_RULES = (*AUTH_FAILURE_RULES, *CORRELATION_RULES)
AUTH_GROUPS = ("authentication_failed", "authentication_failures", "invalid_login")
MAIL_GROUPS = ("dovecot", "postfix")
SUCCESS_RULE = "9701"
NOISE_RULES = ("9706", "9703")
KNOWN_MAIL_RULES = ("9705", "3332", "9707", "9751", "100101", "9701", "9706", "9703")
LOCAL_IPS = ("127.0.0.1", "::1")

RULE_LABELS: dict[str, str] = {
    "9705": "Fallo de autenticación (Dovecot)",
    "3332": "Fallo de autenticación SMTP (Postfix SASL)",
    "9707": "Login abortado (Dovecot)",
    "9751": "Fuerza bruta por IP (Dovecot)",
    "100101": "Ataque distribuido por usuario",
    "9701": "Autenticación exitosa (Dovecot)",
    "9706": "Sesión desconectada (ruido · latido)",
    "9703": "Inicio de servicio Dovecot",
}

_RIP_RE = re.compile(r"\brip=([^\s,;>]+)")
_USER_RE = re.compile(r"\buser=<([^>]*)>")
_PROTO_RE = re.compile(r"\b(?:dovecot|postfix)/?([a-z0-9_-]+)?[:(\[]", re.IGNORECASE)

_cache: dict[tuple[Any, ...], tuple[datetime, dict[str, Any]]] = {}
_cache_locks: dict[tuple[Any, ...], asyncio.Lock] = {}


def clear_cache() -> None:
    """Clear in-memory caches and per-key locks (useful for tests)."""
    _cache.clear()
    _cache_locks.clear()


def _lock_for(key: tuple[Any, ...]) -> asyncio.Lock:
    lock = _cache_locks.get(key)
    if lock is None:
        lock = asyncio.Lock()
        _cache_locks[key] = lock
    return lock


def configured_mail_agents() -> list[str]:
    """Return configured mail agent names (default: ['patora'])."""
    settings = get_settings()
    items: list[str] = []
    for raw in (settings.mail_agents, settings.mail_agent_name):
        for part in str(raw or "").split(","):
            name = part.strip()
            if name and name not in items:
                items.append(name)
    return items or ["patora"]


def configured_internal_domains() -> set[str]:
    """Return lowercased internal domains owned by our mail servers."""
    settings = get_settings()
    domains = {
        part.strip().lower().lstrip("@")
        for part in str(settings.mail_internal_domains or "").split(",")
        if part.strip()
    }
    return domains or {"fi.mdp.edu.ar"}


def configured_roundcube_paths() -> list[str]:
    """Return lowercased URL/path markers that identify Roundcube webmail traffic."""
    settings = get_settings()
    items = [
        part.strip().lower()
        for part in str(settings.mail_roundcube_paths or "").split(",")
        if part.strip()
    ]
    return items or ["/webmail", "/roundcube", "_task=login", "_action=send"]


def clean_srcuser(value: str | None) -> str:
    """Strip surrounding angle brackets (<>) and spaces without normalizing domains."""
    if not value:
        return ""
    text = str(value).strip()
    if text.startswith("<") and text.endswith(">") and len(text) >= 2:
        text = text[1:-1].strip()
    else:
        text = text.strip("<>").strip()
    return text


def extract_rip(full_log: str | None) -> str:
    """Extract remote IP (rip=...) from a raw Dovecot full_log line."""
    if not full_log:
        return ""
    match = _RIP_RE.search(full_log)
    if not match:
        return ""
    candidate = match.group(1).strip()
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return ""


def extract_user_from_log(full_log: str | None) -> str:
    """Fallback user extraction from full_log when data.srcuser is missing."""
    if not full_log:
        return ""
    match = _USER_RE.search(full_log)
    return clean_srcuser(match.group(1)) if match else ""


def extract_protocol(full_log: str | None) -> str:
    """Extract Dovecot/Postfix daemon token (e.g. imap-login, pop3-login, smtpd)."""
    if not full_log:
        return ""
    dovecot_m = re.search(r"\bdovecot:\s*([a-z0-9_-]+)(?:[:(])", full_log, re.IGNORECASE)
    if dovecot_m:
        return dovecot_m.group(1).lower()
    postfix_m = re.search(r"\bpostfix/([a-z0-9_-]+)\[", full_log, re.IGNORECASE)
    if postfix_m:
        return f"postfix/{postfix_m.group(1).lower()}"
    return ""


def rule_label(rule_id: str, fallback: str = "") -> str:
    """Human-friendly Spanish label for known mail rules."""
    return RULE_LABELS.get(str(rule_id), fallback or f"Regla {rule_id}")


def infer_mail_service(
    rule_id: str,
    groups: list[str] | None = None,
    decoder: str = "",
    program: str = "",
) -> str:
    """Identify whether a mail rule belongs to Postfix or Dovecot."""
    haystack = " ".join([*(groups or []), decoder or "", program or ""]).lower()
    if "postfix" in haystack or str(rule_id).startswith("33"):
        return "Postfix"
    if "dovecot" in haystack or str(rule_id).startswith("97") or str(rule_id) == "100101":
        return "Dovecot"
    return "Mail"


def interval_for_minutes(minutes: int) -> str:
    """Pick date_histogram fixed_interval matching the selected window."""
    if minutes <= 30:
        return "1m"
    if minutes <= 120:
        return "5m"
    if minutes <= 360:
        return "15m"
    if minutes <= 1440:
        return "30m"
    return "6h"


def classify_pattern(attempts: int, distinct_ips: int) -> dict[str, Any]:
    """Classify account attack pattern heuristically from attempts and unique IPs."""
    ratio = round(attempts / distinct_ips, 1) if distinct_ips > 0 else float(attempts)
    if distinct_ips >= 10 and ratio <= 3.0:
        return {"pattern": "distributed", "pattern_label": "Distribuido", "ratio": ratio}
    if attempts >= 20 and ratio >= 10.0:
        return {"pattern": "brute_force", "pattern_label": "Fuerza bruta", "ratio": ratio}
    if attempts >= 15 and distinct_ips >= 3:
        return {"pattern": "mixed", "pattern_label": "Mixto", "ratio": ratio}
    return {"pattern": "low_volume", "pattern_label": "Bajo volumen", "ratio": ratio}


def window(minutes: int) -> dict[str, str]:
    end = datetime.now(timezone.utc)
    return {"gte": (end - timedelta(minutes=minutes)).isoformat(), "lt": end.isoformat()}


def _is_local_ip(ip: str) -> bool:
    if not ip:
        return False
    if ip in LOCAL_IPS:
        return True
    try:
        return ipaddress.ip_address(ip).is_loopback
    except ValueError:
        return False


def _geoip_db_loaded() -> bool:
    try:
        from services.geoip_service import GeoIPService

        return bool(GeoIPService.get_db_status().get("city_db", {}).get("loaded"))
    except Exception:
        return False


def _lookup_local_country(ip: str) -> tuple[str, str]:
    """Return (country_code, country_name) using local GeoIPService if available."""
    if not ip or not _geoip_db_loaded():
        return "", ""
    try:
        from services.geoip_service import GeoIPService

        info = GeoIPService.lookup(ip)
        return str(info.get("country_code") or ""), str(info.get("country_name") or "")
    except Exception:
        return "", ""


def _country_from_source(source: dict[str, Any], ip: str) -> str:
    geo = source.get("GeoLocation") or {}
    if isinstance(geo, dict) and geo.get("country_name"):
        return str(geo["country_name"])
    _, local_name = _lookup_local_country(ip)
    return local_name


def _agent_filter(agent: str = "") -> list[dict[str, Any]]:
    """Return agent filter clauses; empty agent searches across all mail servers."""
    clean = (agent or "").strip()
    if clean:
        return [{"term": {"agent.name": clean}}]
    return []


def _mail_auth_failure_clause() -> dict[str, Any]:
    """Match Dovecot + Postfix auth failure rules (including 3332), excluding OS sshd."""
    return {
        "bool": {
            "should": [
                {"terms": {"rule.id": list(AUTH_FAILURE_RULES)}},
                {
                    "bool": {
                        "filter": [
                            {"terms": {"rule.groups": list(MAIL_GROUPS)}},
                            {"terms": {"rule.groups": list(AUTH_GROUPS)}},
                        ],
                        "must_not": [
                            {"terms": {"rule.id": list(CORRELATION_RULES)}},
                            {"term": {"rule.id": SUCCESS_RULE}},
                            {"terms": {"rule.groups": ["sshd"]}},
                        ],
                    }
                },
            ],
            "minimum_should_match": 1,
        }
    }


def _mail_auth_all_clause() -> dict[str, Any]:
    """Match all mail auth failure rules plus correlation rules (9751, 100101)."""
    return {
        "bool": {
            "should": [
                _mail_auth_failure_clause(),
                {"terms": {"rule.id": list(CORRELATION_RULES)}},
            ],
            "minimum_should_match": 1,
        }
    }


def _auth_filter(include_local: bool, agent: str = "") -> dict[str, Any]:
    filters: list[dict[str, Any]] = [_mail_auth_failure_clause(), *_agent_filter(agent)]
    if include_local:
        return {"bool": {"filter": filters}}
    return {
        "bool": {
            "filter": filters,
            "must_not": [{"terms": {"data.srcip": list(LOCAL_IPS)}}],
        }
    }


def _coverage_scope_filter(agent: str = "") -> dict[str, Any]:
    """Scope for coverage/liveness: supports patora, multi-server and optional location prefix."""
    settings = get_settings()
    clean_agent = (agent or "").strip()
    prefix = settings.mail_log_location_prefix.strip()
    clauses: list[dict[str, Any]] = []
    if clean_agent:
        clauses.append({"term": {"agent.name": clean_agent}})
    else:
        clauses.append({
            "bool": {
                "should": [
                    {"terms": {"agent.name": configured_mail_agents()}},
                    {"terms": {"rule.groups": list(MAIL_GROUPS)}},
                ],
                "minimum_should_match": 1,
            }
        })
    if prefix:
        clauses.append({"prefix": {"location": prefix}})
    return {"bool": {"filter": clauses}}


def _total_hits(raw: dict[str, Any]) -> int:
    total = ((raw.get("hits") or {}).get("total"))
    if isinstance(total, dict):
        return int(total.get("value") or 0)
    return int(total or 0)


async def _cached(key: tuple[Any, ...], producer) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    hit = _cache.get(key)
    if hit and (now - hit[0]).total_seconds() < CACHE_TTL_SECONDS:
        return hit[1]
    async with _lock_for(key):
        now = datetime.now(timezone.utc)
        hit = _cache.get(key)
        if hit and (now - hit[0]).total_seconds() < CACHE_TTL_SECONDS:
            return hit[1]
        data = await producer()
        _cache[key] = (datetime.now(timezone.utc), data)
        return data


def _daily_indices_for_minutes(
    prefix: str,
    fallback: str,
    minutes: int,
    *,
    anchor: datetime | None = None,
) -> str:
    """Target only daily YYYY.MM.DD indices covering [now - minutes - 6h, now + 6h]."""
    end = (anchor or datetime.now(timezone.utc)).astimezone(timezone.utc)
    start = end - timedelta(minutes=minutes) - timedelta(hours=6)
    end_pad = end + timedelta(hours=6)
    days: list[str] = []
    cursor = start.date()
    last_day = end_pad.date()
    while cursor <= last_day:
        days.append(f"{prefix}{cursor.strftime('%Y.%m.%d')}")
        cursor += timedelta(days=1)
    if not days or len(days) > 35:
        return fallback
    return ",".join(days)


def alerts_index_for_minutes(minutes: int, *, anchor: datetime | None = None) -> str:
    return _daily_indices_for_minutes(ALERTS_PREFIX, ALERTS, minutes, anchor=anchor)


def archives_index_for_minutes(minutes: int, *, anchor: datetime | None = None) -> str:
    return _daily_indices_for_minutes(ARCHIVES_PREFIX, ARCHIVES, minutes, anchor=anchor)


def _format_indexer_http_error(status_code: int, body_text: str) -> str:
    snippet = (body_text or "")[:300]
    if status_code == 429 and "circuit_breaking_exception" in snippet:
        return (
            "Wazuh Indexer sin memoria JVM disponible (HTTP 429 · circuit_breaking_exception). "
            "Aumentá el heap en /etc/wazuh-indexer/jvm.options o cerrá índices viejos."
        )
    if status_code == 429:
        return f"Wazuh Indexer saturado (HTTP 429): {snippet}"
    return f"Wazuh Indexer HTTP {status_code}: {snippet}"


async def _search_index(target_index: str, body: dict[str, Any]) -> dict[str, Any]:
    """Execute a read-only OpenSearch query with transient retry and clean 404/429 handling."""
    client = get_indexer_client()
    if not client.is_configured():
        raise RuntimeError("Wazuh Indexer sin configurar (WAZUH_INDEXER_URL vacío)")

    params = {"ignore_unavailable": "true", "allow_no_indices": "true"}
    last_exc: Exception | None = None
    for attempt in range(2):
        try:
            async with client._get_request_lock():
                response = await client._get_client().post(
                    f"/{target_index}/_search",
                    params=params,
                    json=body,
                )
            if response.status_code == 404:
                return {"hits": {"total": {"value": 0}, "hits": []}, "aggregations": {}}
            if response.status_code >= 400:
                raise RuntimeError(_format_indexer_http_error(response.status_code, response.text))
            raw = response.json()
            if "hits" not in raw:
                raise RuntimeError("Respuesta inesperada de Wazuh Indexer (sin bloque hits)")
            return raw
        except (
            httpx.ConnectTimeout,
            httpx.ConnectError,
            httpx.ReadError,
            httpx.RemoteProtocolError,
        ) as exc:
            last_exc = exc
            await client._reset_client()
            if attempt == 0:
                await asyncio.sleep(0.25)
                continue
            raise RuntimeError(
                f"Error de conexión con Wazuh Indexer ({type(exc).__name__}): {exc}"
            ) from exc
    raise RuntimeError(f"No se pudo consultar Wazuh Indexer: {last_exc}")


async def _search_alerts(body: dict[str, Any], *, index: str | None = None) -> dict[str, Any]:
    return await _search_index(index or ALERTS, body)


async def _search_archives(body: dict[str, Any], *, index: str | None = None) -> dict[str, Any]:
    return await _search_index(index or ARCHIVES, body)


def _merge_timelines(
    primary_buckets: list[dict[str, Any]],
    local_buckets: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    by_key: dict[int, dict[str, Any]] = {}
    for bucket in primary_buckets:
        key = int(bucket.get("key") or 0)
        by_key[key] = {
            "at": bucket.get("key_as_string") or "",
            "failures": int(bucket.get("doc_count") or 0),
            "local_failures": 0,
        }
    for bucket in local_buckets:
        key = int(bucket.get("key") or 0)
        entry = by_key.setdefault(
            key,
            {"at": bucket.get("key_as_string") or "", "failures": 0, "local_failures": 0},
        )
        entry["local_failures"] = int(bucket.get("doc_count") or 0)
        if not entry["at"] and bucket.get("key_as_string"):
            entry["at"] = bucket["key_as_string"]
    return [by_key[k] for k in sorted(by_key)]


async def _fetch_geo_origin(
    total_unique_ips: int,
    bounds: dict[str, str],
    include_local: bool,
    top_ip_keys: list[str],
    *,
    index: str,
    agent: str = "",
) -> tuple[dict[str, Any], dict[str, str]]:
    """Build foreign-IP breakdown + per-IP countries in isolation so mapping quirks never break overview."""
    settings = get_settings()
    home_country = settings.mail_home_country
    home_code = settings.mail_home_country_code.upper()
    ip_countries: dict[str, str] = {}

    if total_unique_ips == 0:
        return (
            {
                "source": "wazuh_geolocation",
                "available": True,
                "home_country": home_country,
                "total_unique_ips": 0,
                "foreign_ips": 0,
                "home_ips": 0,
                "unknown_ips": 0,
                "foreign_percent": 0.0,
                "partial": False,
                "note": None,
                "top_countries": [],
            },
            ip_countries,
        )

    geo_errors: list[str] = []
    auth_clause = _auth_filter(include_local, agent)
    for country_field in ("GeoLocation.country_name", "GeoLocation.country_name.keyword"):
        try:
            aggs: dict[str, Any] = {
                "geo_home": {
                    "filter": {"term": {country_field: home_country}},
                    "aggs": {"ips": {"cardinality": {"field": "data.srcip"}}},
                },
                "geo_foreign": {
                    "filter": {
                        "bool": {
                            "filter": [{"exists": {"field": country_field}}],
                            "must_not": [{"term": {country_field: home_country}}],
                        }
                    },
                    "aggs": {"ips": {"cardinality": {"field": "data.srcip"}}},
                },
                "geo_missing": {
                    "filter": {"bool": {"must_not": [{"exists": {"field": country_field}}]}},
                    "aggs": {"ips": {"cardinality": {"field": "data.srcip"}}},
                },
                "top_countries": {
                    "terms": {"field": country_field, "size": 10},
                    "aggs": {"ips": {"cardinality": {"field": "data.srcip"}}},
                },
            }
            if top_ip_keys:
                aggs["ip_country_map"] = {
                    "filter": {"terms": {"data.srcip": top_ip_keys[:50]}},
                    "aggs": {
                        "by_ip": {
                            "terms": {"field": "data.srcip", "size": 50},
                            "aggs": {"pais": {"terms": {"field": country_field, "size": 1}}},
                        }
                    },
                }

            raw_geo = await _search_alerts(
                {
                    "size": 0,
                    "query": {"bool": {"filter": [{"range": {"timestamp": bounds}}, auth_clause]}},
                    "aggs": aggs,
                },
                index=index,
            )
            ga = raw_geo.get("aggregations") or {}
            ar_ips = int(((ga.get("geo_home") or {}).get("ips") or {}).get("value") or 0)
            foreign_ips = int(((ga.get("geo_foreign") or {}).get("ips") or {}).get("value") or 0)
            unknown_ips = int(((ga.get("geo_missing") or {}).get("ips") or {}).get("value") or 0)
            country_buckets = (ga.get("top_countries") or {}).get("buckets") or []

            for ip_b in (((ga.get("ip_country_map") or {}).get("by_ip") or {}).get("buckets") or []):
                ip_val = str(ip_b.get("key") or "")
                pb = (ip_b.get("pais") or {}).get("buckets") or []
                if ip_val and pb and pb[0].get("key"):
                    ip_countries[ip_val] = str(pb[0]["key"])

            if ar_ips > 0 or foreign_ips > 0 or country_buckets:
                known_total = ar_ips + foreign_ips
                denom = total_unique_ips if total_unique_ips > 0 else known_total
                top_countries = [
                    {
                        "country": str(b.get("key") or ""),
                        "ips": int(((b.get("ips") or {}).get("value")) or 0),
                        "attempts": int(b.get("doc_count") or 0),
                        "is_home": str(b.get("key") or "").lower() == home_country.lower(),
                    }
                    for b in country_buckets
                    if b.get("key")
                ]
                top_countries.sort(key=lambda row: (-row["ips"], -row["attempts"], row["country"]))
                return (
                    {
                        "source": "wazuh_geolocation",
                        "available": True,
                        "home_country": home_country,
                        "total_unique_ips": total_unique_ips,
                        "foreign_ips": foreign_ips,
                        "home_ips": ar_ips,
                        "unknown_ips": unknown_ips,
                        "foreign_percent": round(100.0 * foreign_ips / denom, 1) if denom > 0 else 0.0,
                        "partial": False,
                        "note": None,
                        "top_countries": top_countries[:8],
                    },
                    ip_countries,
                )
            break
        except Exception as exc:
            geo_errors.append(f"{country_field}: {str(exc)[:120]}")
            continue

    if _geoip_db_loaded():
        try:
            raw_ips = await _search_alerts(
                {
                    "size": 0,
                    "query": {"bool": {"filter": [{"range": {"timestamp": bounds}}, auth_clause]}},
                    "aggs": {"ips": {"terms": {"field": "data.srcip", "size": 2000}}},
                },
                index=index,
            )
            ip_buckets = ((raw_ips.get("aggregations") or {}).get("ips") or {}).get("buckets") or []
            home_count = 0
            foreign_count = 0
            unknown_count = 0
            countries: dict[str, dict[str, Any]] = {}
            for bucket in ip_buckets:
                ip = str(bucket.get("key") or "")
                attempts = int(bucket.get("doc_count") or 0)
                code, name = _lookup_local_country(ip)
                if not code or code == "LOCAL":
                    unknown_count += 1
                    continue
                label = name or code
                ip_countries[ip] = label
                if code.upper() == home_code:
                    home_count += 1
                else:
                    foreign_count += 1
                entry = countries.setdefault(
                    label,
                    {"country": label, "ips": 0, "attempts": 0, "is_home": code.upper() == home_code},
                )
                entry["ips"] += 1
                entry["attempts"] += attempts
            sample_total = len(ip_buckets)
            partial = total_unique_ips > sample_total
            ranked = sorted(countries.values(), key=lambda r: (-r["ips"], -r["attempts"], r["country"]))
            return (
                {
                    "source": "netshield_geoip",
                    "available": True,
                    "home_country": home_country,
                    "total_unique_ips": total_unique_ips,
                    "foreign_ips": foreign_count,
                    "home_ips": home_count,
                    "unknown_ips": unknown_count,
                    "foreign_percent": round(100.0 * foreign_count / sample_total, 1) if sample_total else 0.0,
                    "partial": partial,
                    "note": (
                        "GeoLocation no vino poblado desde Wazuh; calculado con GeoLite2 local"
                        + (f" sobre top {sample_total} IPs." if partial else ".")
                    ),
                    "top_countries": ranked[:8],
                },
                ip_countries,
            )
        except Exception as exc:
            geo_errors.append(f"GeoIP local: {str(exc)[:100]}")

    note = "GeoLocation no disponible en Wazuh Indexer ni base GeoLite2 local en NetShield."
    if geo_errors:
        note = f"GeoLocation no disponible ({geo_errors[-1]})."
    return (
        {
            "source": "unavailable",
            "available": False,
            "home_country": home_country,
            "total_unique_ips": total_unique_ips,
            "foreign_ips": None,
            "home_ips": None,
            "unknown_ips": total_unique_ips,
            "foreign_percent": None,
            "partial": False,
            "note": note,
            "top_countries": [],
        },
        ip_countries,
    )


def _parse_rule_breakdown_bucket(
    bucket: dict[str, Any],
    total_failures: int,
    *,
    is_correlation: bool,
) -> dict[str, Any]:
    rid = str(bucket.get("key") or "")
    count = int(bucket.get("doc_count") or 0)
    sample_hits = (((bucket.get("sample") or {}).get("hits") or {}).get("hits") or [])
    sample_src = (sample_hits[0].get("_source") or {}) if sample_hits else {}
    s_rule = sample_src.get("rule") or {}
    groups = [str(g) for g in (s_rule.get("groups") or [])]
    decoder = str((sample_src.get("decoder") or {}).get("name") or "")
    program = str((sample_src.get("predecoder") or {}).get("program_name") or "")
    description = str(s_rule.get("description") or "") or rule_label(rid)
    return {
        "rule_id": rid,
        "label": rule_label(rid, description),
        "description": description,
        "service": infer_mail_service(rid, groups, decoder, program),
        "level": int(s_rule.get("level") or 0),
        "groups": groups,
        "decoder": decoder,
        "is_correlation": is_correlation,
        "count": count,
        "percent": (
            round(100.0 * count / total_failures, 1)
            if (total_failures > 0 and not is_correlation)
            else 0.0
        ),
        "distinct_ips": int((bucket.get("ips_distintas") or {}).get("value") or 0),
        "last_at": (bucket.get("last") or {}).get("value_as_string"),
    }


async def overview(
    minutes: int = 5,
    include_local: bool = False,
    agent: str = "",
) -> dict[str, Any]:
    """Main dashboard payload for Servidor de mail."""
    clean_agent = (agent or "").strip()
    return await _cached(
        ("overview", minutes, include_local, clean_agent),
        lambda: _overview_uncached(minutes, include_local, clean_agent),
    )


async def _overview_uncached(
    minutes: int,
    include_local: bool,
    agent: str,
) -> dict[str, Any]:
    settings = get_settings()
    bounds = window(minutes)
    interval = interval_for_minutes(minutes)
    home_country = settings.mail_home_country
    target_index = alerts_index_for_minutes(minutes)
    agent_filters = _agent_filter(agent)

    rule_sample_agg = {
        "ips_distintas": {"cardinality": {"field": "data.srcip"}},
        "last": {"max": {"field": "timestamp"}},
        "sample": {
            "top_hits": {
                "size": 1,
                "sort": [{"timestamp": "desc"}],
                "_source": [
                    "rule.description",
                    "rule.level",
                    "rule.groups",
                    "decoder.name",
                    "predecoder.program_name",
                ],
            }
        },
    }

    body = {
        "size": 0,
        "track_total_hits": True,
        "query": {
            "bool": {
                "filter": [
                    _mail_auth_all_clause(),
                    {"range": {"timestamp": bounds}},
                    *agent_filters,
                ]
            }
        },
        "aggs": {
            "all_agents": {"terms": {"field": "agent.name", "size": 20}},
            "correlation": {
                "filter": {"terms": {"rule.id": list(CORRELATION_RULES)}},
                "aggs": {
                    "by_rule": {
                        "terms": {"field": "rule.id", "size": 15},
                        "aggs": rule_sample_agg,
                    },
                },
            },
            "local_failures": {
                "filter": {
                    "bool": {
                        "filter": [
                            _mail_auth_failure_clause(),
                            {"terms": {"data.srcip": list(LOCAL_IPS)}},
                        ]
                    }
                },
                "aggs": {
                    "timeline": {
                        "date_histogram": {
                            "field": "timestamp",
                            "fixed_interval": interval,
                            "min_doc_count": 0,
                            "time_zone": TIMEZONE_OFFSET,
                        }
                    },
                    "top_mails": {
                        "terms": {"field": "data.srcuser", "size": 15},
                        "aggs": {"last": {"max": {"field": "timestamp"}}},
                    },
                },
            },
            "auth_failures": {
                "filter": _auth_filter(include_local),
                "aggs": {
                    "timeline": {
                        "date_histogram": {
                            "field": "timestamp",
                            "fixed_interval": interval,
                            "min_doc_count": 0,
                            "time_zone": TIMEZONE_OFFSET,
                        }
                    },
                    "by_rule": {
                        "terms": {"field": "rule.id", "size": 25},
                        "aggs": rule_sample_agg,
                    },
                    "without_user": {
                        "filter": {"bool": {"must_not": [{"exists": {"field": "data.srcuser"}}]}}
                    },
                    "top_mails": {
                        "terms": {"field": "data.srcuser", "size": 50},
                        "aggs": {
                            "ips_distintas": {"cardinality": {"field": "data.srcip"}},
                            "last": {"max": {"field": "timestamp"}},
                        },
                    },
                    "top_ips": {
                        "terms": {"field": "data.srcip", "size": 50},
                        "aggs": {
                            "cuentas_distintas": {"cardinality": {"field": "data.srcuser"}},
                            "cuentas": {"terms": {"field": "data.srcuser", "size": 5}},
                            "last": {"max": {"field": "timestamp"}},
                        },
                    },
                    "mails_unicos": {"cardinality": {"field": "data.srcuser"}},
                    "ips_unicas": {"cardinality": {"field": "data.srcip"}},
                    "por_agente": {"terms": {"field": "agent.name", "size": 15}},
                },
            },
        },
    }

    raw = await _search_alerts(body, index=target_index)
    aggs = raw.get("aggregations") or {}
    auth = aggs.get("auth_failures") or {}
    local_agg = aggs.get("local_failures") or {}
    corr_agg = aggs.get("correlation") or {}

    total_failures = int(auth.get("doc_count") or 0)
    unique_accounts = int((auth.get("mails_unicos") or {}).get("value") or 0)
    unique_ips = int((auth.get("ips_unicas") or {}).get("value") or 0)
    local_total = int(local_agg.get("doc_count") or 0)
    failures_without_user = int((auth.get("without_user") or {}).get("doc_count") or 0)

    rule_counts: dict[str, int] = {r: 0 for r in AUTH_ALL_RULES}
    rules_breakdown: list[dict[str, Any]] = []
    for bucket in (auth.get("by_rule") or {}).get("buckets") or []:
        rid = str(bucket.get("key") or "")
        if not rid:
            continue
        rule_counts[rid] = int(bucket.get("doc_count") or 0)
        rules_breakdown.append(_parse_rule_breakdown_bucket(bucket, total_failures, is_correlation=False))
    for bucket in (corr_agg.get("by_rule") or {}).get("buckets") or []:
        rid = str(bucket.get("key") or "")
        if not rid:
            continue
        rule_counts[rid] = int(bucket.get("doc_count") or 0)
        rules_breakdown.append(_parse_rule_breakdown_bucket(bucket, total_failures, is_correlation=True))
    rules_breakdown.sort(key=lambda row: (row["is_correlation"], -row["count"], row["rule_id"]))

    timeline = _merge_timelines(
        (auth.get("timeline") or {}).get("buckets") or [],
        (local_agg.get("timeline") or {}).get("buckets") or [],
    )
    peak_bucket = max((row["failures"] for row in timeline), default=0)

    accounts: list[dict[str, Any]] = []
    distributed_count = 0
    for bucket in (auth.get("top_mails") or {}).get("buckets") or []:
        raw_user = str(bucket.get("key") or "")
        display_user = clean_srcuser(raw_user)
        if not display_user:
            continue
        attempts = int(bucket.get("doc_count") or 0)
        distinct_ips = int((bucket.get("ips_distintas") or {}).get("value") or 0)
        cls = classify_pattern(attempts, distinct_ips)
        if cls["pattern"] == "distributed":
            distributed_count += 1
        accounts.append({
            "account": display_user,
            "raw_account": raw_user,
            "attempts": attempts,
            "percent": round(100.0 * attempts / total_failures, 2) if total_failures else 0.0,
            "distinct_ips": distinct_ips,
            "ratio": cls["ratio"],
            "pattern": cls["pattern"],
            "pattern_label": cls["pattern_label"],
            "last_at": (bucket.get("last") or {}).get("value_as_string"),
        })

    raw_top_ips = (auth.get("top_ips") or {}).get("buckets") or []
    top_ip_keys = [str(b.get("key") or "") for b in raw_top_ips if b.get("key")]
    geo_origin, ip_countries = await _fetch_geo_origin(
        unique_ips, bounds, include_local, top_ip_keys, index=target_index, agent=agent,
    )

    top_ips: list[dict[str, Any]] = []
    for bucket in raw_top_ips:
        ip = str(bucket.get("key") or "")
        if not ip:
            continue
        country = ip_countries.get(ip, "")
        if not country:
            _, country = _lookup_local_country(ip)
        accounts_list = [
            {
                "account": clean_srcuser(str(sub.get("key") or "")),
                "attempts": int(sub.get("doc_count") or 0),
            }
            for sub in (bucket.get("cuentas") or {}).get("buckets") or []
            if clean_srcuser(str(sub.get("key") or ""))
        ]
        top_ips.append({
            "ip": ip,
            "country": country or None,
            "is_foreign": (
                bool(country) and country.lower() != home_country.lower()
                and not _is_local_ip(ip)
            ),
            "attempts": int(bucket.get("doc_count") or 0),
            "distinct_accounts": int((bucket.get("cuentas_distintas") or {}).get("value") or 0),
            "accounts": accounts_list,
            "last_at": (bucket.get("last") or {}).get("value_as_string"),
        })

    local_accounts = [
        {
            "account": clean_srcuser(str(b.get("key") or "")),
            "attempts": int(b.get("doc_count") or 0),
            "last_at": (b.get("last") or {}).get("value_as_string"),
        }
        for b in (local_agg.get("top_mails") or {}).get("buckets") or []
        if clean_srcuser(str(b.get("key") or ""))
    ]

    # Reuse cached 7d compromises if already warm; otherwise on-demand in Compromises tab.
    compromise_summary: dict[str, Any] = {
        "days": 7,
        "checked": False,
        "possible_compromises": 0,
        "affected_ips": 0,
        "affected_accounts": [],
        "error": None,
        "diagnostics": [],
    }
    cached_comp = _cache.get(("compromises", 7, False, agent))
    if cached_comp and (datetime.now(timezone.utc) - cached_comp[0]).total_seconds() < CACHE_TTL_SECONDS * 4:
        comp = cached_comp[1]
        items = comp.get("possible_compromises") or []
        compromise_summary = {
            "days": 7,
            "checked": True,
            "possible_compromises": len(items),
            "affected_ips": len({row["ip"] for row in items if row.get("ip")}),
            "affected_accounts": sorted({row["account"] for row in items if row.get("account")})[:5],
            "error": None,
            "diagnostics": comp.get("diagnostics") or [],
        }

    agents = [
        {"name": str(b.get("key") or ""), "events": int(b.get("doc_count") or 0)}
        for b in (auth.get("por_agente") or {}).get("buckets") or []
    ]
    available_servers: list[str] = list(configured_mail_agents())
    for bucket in (aggs.get("all_agents") or {}).get("buckets") or []:
        name = str(bucket.get("key") or "").strip()
        if name and name not in available_servers:
            available_servers.append(name)
    if agent and agent not in available_servers:
        available_servers.append(agent)

    active_server_label = (
        agent
        if agent
        else (available_servers[0] if len(available_servers) == 1 else f"{len(available_servers)} servidores")
    )

    diagnostics: list[str] = []
    if geo_origin.get("note"):
        diagnostics.append(str(geo_origin["note"]))
    if compromise_summary.get("error"):
        diagnostics.append(str(compromise_summary["error"]))

    return {
        "minutes": minutes,
        "interval": interval,
        "include_local": include_local,
        "selected_agent": agent,
        "available_servers": available_servers,
        "server_label": active_server_label,
        "agent_label": agent or ", ".join(available_servers),
        "total_failures": total_failures,
        "failures_without_user": failures_without_user,
        "unique_accounts": unique_accounts,
        "distributed_accounts": distributed_count,
        "unique_ips": unique_ips,
        "avg_attempts_per_ip": round(total_failures / unique_ips, 1) if unique_ips else 0.0,
        "peak_bucket": peak_bucket,
        "local_failures_total": local_total,
        "local_accounts": local_accounts,
        "rule_counts": rule_counts,
        "rules_breakdown": rules_breakdown,
        "geo_origin": geo_origin,
        "compromise_summary": compromise_summary,
        "timeline": timeline,
        "accounts": accounts,
        "top_ips": top_ips,
        "agents": agents,
        "diagnostics": diagnostics,
    }


async def account_detail(
    account: str,
    minutes: int = 5,
    include_local: bool = False,
    agent: str = "",
) -> dict[str, Any]:
    """Detailed breakdown for a single account (without normalizing domains)."""
    cleaned = clean_srcuser(account)
    clean_agent = (agent or "").strip()
    bounds = window(minutes)
    interval = interval_for_minutes(minutes)
    target_index = alerts_index_for_minutes(minutes)
    variants = list(dict.fromkeys((cleaned, f"<{cleaned}>")))

    base_filters: list[dict[str, Any]] = [
        {"range": {"timestamp": bounds}},
        _auth_filter(include_local, clean_agent),
        {"terms": {"data.srcuser": variants}},
    ]

    raw = await _search_alerts(
        {
            "size": 25,
            "track_total_hits": True,
            "sort": [{"timestamp": "desc"}],
            "_source": [
                "timestamp", "agent.name", "data.srcuser", "data.srcip",
                "GeoLocation", "rule.id", "rule.description", "full_log",
            ],
            "query": {"bool": {"filter": base_filters}},
            "aggs": {
                "timeline": {
                    "date_histogram": {
                        "field": "timestamp",
                        "fixed_interval": interval,
                        "min_doc_count": 0,
                        "time_zone": TIMEZONE_OFFSET,
                    }
                },
                "ips_distintas": {"cardinality": {"field": "data.srcip"}},
                "top_ips": {
                    "terms": {"field": "data.srcip", "size": 15},
                    "aggs": {"last": {"max": {"field": "timestamp"}}},
                },
                "first": {"min": {"field": "timestamp"}},
                "last": {"max": {"field": "timestamp"}},
            },
        },
        index=target_index,
    )

    attempts = _total_hits(raw)
    if attempts == 0:
        return {"found": False, "account": cleaned, "minutes": minutes, "interval": interval}

    aggs = raw.get("aggregations") or {}
    distinct_ips = int((aggs.get("ips_distintas") or {}).get("value") or 0)
    cls = classify_pattern(attempts, distinct_ips)

    recent = []
    protocols: set[str] = set()
    recent_countries: dict[str, str] = {}
    for hit in (raw.get("hits") or {}).get("hits") or []:
        src = hit.get("_source") or {}
        data = src.get("data") or {}
        rule = src.get("rule") or {}
        ip = str(data.get("srcip") or "")
        full_log = str(src.get("full_log") or "")
        proto = extract_protocol(full_log)
        if proto:
            protocols.add(proto)
        country = _country_from_source(src, ip)
        if ip and country and ip not in recent_countries:
            recent_countries[ip] = country
        rid = str(rule.get("id") or "")
        recent.append({
            "at": src.get("timestamp"),
            "ip": ip or None,
            "country": country or None,
            "rule_id": rid,
            "rule_label": rule_label(rid, str(rule.get("description") or "")),
            "agent_name": (src.get("agent") or {}).get("name"),
            "full_log": full_log,
        })

    top_ips = []
    for bucket in (aggs.get("top_ips") or {}).get("buckets") or []:
        ip = str(bucket.get("key") or "")
        if not ip:
            continue
        country = recent_countries.get(ip, "")
        if not country:
            _, country = _lookup_local_country(ip)
        top_ips.append({
            "ip": ip,
            "country": country or None,
            "attempts": int(bucket.get("doc_count") or 0),
            "last_at": (bucket.get("last") or {}).get("value_as_string"),
        })

    attacker_ip_set = {row["ip"] for row in top_ips if not _is_local_ip(row["ip"])}
    compromise_hits: list[dict[str, Any]] = []
    compromise_note: str | None = None
    if attacker_ip_set:
        try:
            raw_9701 = await _search_alerts(
                {
                    "size": 50,
                    "sort": [{"timestamp": "desc"}],
                    "_source": ["timestamp", "data.srcuser", "data.srcip", "GeoLocation", "full_log"],
                    "query": {
                        "bool": {
                            "filter": [
                                {"term": {"rule.id": SUCCESS_RULE}},
                                {"terms": {"data.srcuser": variants}},
                                {"range": {"timestamp": window(7 * 24 * 60)}},
                                *_agent_filter(clean_agent),
                            ]
                        }
                    },
                },
                index=alerts_index_for_minutes(7 * 24 * 60),
            )
            used_log_fallback = False
            for hit in (raw_9701.get("hits") or {}).get("hits") or []:
                src = hit.get("_source") or {}
                data = src.get("data") or {}
                ip = str(data.get("srcip") or "")
                if not ip:
                    ip = extract_rip(src.get("full_log"))
                    if ip:
                        used_log_fallback = True
                if ip and ip in attacker_ip_set:
                    compromise_hits.append({
                        "at": src.get("timestamp"),
                        "ip": ip,
                        "country": _country_from_source(src, ip) or None,
                        "full_log": str(src.get("full_log") or ""),
                    })
            if used_log_fallback:
                compromise_note = "9701 no decodificó data.srcip; IP extraída desde full_log (rip=)."
        except Exception as exc:
            compromise_note = f"No se pudo verificar 9701 para esta cuenta: {str(exc)[:120]}"

    timeline = [
        {"at": b.get("key_as_string") or "", "failures": int(b.get("doc_count") or 0)}
        for b in (aggs.get("timeline") or {}).get("buckets") or []
    ]

    return {
        "found": True,
        "account": cleaned,
        "minutes": minutes,
        "interval": interval,
        "attempts": attempts,
        "distinct_ips": distinct_ips,
        "ratio": cls["ratio"],
        "pattern": cls["pattern"],
        "pattern_label": cls["pattern_label"],
        "protocols": sorted(protocols),
        "first_at": (aggs.get("first") or {}).get("value_as_string"),
        "last_at": (aggs.get("last") or {}).get("value_as_string"),
        "timeline": timeline,
        "top_ips": top_ips,
        "compromises_7d": compromise_hits,
        "compromise_note": compromise_note,
        "recent": recent,
    }


async def events(
    minutes: int = 5,
    include_local: bool = False,
    account: str = "",
    ip: str = "",
    rule_id: str = "",
    page: int = 1,
    page_size: int = 25,
    agent: str = "",
) -> dict[str, Any]:
    """Paginated, filterable table of recent auth-failure & correlation alerts."""
    bounds = window(minutes)
    clean_rule = (rule_id or "").strip()
    rule_clause: dict[str, Any] = (
        {"term": {"rule.id": clean_rule}} if clean_rule else _mail_auth_all_clause()
    )
    filters: list[dict[str, Any]] = [
        rule_clause,
        {"range": {"timestamp": bounds}},
        *_agent_filter(agent),
    ]
    must_not: list[dict[str, Any]] = []
    if not include_local and not ip:
        must_not.append({"terms": {"data.srcip": list(LOCAL_IPS)}})
    if account:
        cleaned = clean_srcuser(account)
        filters.append({"terms": {"data.srcuser": list(dict.fromkeys((cleaned, f"<{cleaned}>")))}})
    if ip:
        filters.append({"term": {"data.srcip": ip.strip()}})

    query: dict[str, Any] = {"bool": {"filter": filters}}
    if must_not:
        query["bool"]["must_not"] = must_not

    offset = (page - 1) * page_size
    raw = await _search_alerts(
        {
            "from": offset,
            "size": page_size,
            "track_total_hits": True,
            "sort": [{"timestamp": "desc"}],
            "_source": [
                "timestamp", "agent.name", "location", "data.srcuser", "data.srcip",
                "GeoLocation", "rule.id", "rule.level", "rule.description", "full_log",
            ],
            "query": query,
        },
        index=alerts_index_for_minutes(minutes),
    )

    items = []
    for hit in (raw.get("hits") or {}).get("hits") or []:
        src = hit.get("_source") or {}
        data = src.get("data") or {}
        rule = src.get("rule") or {}
        src_ip = str(data.get("srcip") or "")
        rid = str(rule.get("id") or "")
        items.append({
            "at": src.get("timestamp"),
            "account": clean_srcuser(data.get("srcuser")) or "—",
            "ip": src_ip or None,
            "country": _country_from_source(src, src_ip) or None,
            "rule_id": rid,
            "rule_level": int(rule.get("level") or 0),
            "rule_label": rule_label(rid, str(rule.get("description") or "")),
            "rule_description": str(rule.get("description") or ""),
            "agent_name": (src.get("agent") or {}).get("name"),
            "location": src.get("location"),
            "full_log": str(src.get("full_log") or ""),
        })

    return {
        "minutes": minutes,
        "page": page,
        "page_size": page_size,
        "total": _total_hits(raw),
        "items": items,
    }


async def compromises(
    days: int = 7,
    include_local: bool = False,
    agent: str = "",
) -> dict[str, Any]:
    """Cross-check attacker IPs against 9701 successes + detect foreign 9701 logins."""
    clean_agent = (agent or "").strip()
    return await _cached(
        ("compromises", days, include_local, clean_agent),
        lambda: _compromises_uncached(days, include_local, clean_agent),
    )


async def _compromises_uncached(
    days: int,
    include_local: bool,
    agent: str,
) -> dict[str, Any]:
    settings = get_settings()
    home_country = settings.mail_home_country
    home_code = settings.mail_home_country_code.upper()
    window_minutes = days * 24 * 60
    bounds = window(window_minutes)
    target_index = alerts_index_for_minutes(window_minutes)
    agent_filters = _agent_filter(agent)
    diagnostics: list[str] = []

    raw_attackers = await _search_alerts(
        {
            "size": 0,
            "query": {
                "bool": {
                    "filter": [{"range": {"timestamp": bounds}}, _auth_filter(include_local, agent)]
                }
            },
            "aggs": {
                "ips_unicas": {"cardinality": {"field": "data.srcip"}},
                "top_ips": {
                    "terms": {"field": "data.srcip", "size": 500},
                    "aggs": {"last": {"max": {"field": "timestamp"}}},
                },
            },
        },
        index=target_index,
    )
    att_aggs = raw_attackers.get("aggregations") or {}
    total_attacker_ips = int((att_aggs.get("ips_unicas") or {}).get("value") or 0)
    attacker_meta: dict[str, dict[str, Any]] = {}
    for bucket in (att_aggs.get("top_ips") or {}).get("buckets") or []:
        ip = str(bucket.get("key") or "")
        if ip:
            attacker_meta[ip] = {
                "prior_failures": int(bucket.get("doc_count") or 0),
                "last_failure_at": (bucket.get("last") or {}).get("value_as_string"),
            }
    if total_attacker_ips > len(attacker_meta) and attacker_meta:
        diagnostics.append(
            f"Cruce evaluado sobre las top {len(attacker_meta)} de {total_attacker_ips} IPs atacantes."
        )

    raw_probe = await _search_alerts(
        {
            "size": 0,
            "track_total_hits": True,
            "query": {
                "bool": {
                    "filter": [
                        {"term": {"rule.id": SUCCESS_RULE}},
                        {"range": {"timestamp": bounds}},
                        *agent_filters,
                    ]
                }
            },
            "aggs": {
                "with_srcip": {"filter": {"exists": {"field": "data.srcip"}}},
                "with_geo": {"filter": {"exists": {"field": "GeoLocation.country_name"}}},
            },
        },
        index=target_index,
    )
    total_9701 = _total_hits(raw_probe)
    probe_aggs = raw_probe.get("aggregations") or {}
    with_srcip_9701 = int((probe_aggs.get("with_srcip") or {}).get("doc_count") or 0)
    with_geo_9701 = int((probe_aggs.get("with_geo") or {}).get("doc_count") or 0)

    possible_compromises: list[dict[str, Any]] = []
    used_rip_fallback = False

    if attacker_meta and total_9701 > 0:
        if with_srcip_9701 > 0:
            raw_comp = await _search_alerts(
                {
                    "size": 50,
                    "sort": [{"timestamp": "desc"}],
                    "_source": [
                        "timestamp", "data.srcuser", "data.srcip",
                        "GeoLocation", "agent.name", "full_log",
                    ],
                    "query": {
                        "bool": {
                            "filter": [
                                {"term": {"rule.id": SUCCESS_RULE}},
                                {"terms": {"data.srcip": list(attacker_meta.keys())}},
                                {"range": {"timestamp": bounds}},
                                *agent_filters,
                            ]
                        }
                    },
                },
                index=target_index,
            )
            for hit in (raw_comp.get("hits") or {}).get("hits") or []:
                src = hit.get("_source") or {}
                data = src.get("data") or {}
                ip = str(data.get("srcip") or "")
                meta = attacker_meta.get(ip) or {}
                user = clean_srcuser(data.get("srcuser")) or extract_user_from_log(src.get("full_log"))
                possible_compromises.append({
                    "at": src.get("timestamp"),
                    "ip": ip,
                    "country": _country_from_source(src, ip) or None,
                    "account": user or "—",
                    "prior_failures": meta.get("prior_failures", 0),
                    "last_failure_at": meta.get("last_failure_at"),
                    "extracted_from_log": False,
                    "full_log": str(src.get("full_log") or ""),
                })
        else:
            used_rip_fallback = True
            diagnostics.append(
                "Regla 9701 no decodifica data.srcip en Wazuh; se extrajo rip= desde full_log (últimos 500 logins)."
            )
            raw_recent_9701 = await _search_alerts(
                {
                    "size": 500,
                    "sort": [{"timestamp": "desc"}],
                    "_source": ["timestamp", "data.srcuser", "GeoLocation", "full_log"],
                    "query": {
                        "bool": {
                            "filter": [
                                {"term": {"rule.id": SUCCESS_RULE}},
                                {"range": {"timestamp": bounds}},
                                *agent_filters,
                            ]
                        }
                    },
                },
                index=target_index,
            )
            for hit in (raw_recent_9701.get("hits") or {}).get("hits") or []:
                src = hit.get("_source") or {}
                full_log = str(src.get("full_log") or "")
                ip = extract_rip(full_log)
                if not ip or ip not in attacker_meta:
                    continue
                meta = attacker_meta[ip]
                user = clean_srcuser((src.get("data") or {}).get("srcuser")) or extract_user_from_log(full_log)
                possible_compromises.append({
                    "at": src.get("timestamp"),
                    "ip": ip,
                    "country": _country_from_source(src, ip) or None,
                    "account": user or "—",
                    "prior_failures": meta.get("prior_failures", 0),
                    "last_failure_at": meta.get("last_failure_at"),
                    "extracted_from_log": True,
                    "full_log": full_log,
                })
                if len(possible_compromises) >= 50:
                    break

    foreign_logins: list[dict[str, Any]] = []
    foreign_total = 0
    foreign_countries: list[dict[str, Any]] = []
    foreign_geo_source = "unavailable"

    if total_9701 == 0:
        foreign_geo_source = "wazuh_geolocation"
    elif with_geo_9701 > 0:
        raw_foreign = None
        for country_field in ("GeoLocation.country_name", "GeoLocation.country_name.keyword"):
            try:
                f_must_not: list[dict[str, Any]] = [{"term": {country_field: home_country}}]
                if not include_local:
                    f_must_not.append({"terms": {"data.srcip": list(LOCAL_IPS)}})
                raw_foreign = await _search_alerts(
                    {
                        "size": 50,
                        "track_total_hits": True,
                        "sort": [{"timestamp": "desc"}],
                        "_source": ["timestamp", "data.srcuser", "data.srcip", "GeoLocation", "full_log"],
                        "query": {
                            "bool": {
                                "filter": [
                                    {"term": {"rule.id": SUCCESS_RULE}},
                                    {"range": {"timestamp": bounds}},
                                    {"exists": {"field": country_field}},
                                    *agent_filters,
                                ],
                                "must_not": f_must_not,
                            }
                        },
                        "aggs": {
                            "countries": {
                                "terms": {"field": country_field, "size": 10},
                                "aggs": {"accounts": {"cardinality": {"field": "data.srcuser"}}},
                            }
                        },
                    },
                    index=target_index,
                )
                foreign_geo_source = "wazuh_geolocation"
                break
            except Exception as exc:
                diagnostics.append(f"No se pudo consultar {country_field} en 9701: {str(exc)[:100]}")
        if raw_foreign:
            foreign_total = _total_hits(raw_foreign)
            for bucket in ((raw_foreign.get("aggregations") or {}).get("countries") or {}).get("buckets") or []:
                foreign_countries.append({
                    "country": str(bucket.get("key") or ""),
                    "logins": int(bucket.get("doc_count") or 0),
                    "accounts": int((bucket.get("accounts") or {}).get("value") or 0),
                })
            for hit in (raw_foreign.get("hits") or {}).get("hits") or []:
                src = hit.get("_source") or {}
                data = src.get("data") or {}
                full_log = str(src.get("full_log") or "")
                ip = str(data.get("srcip") or "") or extract_rip(full_log)
                user = clean_srcuser(data.get("srcuser")) or extract_user_from_log(full_log)
                foreign_logins.append({
                    "at": src.get("timestamp"),
                    "ip": ip or None,
                    "country": _country_from_source(src, ip) or None,
                    "account": user or "—",
                    "is_attacker_ip": ip in attacker_meta,
                    "full_log": full_log,
                })
    elif _geoip_db_loaded():
        foreign_geo_source = "netshield_geoip"
        diagnostics.append(
            "9701 no trajo GeoLocation desde Wazuh; accesos del exterior evaluados con GeoLite2 local (últimos 500 logins)."
        )
        raw_recent_9701 = await _search_alerts(
            {
                "size": 500,
                "sort": [{"timestamp": "desc"}],
                "_source": ["timestamp", "data.srcuser", "data.srcip", "full_log"],
                "query": {
                    "bool": {
                        "filter": [
                            {"term": {"rule.id": SUCCESS_RULE}},
                            {"range": {"timestamp": bounds}},
                            *agent_filters,
                        ]
                    }
                },
            },
            index=target_index,
        )
        by_country: dict[str, dict[str, Any]] = {}
        for hit in (raw_recent_9701.get("hits") or {}).get("hits") or []:
            src = hit.get("_source") or {}
            data = src.get("data") or {}
            full_log = str(src.get("full_log") or "")
            ip = str(data.get("srcip") or "") or extract_rip(full_log)
            if not ip or (not include_local and _is_local_ip(ip)):
                continue
            code, name = _lookup_local_country(ip)
            if not code or code in ("LOCAL", home_code):
                continue
            label = name or code
            user = clean_srcuser(data.get("srcuser")) or extract_user_from_log(full_log)
            foreign_total += 1
            entry = by_country.setdefault(label, {"country": label, "logins": 0, "accounts_set": set()})
            entry["logins"] += 1
            if user:
                entry["accounts_set"].add(user)
            if len(foreign_logins) < 50:
                foreign_logins.append({
                    "at": src.get("timestamp"),
                    "ip": ip,
                    "country": label,
                    "account": user or "—",
                    "is_attacker_ip": ip in attacker_meta,
                    "full_log": full_log,
                })
        foreign_countries = sorted(
            [
                {"country": v["country"], "logins": v["logins"], "accounts": len(v["accounts_set"])}
                for v in by_country.values()
            ],
            key=lambda row: (-row["logins"], row["country"]),
        )[:10]
    else:
        diagnostics.append(
            "Regla 9701 no incluye GeoLocation en Wazuh y no hay base GeoLite2 local para detectar logins exitosos del exterior."
        )

    return {
        "days": days,
        "include_local": include_local,
        "selected_agent": agent,
        "home_country": home_country,
        "total_9701": total_9701,
        "with_srcip_9701": with_srcip_9701,
        "with_geo_9701": with_geo_9701,
        "used_rip_fallback": used_rip_fallback,
        "possible_compromises": possible_compromises,
        "foreign_geo_source": foreign_geo_source,
        "foreign_total": foreign_total,
        "foreign_countries": foreign_countries,
        "foreign_logins": foreign_logins,
        "diagnostics": diagnostics,
    }


async def smtp_postfix(minutes: int = 5, agent: str = "") -> dict[str, Any]:
    """Postfix / SMTP alerts observed on mail agents (patora + future servers)."""
    clean_agent = (agent or "").strip()
    return await _cached(
        ("smtp", minutes, clean_agent),
        lambda: _smtp_postfix_uncached(minutes, clean_agent),
    )


async def _smtp_postfix_uncached(minutes: int, agent: str) -> dict[str, Any]:
    settings = get_settings()
    bounds = window(minutes)
    interval = interval_for_minutes(minutes)

    filters: list[dict[str, Any]] = [
        {"range": {"timestamp": bounds}},
        *_agent_filter(agent),
        {
            "bool": {
                "should": [
                    {"term": {"rule.groups": "postfix"}},
                    {"term": {"decoder.name": "postfix"}},
                    {"prefix": {"predecoder.program_name": "postfix"}},
                ],
                "minimum_should_match": 1,
            }
        },
    ]
    if settings.mail_log_location_prefix.strip():
        filters.append({"prefix": {"location": settings.mail_log_location_prefix.strip()}})

    raw = await _search_alerts(
        {
            "size": 50,
            "track_total_hits": True,
            "sort": [{"timestamp": "desc"}],
            "_source": [
                "timestamp", "agent.name", "location", "data.srcip", "data.srcuser",
                "GeoLocation", "rule.id", "rule.level", "rule.description", "rule.groups", "full_log",
            ],
            "query": {"bool": {"filter": filters}},
            "aggs": {
                "timeline": {
                    "date_histogram": {
                        "field": "timestamp",
                        "fixed_interval": interval,
                        "min_doc_count": 0,
                        "time_zone": TIMEZONE_OFFSET,
                    }
                },
                "ips_unicas": {"cardinality": {"field": "data.srcip"}},
                "by_rule": {
                    "terms": {"field": "rule.id", "size": 25},
                    "aggs": {
                        "last": {"max": {"field": "timestamp"}},
                        "sample": {
                            "top_hits": {
                                "size": 1,
                                "sort": [{"timestamp": "desc"}],
                                "_source": ["rule.description", "rule.level", "rule.groups"],
                            }
                        },
                    },
                },
                "top_ips": {
                    "terms": {"field": "data.srcip", "size": 20},
                    "aggs": {"last": {"max": {"field": "timestamp"}}},
                },
            },
        },
        index=alerts_index_for_minutes(minutes),
    )

    aggs = raw.get("aggregations") or {}
    total = _total_hits(raw)
    unique_ips = int((aggs.get("ips_unicas") or {}).get("value") or 0)

    rules = []
    for bucket in (aggs.get("by_rule") or {}).get("buckets") or []:
        rid = str(bucket.get("key") or "")
        sample_hits = (((bucket.get("sample") or {}).get("hits") or {}).get("hits") or [])
        sample_rule = ((sample_hits[0].get("_source") or {}).get("rule") or {}) if sample_hits else {}
        rules.append({
            "rule_id": rid,
            "description": str(sample_rule.get("description") or f"Regla {rid}"),
            "level": int(sample_rule.get("level") or 0),
            "groups": list(sample_rule.get("groups") or []),
            "count": int(bucket.get("doc_count") or 0),
            "last_at": (bucket.get("last") or {}).get("value_as_string"),
        })

    recent = []
    recent_countries: dict[str, str] = {}
    for hit in (raw.get("hits") or {}).get("hits") or []:
        src = hit.get("_source") or {}
        data = src.get("data") or {}
        rule = src.get("rule") or {}
        ip = str(data.get("srcip") or "")
        country = _country_from_source(src, ip)
        if ip and country and ip not in recent_countries:
            recent_countries[ip] = country
        recent.append({
            "at": src.get("timestamp"),
            "agent_name": (src.get("agent") or {}).get("name"),
            "ip": ip or None,
            "country": country or None,
            "user": clean_srcuser(data.get("srcuser")) or None,
            "rule_id": str(rule.get("id") or ""),
            "rule_level": int(rule.get("level") or 0),
            "rule_description": str(rule.get("description") or ""),
            "location": src.get("location"),
            "full_log": str(src.get("full_log") or ""),
        })

    top_ips = []
    for bucket in (aggs.get("top_ips") or {}).get("buckets") or []:
        ip = str(bucket.get("key") or "")
        if not ip:
            continue
        country = recent_countries.get(ip, "")
        if not country:
            _, country = _lookup_local_country(ip)
        top_ips.append({
            "ip": ip,
            "country": country or None,
            "count": int(bucket.get("doc_count") or 0),
            "last_at": (bucket.get("last") or {}).get("value_as_string"),
        })

    timeline = [
        {"at": b.get("key_as_string") or "", "count": int(b.get("doc_count") or 0)}
        for b in (aggs.get("timeline") or {}).get("buckets") or []
    ]

    return {
        "minutes": minutes,
        "interval": interval,
        "selected_agent": agent,
        "location_prefix": settings.mail_log_location_prefix,
        "total": total,
        "unique_ips": unique_ips,
        "timeline": timeline,
        "rules": rules,
        "top_ips": top_ips,
        "recent": recent,
    }


async def coverage(minutes: int = 5, agent: str = "") -> dict[str, Any]:
    """Log ingestion health (patora + future servers, 9706 heartbeat) and rule radar."""
    clean_agent = (agent or "").strip()
    return await _cached(
        ("coverage", minutes, clean_agent),
        lambda: _coverage_uncached(minutes, clean_agent),
    )


async def _coverage_uncached(minutes: int, agent: str) -> dict[str, Any]:
    settings = get_settings()
    scope_filter = _coverage_scope_filter(agent)
    bounds = window(minutes)

    liveness_minutes = max(minutes, 24 * 60)
    raw_sources = await _search_alerts(
        {
            "size": 0,
            "query": {"bool": {"filter": [{"range": {"timestamp": window(liveness_minutes)}}, scope_filter]}},
            "aggs": {
                "sources": {
                    "composite": {
                        "size": 50,
                        "sources": [
                            {"agent_id": {"terms": {"field": "agent.id"}}},
                            {"location": {"terms": {"field": "location"}}},
                        ],
                    },
                    "aggs": {
                        "last": {"max": {"field": "timestamp"}},
                        "recent_15m": {"filter": {"range": {"timestamp": {"gte": "now-15m"}}}},
                        "sample": {
                            "top_hits": {
                                "size": 1,
                                "sort": [{"timestamp": "desc"}],
                                "_source": ["agent", "location", "rule.id", "rule.description", "decoder.name"],
                            }
                        },
                    },
                }
            },
        },
        index=alerts_index_for_minutes(liveness_minutes),
    )

    sources = []
    for bucket in (((raw_sources.get("aggregations") or {}).get("sources") or {}).get("buckets") or []):
        key = bucket.get("key") or {}
        sample_hits = (((bucket.get("sample") or {}).get("hits") or {}).get("hits") or [])
        sample = (sample_hits[0].get("_source") or {}) if sample_hits else {}
        ag = sample.get("agent") or {}
        last_rule = sample.get("rule") or {}
        recent_15m = int((bucket.get("recent_15m") or {}).get("doc_count") or 0)
        ag_name = str(ag.get("name") or agent or configured_mail_agents()[0])
        sources.append({
            "id": f"{key.get('agent_id')}:{key.get('location')}",
            "agent_id": str(key.get("agent_id") or ""),
            "agent_name": ag_name,
            "server_label": ag_name,
            "location": str(key.get("location") or ""),
            "status": "receiving" if recent_15m > 0 else "stale",
            "events_7d": int(bucket.get("doc_count") or 0),
            "events_15m": recent_15m,
            "last_at": (bucket.get("last") or {}).get("value_as_string"),
            "last_rule_id": str(last_rule.get("id") or ""),
            "last_rule_description": str(last_rule.get("description") or ""),
        })
    sources.sort(key=lambda row: str(row.get("last_at") or ""), reverse=True)

    raw_rules = await _search_alerts(
        {
            "size": 0,
            "query": {"bool": {"filter": [{"range": {"timestamp": bounds}}, scope_filter]}},
            "aggs": {
                "all_rules": {
                    "terms": {"field": "rule.id", "size": 50},
                    "aggs": {
                        "last": {"max": {"field": "timestamp"}},
                        "sample": {
                            "top_hits": {
                                "size": 1,
                                "sort": [{"timestamp": "desc"}],
                                "_source": ["rule.description", "rule.level", "rule.groups", "decoder.name"],
                            }
                        },
                    },
                }
            },
        },
        index=alerts_index_for_minutes(minutes),
    )

    by_id: dict[str, dict[str, Any]] = {}
    for bucket in (((raw_rules.get("aggregations") or {}).get("all_rules") or {}).get("buckets") or []):
        rid = str(bucket.get("key") or "")
        sample_hits = (((bucket.get("sample") or {}).get("hits") or {}).get("hits") or [])
        sample_src = (sample_hits[0].get("_source") or {}) if sample_hits else {}
        s_rule = sample_src.get("rule") or {}
        by_id[rid] = {
            "rule_id": rid,
            "label": rule_label(rid, str(s_rule.get("description") or "")),
            "description": str(s_rule.get("description") or ""),
            "level": int(s_rule.get("level") or 0),
            "groups": list(s_rule.get("groups") or []),
            "decoder": str((sample_src.get("decoder") or {}).get("name") or ""),
            "count": int(bucket.get("doc_count") or 0),
            "last_at": (bucket.get("last") or {}).get("value_as_string"),
        }

    dovecot_rules = []
    for rid in KNOWN_MAIL_RULES:
        entry = by_id.get(rid)
        role = (
            "auth_failure" if rid in AUTH_FAILURE_RULES
            else "correlation" if rid in CORRELATION_RULES
            else "auth_success" if rid == SUCCESS_RULE
            else "noise_heartbeat" if rid == "9706"
            else "service_lifecycle"
        )
        dovecot_rules.append({
            "rule_id": rid,
            "label": rule_label(rid),
            "description": entry["description"] if entry else rule_label(rid),
            "level": entry["level"] if entry else (10 if rid == "100101" else 0),
            "role": role,
            "count": entry["count"] if entry else 0,
            "last_at": entry["last_at"] if entry else None,
        })

    other_rules = sorted(
        [v for rid, v in by_id.items() if rid not in KNOWN_MAIL_RULES],
        key=lambda row: (-row["count"], row["rule_id"]),
    )

    # Lightweight archives probe (for Traffic & Apache Correlation tabs)
    archives_status = {"mail_archives_count": 0, "apache_archives_count": 0, "error": None}
    try:
        arch_agents = [agent] if agent else configured_mail_agents()
        raw_arch = await _search_archives(
            {
                "size": 0,
                "query": {"bool": {"filter": [{"range": {"timestamp": window(max(minutes, 60))}}]}},
                "aggs": {
                    "mail_docs": {"filter": {"terms": {"agent.name": arch_agents}}},
                    "apache_docs": {
                        "filter": {
                            "bool": {
                                "should": [
                                    {"wildcard": {"location": "*apache*"}},
                                    {"wildcard": {"location": "*httpd*"}},
                                    {"term": {"decoder.name": "web-accesslog"}},
                                ],
                                "minimum_should_match": 1,
                            }
                        }
                    },
                },
            },
            index=archives_index_for_minutes(max(minutes, 60)),
        )
        aa = raw_arch.get("aggregations") or {}
        archives_status["mail_archives_count"] = int((aa.get("mail_docs") or {}).get("doc_count") or 0)
        archives_status["apache_archives_count"] = int((aa.get("apache_docs") or {}).get("doc_count") or 0)
    except Exception as exc:
        archives_status["error"] = str(exc)[:160]

    agents_list = configured_mail_agents()
    return {
        "minutes": minutes,
        "selected_agent": agent,
        "server_label": agent or ", ".join(agents_list),
        "agent_label": agent or ", ".join(agents_list),
        "location_prefix": settings.mail_log_location_prefix,
        "sources": sources,
        "dovecot_rules": dovecot_rules,
        "other_rules": other_rules,
        "restarts_9703": by_id.get("9703", {}).get("count", 0),
        "archives_status": archives_status,
        "future_backlog": [
            "Contraste pendiente con wazuh-archives-* (match_phrase: 'auth failed') para detectar líneas sin regla.",
            "Normalización opcional de cuentas con/sin dominio si se decide unificarlas en el futuro.",
            "Resumen diario histórico en base de datos con purga automática (30/90 días) si se requiere superar la retención de índices de Wazuh.",
        ],
    }
