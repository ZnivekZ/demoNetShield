"""Read-only SMTP/Mail <-> Apache correlation over Wazuh Indexer.

Implements the 3 operational correlation scenarios on demand without modifying
Proxies y sitios:
  - Scenario 3: Same external IP attacking Mail (Dovecot/Postfix) and Apache.
  - Scenario 1: Roundcube webmail 127.0.0.1 -> real external IP (direct Roundcube
    logs if present, plus +/-5s temporal match against Apache POST requests).
  - Scenario 2: Apache sites/forms triggering outbound SMTP spam bursts.
"""
from __future__ import annotations

import ipaddress
import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

from services import mail_observability as core
from services.mail_traffic import parse_postfix_delivery, parse_postfix_sender

TEMPORAL_WINDOW_SECONDS = 5.0

_APACHE_HOST_FIELDS = ("http_host", "vhost", "virtual_host", "server_name", "hostname")
_APACHE_URL_FIELDS = ("url", "uri", "request_uri")
_APACHE_STATUS_FIELDS = ("http_status", "status", "status_code", "id")
_APACHE_IP_FIELDS = ("srcip", "src_ip", "client_ip", "remote_addr")
_APACHE_POST_RE = re.compile(r'"POST\s+([^\s"]+)', re.IGNORECASE)
_DYNAMIC_FORM_RE = re.compile(
    r"(?:\.php\b|wp-login|wp-admin|xmlrpc|contact|mail|form|send|webmail|roundcube)",
    re.IGNORECASE,
)
_ROUNDCUBE_USER_RE = re.compile(r"(?:Failed login|Successful login)\s+for\s+([^\s,;]+)", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _parse_ts(ts_str: str | None) -> datetime | None:
    if not ts_str:
        return None
    try:
        dt = datetime.fromisoformat(str(ts_str).replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _apache_filter() -> dict[str, Any]:
    return {
        "bool": {
            "should": [
                {"wildcard": {"location": "*apache*"}},
                {"wildcard": {"location": "*httpd*"}},
                {"term": {"rule.groups": "apache"}},
                {"term": {"rule.groups": "web"}},
                {"term": {"decoder.name": "web-accesslog"}},
            ],
            "minimum_should_match": 1,
        }
    }


def _first_data_str(data: dict[str, Any], keys: tuple[str, ...]) -> str:
    for key in keys:
        val = data.get(key)
        if val is not None and str(val).strip():
            return str(val).strip()
    return ""


def _extract_apache_post_info(src: dict[str, Any]) -> dict[str, Any] | None:
    data = src.get("data") or {}
    full_log = str(src.get("full_log") or "")
    method = str(data.get("http_method") or data.get("method") or data.get("protocol") or "").upper()
    url = _first_data_str(data, _APACHE_URL_FIELDS)
    if not url:
        m = _APACHE_POST_RE.search(full_log)
        if m:
            url = m.group(1)
            method = "POST"
    if method != "POST" and '"POST ' not in full_log:
        return None
    ip = _first_data_str(data, _APACHE_IP_FIELDS)
    if not ip:
        ip_m = _IPV4_RE.search(full_log)
        ip = ip_m.group(0) if ip_m else ""
    if ip:
        try:
            ip = str(ipaddress.ip_address(ip))
        except ValueError:
            ip = ""
    host = _first_data_str(data, _APACHE_HOST_FIELDS)
    status = _first_data_str(data, _APACHE_STATUS_FIELDS)
    return {
        "at": src.get("timestamp"),
        "dt": _parse_ts(src.get("timestamp")),
        "ip": ip,
        "country": core._country_from_source(src, ip) or None,
        "host": host or (src.get("agent") or {}).get("name") or "apache",
        "url": url or "/",
        "status": status or "—",
        "agent_name": (src.get("agent") or {}).get("name") or "",
        "location": src.get("location") or "",
    }


def _is_roundcube_request(post: dict[str, Any], markers: list[str]) -> bool:
    haystack = f"{post.get('host', '')} {post.get('url', '')} {post.get('location', '')}".lower()
    return any(marker in haystack for marker in markers)


async def apache_correlation(minutes: int = 5, agent: str = "") -> dict[str, Any]:
    """Run all 3 Mail <-> Apache correlation scenarios on demand."""
    clean_agent = (agent or "").strip()
    return await core._cached(
        ("apache_correlation", minutes, clean_agent),
        lambda: _apache_correlation_uncached(minutes, clean_agent),
    )


async def _apache_correlation_uncached(minutes: int, agent: str) -> dict[str, Any]:
    bounds = core.window(minutes)
    alerts_idx = core.alerts_index_for_minutes(minutes)
    archives_idx = core.archives_index_for_minutes(minutes)
    roundcube_markers = core.configured_roundcube_paths()
    internal_domains = core.configured_internal_domains()
    mail_agents = [agent] if agent else core.configured_mail_agents()
    diagnostics: list[str] = []

    # ── SCENARIO 3: Same external IP in Mail + Apache (exact data.srcip match) ──
    same_ip_matches: list[dict[str, Any]] = []
    mail_attacker_map: dict[str, dict[str, Any]] = {}
    try:
        raw_mail_ips = await core._search_alerts(
            {
                "size": 0,
                "query": {
                    "bool": {
                        "filter": [{"range": {"timestamp": bounds}}, core._auth_filter(False, agent)]
                    }
                },
                "aggs": {
                    "top_ips": {
                        "terms": {"field": "data.srcip", "size": 100},
                        "aggs": {
                            "rules": {"terms": {"field": "rule.id", "size": 5}},
                            "last": {"max": {"field": "timestamp"}},
                        },
                    }
                },
            },
            index=alerts_idx,
        )
        for b in (((raw_mail_ips.get("aggregations") or {}).get("top_ips") or {}).get("buckets") or []):
            ip = str(b.get("key") or "")
            if not ip or core._is_local_ip(ip):
                continue
            mail_attacker_map[ip] = {
                "mail_failures": int(b.get("doc_count") or 0),
                "mail_rules": [str(r.get("key")) for r in ((b.get("rules") or {}).get("buckets") or [])],
                "mail_last_at": (b.get("last") or {}).get("value_as_string"),
            }
    except Exception as exc:
        diagnostics.append(f"Escenario 3 (IPs de mail): {str(exc)[:140]}")

    if mail_attacker_map:
        ip_list = list(mail_attacker_map.keys())
        apache_by_ip: dict[str, dict[str, Any]] = {}

        # 3a. Apache alerts in wazuh-alerts
        try:
            raw_ap_alerts = await core._search_alerts(
                {
                    "size": 0,
                    "query": {
                        "bool": {
                            "filter": [
                                {"range": {"timestamp": bounds}},
                                _apache_filter(),
                                {"terms": {"data.srcip": ip_list}},
                            ]
                        }
                    },
                    "aggs": {
                        "by_ip": {
                            "terms": {"field": "data.srcip", "size": 100},
                            "aggs": {
                                "last": {"max": {"field": "timestamp"}},
                                "urls": {"terms": {"field": "data.url", "size": 3}},
                                "sample": {
                                    "top_hits": {
                                        "size": 1,
                                        "sort": [{"timestamp": "desc"}],
                                        "_source": ["GeoLocation", "agent.name", "data"],
                                    }
                                },
                            },
                        }
                    },
                },
                index=alerts_idx,
            )
            for b in (((raw_ap_alerts.get("aggregations") or {}).get("by_ip") or {}).get("buckets") or []):
                ip = str(b.get("key") or "")
                sample_hits = (((b.get("sample") or {}).get("hits") or {}).get("hits") or [])
                sample_src = (sample_hits[0].get("_source") or {}) if sample_hits else {}
                data_s = sample_src.get("data") or {}
                host = _first_data_str(data_s, _APACHE_HOST_FIELDS)
                entry = apache_by_ip.setdefault(
                    ip,
                    {
                        "apache_requests": 0,
                        "apache_alerts": 0,
                        "apache_4xx": 0,
                        "apache_5xx": 0,
                        "domains": set(),
                        "paths": set(),
                        "country": None,
                        "last_at": None,
                    },
                )
                entry["apache_alerts"] += int(b.get("doc_count") or 0)
                if host:
                    entry["domains"].add(host)
                for u in (b.get("urls") or {}).get("buckets") or []:
                    if u.get("key"):
                        entry["paths"].add(str(u["key"])[:120])
                entry["country"] = entry["country"] or core._country_from_source(sample_src, ip) or None
                entry["last_at"] = (b.get("last") or {}).get("value_as_string") or entry["last_at"]
        except Exception as exc:
            diagnostics.append(f"Escenario 3 (alertas Apache): {str(exc)[:140]}")

        # 3b. Apache access logs in wazuh-archives
        try:
            raw_ap_arch = await core._search_archives(
                {
                    "size": 0,
                    "query": {
                        "bool": {
                            "filter": [
                                {"range": {"timestamp": bounds}},
                                _apache_filter(),
                                {"terms": {"data.srcip": ip_list}},
                            ]
                        }
                    },
                    "aggs": {
                        "by_ip": {
                            "terms": {"field": "data.srcip", "size": 100},
                            "aggs": {
                                "last": {"max": {"field": "timestamp"}},
                                "urls": {"terms": {"field": "data.url", "size": 3}},
                                "s4": {"filter": {"prefix": {"data.http_status": "4"}}},
                                "s5": {"filter": {"prefix": {"data.http_status": "5"}}},
                                "sample": {
                                    "top_hits": {
                                        "size": 1,
                                        "sort": [{"timestamp": "desc"}],
                                        "_source": ["GeoLocation", "agent.name", "data"],
                                    }
                                },
                            },
                        }
                    },
                },
                index=archives_idx,
            )
            for b in (((raw_ap_arch.get("aggregations") or {}).get("by_ip") or {}).get("buckets") or []):
                ip = str(b.get("key") or "")
                sample_hits = (((b.get("sample") or {}).get("hits") or {}).get("hits") or [])
                sample_src = (sample_hits[0].get("_source") or {}) if sample_hits else {}
                data_s = sample_src.get("data") or {}
                host = _first_data_str(data_s, _APACHE_HOST_FIELDS)
                entry = apache_by_ip.setdefault(
                    ip,
                    {
                        "apache_requests": 0,
                        "apache_alerts": 0,
                        "apache_4xx": 0,
                        "apache_5xx": 0,
                        "domains": set(),
                        "paths": set(),
                        "country": None,
                        "last_at": None,
                    },
                )
                entry["apache_requests"] += int(b.get("doc_count") or 0)
                entry["apache_4xx"] += int((b.get("s4") or {}).get("doc_count") or 0)
                entry["apache_5xx"] += int((b.get("s5") or {}).get("doc_count") or 0)
                if host:
                    entry["domains"].add(host)
                for u in (b.get("urls") or {}).get("buckets") or []:
                    if u.get("key"):
                        entry["paths"].add(str(u["key"])[:120])
                entry["country"] = entry["country"] or core._country_from_source(sample_src, ip) or None
                entry["last_at"] = (b.get("last") or {}).get("value_as_string") or entry["last_at"]
        except Exception as exc:
            diagnostics.append(f"Escenario 3 (archives Apache): {str(exc)[:140]}")

        for ip, ap in apache_by_ip.items():
            m = mail_attacker_map[ip]
            same_ip_matches.append({
                "ip": ip,
                "country": ap["country"],
                "mail_failures": m["mail_failures"],
                "mail_rules": m["mail_rules"],
                "apache_requests": ap["apache_requests"],
                "apache_alerts": ap["apache_alerts"],
                "apache_4xx": ap["apache_4xx"],
                "apache_5xx": ap["apache_5xx"],
                "apache_domains": sorted(ap["domains"])[:5],
                "apache_paths": sorted(ap["paths"])[:5],
                "last_at": ap["last_at"] or m["mail_last_at"],
            })
        same_ip_matches.sort(
            key=lambda r: (-(r["mail_failures"] + r["apache_alerts"] + r["apache_requests"]), r["ip"])
        )

    # Fetch recent Apache POST logs once for Scenarios 1 and 2
    apache_posts: list[dict[str, Any]] = []
    try:
        raw_posts = await core._search_archives(
            {
                "size": 500,
                "sort": [{"timestamp": "desc"}],
                "_source": ["timestamp", "agent.name", "location", "data", "GeoLocation", "full_log"],
                "query": {
                    "bool": {
                        "filter": [
                            {"range": {"timestamp": bounds}},
                            _apache_filter(),
                            {
                                "bool": {
                                    "should": [
                                        {"term": {"data.http_method": "POST"}},
                                        {"term": {"data.method": "POST"}},
                                        {"match_phrase": {"full_log": "\"POST "}},
                                    ],
                                    "minimum_should_match": 1,
                                }
                            },
                        ]
                    }
                },
            },
            index=archives_idx,
        )
        for hit in (raw_posts.get("hits") or {}).get("hits") or []:
            parsed = _extract_apache_post_info(hit.get("_source") or {})
            if parsed and parsed["dt"] is not None:
                apache_posts.append(parsed)
    except Exception as exc:
        diagnostics.append(f"Logs POST de Apache (Escenarios 1 y 2): {str(exc)[:140]}")

    # ── SCENARIO 1: Roundcube webmail (127.0.0.1 -> real external IP) ───────────
    roundcube_matches: list[dict[str, Any]] = []
    local_mail_events_count = 0

    # 1a. Check direct Roundcube logs if ingested by Wazuh (exact match)
    try:
        raw_rc = await core._search_archives(
            {
                "size": 50,
                "sort": [{"timestamp": "desc"}],
                "_source": ["timestamp", "agent.name", "location", "data", "GeoLocation", "full_log"],
                "query": {
                    "bool": {
                        "filter": [
                            {"range": {"timestamp": bounds}},
                            {
                                "bool": {
                                    "should": [
                                        {"wildcard": {"location": "*roundcube*"}},
                                        {"match_phrase": {"full_log": "roundcube"}},
                                    ],
                                    "minimum_should_match": 1,
                                }
                            },
                            {
                                "bool": {
                                    "should": [
                                        {"match_phrase": {"full_log": "Failed login"}},
                                        {"match_phrase": {"full_log": "IMAP Error"}},
                                    ],
                                    "minimum_should_match": 1,
                                }
                            },
                        ]
                    }
                },
            },
            index=archives_idx,
        )
        for hit in (raw_rc.get("hits") or {}).get("hits") or []:
            src = hit.get("_source") or {}
            full_log = str(src.get("full_log") or "")
            data = src.get("data") or {}
            ip = str(data.get("srcip") or "")
            if not ip:
                m_ip = _IPV4_RE.search(full_log)
                ip = m_ip.group(0) if m_ip else ""
            if not ip or core._is_local_ip(ip):
                continue
            u_m = _ROUNDCUBE_USER_RE.search(full_log)
            account = core.clean_srcuser(data.get("srcuser") or (u_m.group(1) if u_m else ""))
            roundcube_matches.append({
                "match_type": "roundcube_direct",
                "mail_at": src.get("timestamp"),
                "apache_at": src.get("timestamp"),
                "delta_seconds": 0.0,
                "account": account or "—",
                "mail_rule_id": "roundcube",
                "real_ip": ip,
                "country": core._country_from_source(src, ip) or None,
                "apache_host": (src.get("agent") or {}).get("name") or "roundcube",
                "apache_path": src.get("location") or "roundcube.log",
                "apache_status": "—",
            })
    except Exception as exc:
        diagnostics.append(f"Logs directos de Roundcube: {str(exc)[:120]}")

    # 1b. Temporal match: 127.0.0.1 mail failures <-> Roundcube Apache POST (+/-5s)
    try:
        raw_local = await core._search_alerts(
            {
                "size": 100,
                "sort": [{"timestamp": "desc"}],
                "_source": ["timestamp", "agent.name", "data.srcuser", "data.srcip", "rule.id", "full_log"],
                "query": {
                    "bool": {
                        "filter": [
                            {"range": {"timestamp": bounds}},
                            core._mail_auth_failure_clause(),
                            {"terms": {"data.srcip": list(core.LOCAL_IPS)}},
                            *core._agent_filter(agent),
                        ]
                    }
                },
            },
            index=alerts_idx,
        )
        local_hits = (raw_local.get("hits") or {}).get("hits") or []
        local_mail_events_count = len(local_hits)
        rc_posts = [p for p in apache_posts if p["ip"] and not core._is_local_ip(p["ip"]) and _is_roundcube_request(p, roundcube_markers)]
        # Fall back to all external Apache POSTs if no explicit roundcube marker matched URL
        candidate_posts = rc_posts if rc_posts else [p for p in apache_posts if p["ip"] and not core._is_local_ip(p["ip"])]
        used_generic_posts = bool(not rc_posts and candidate_posts and local_hits)
        if used_generic_posts:
            diagnostics.append(
                "No hubo POST en Apache con rutas Roundcube configuradas; se comparó contra POST generales de Apache (±5 s)."
            )

        for hit in local_hits:
            src = hit.get("_source") or {}
            mail_dt = _parse_ts(src.get("timestamp"))
            if mail_dt is None:
                continue
            best_post = None
            best_delta = TEMPORAL_WINDOW_SECONDS + 1.0
            for post in candidate_posts:
                delta = abs((mail_dt - post["dt"]).total_seconds())
                if delta <= TEMPORAL_WINDOW_SECONDS and delta < best_delta:
                    best_delta = delta
                    best_post = post
            if best_post:
                data = src.get("data") or {}
                account = core.clean_srcuser(data.get("srcuser")) or core.extract_user_from_log(src.get("full_log"))
                roundcube_matches.append({
                    "match_type": "apache_temporal",
                    "mail_at": src.get("timestamp"),
                    "apache_at": best_post["at"],
                    "delta_seconds": round(best_delta, 1),
                    "account": account or "—",
                    "mail_rule_id": str((src.get("rule") or {}).get("id") or ""),
                    "real_ip": best_post["ip"],
                    "country": best_post["country"],
                    "apache_host": best_post["host"],
                    "apache_path": best_post["url"],
                    "apache_status": best_post["status"],
                })
                if len(roundcube_matches) >= 50:
                    break
    except Exception as exc:
        diagnostics.append(f"Escenario 1 (correlación temporal 127.0.0.1): {str(exc)[:140]}")

    # ── SCENARIO 2: Apache sites/forms -> outbound SMTP spam bursts ─────────────
    smtp_apache_bursts: list[dict[str, Any]] = []
    try:
        raw_outbound = await core._search_archives(
            {
                "size": 1000,
                "sort": [{"timestamp": "desc"}],
                "_source": ["timestamp", "agent.name", "full_log"],
                "query": {
                    "bool": {
                        "filter": [
                            {"range": {"timestamp": bounds}},
                            {"terms": {"agent.name": mail_agents}},
                            {
                                "bool": {
                                    "should": [
                                        {"match_phrase": {"full_log": "status=sent"}},
                                        {"match_phrase": {"full_log": "from=<www-data"}},
                                        {"match_phrase": {"full_log": "from=<apache"}},
                                    ],
                                    "minimum_should_match": 1,
                                }
                            },
                        ]
                    }
                },
            },
            index=archives_idx,
        )
        smtp_by_min: dict[str, dict[str, Any]] = defaultdict(
            lambda: {"count": 0, "web_origin_count": 0, "senders": set(), "domains": set()}
        )
        for hit in (raw_outbound.get("hits") or {}).get("hits") or []:
            src = hit.get("_source") or {}
            dt = _parse_ts(src.get("timestamp"))
            if dt is None:
                continue
            min_key = dt.astimezone(timezone.utc).replace(second=0, microsecond=0).isoformat()
            full_log = str(src.get("full_log") or "")
            parsed_del = parse_postfix_delivery(full_log, internal_domains)
            parsed_snd = parse_postfix_sender(full_log)
            if parsed_del and parsed_del["direction"] == "sent":
                smtp_by_min[min_key]["count"] += 1
                if parsed_del["domain"]:
                    smtp_by_min[min_key]["domains"].add(parsed_del["domain"])
            if parsed_snd:
                sender = parsed_snd["sender"]
                if any(tok in sender for tok in ("www-data", "apache", "nobody", "httpd")):
                    smtp_by_min[min_key]["web_origin_count"] += 1
                    smtp_by_min[min_key]["count"] += 1
                smtp_by_min[min_key]["senders"].add(sender)

        # Group Apache dynamic/form POSTs by minute
        apache_by_min: dict[str, dict[tuple[str, str], dict[str, Any]]] = defaultdict(dict)
        for post in apache_posts:
            dt = post["dt"]
            if dt is None:
                continue
            min_key = dt.astimezone(timezone.utc).replace(second=0, microsecond=0).isoformat()
            path_clean = post["url"].split("?", 1)[0][:120]
            if not (_DYNAMIC_FORM_RE.search(post["url"]) or len(apache_posts) <= 50):
                continue
            pair = (post["host"], path_clean)
            slot = apache_by_min[min_key].setdefault(
                pair,
                {"host": post["host"], "path": path_clean, "count": 0, "ips": defaultdict(int)},
            )
            slot["count"] += 1
            if post["ip"]:
                slot["ips"][post["ip"]] += 1

        for min_key, s_info in sorted(smtp_by_min.items(), reverse=True):
            # Trigger on outbound burst (>= 15/min) OR explicit web-server sender (www-data/apache)
            if s_info["count"] < 15 and s_info["web_origin_count"] == 0:
                continue
            # Look at same minute and previous minute for Apache POST candidates
            min_dt = _parse_ts(min_key)
            candidate_slots: list[dict[str, Any]] = []
            if min_dt is not None:
                for offset_min in (0, -1):
                    probe_key = (min_dt + timedelta(minutes=offset_min)).isoformat()
                    candidate_slots.extend(apache_by_min.get(probe_key, {}).values())
            if not candidate_slots:
                continue
            top_slot = max(candidate_slots, key=lambda x: x["count"])
            top_ip = (
                max(top_slot["ips"].items(), key=lambda kv: kv[1])[0]
                if top_slot["ips"]
                else None
            )
            smtp_apache_bursts.append({
                "minute_at": min_key,
                "smtp_outbound_count": s_info["count"],
                "web_origin_count": s_info["web_origin_count"],
                "smtp_sample_domains": sorted(s_info["domains"])[:4],
                "apache_post_count": top_slot["count"],
                "candidate_domain": top_slot["host"],
                "candidate_path": top_slot["path"],
                "top_client_ip": top_ip,
            })
            if len(smtp_apache_bursts) >= 25:
                break
    except Exception as exc:
        diagnostics.append(f"Escenario 2 (ráfagas SMTP <-> Apache): {str(exc)[:140]}")

    if not apache_posts and not same_ip_matches:
        diagnostics.append(
            "No se observaron registros POST ni coincidencias de Apache en este período (verificá que los logs de Apache estén llegando a wazuh-archives-*)."
        )

    return {
        "minutes": minutes,
        "selected_agent": agent,
        "roundcube_markers": roundcube_markers,
        "temporal_window_seconds": TEMPORAL_WINDOW_SECONDS,
        "apache_posts_scanned": len(apache_posts),
        "local_mail_events_scanned": local_mail_events_count,
        "same_ip_matches": same_ip_matches,
        "roundcube_matches": roundcube_matches,
        "smtp_apache_bursts": smtp_apache_bursts,
        "diagnostics": diagnostics,
    }
