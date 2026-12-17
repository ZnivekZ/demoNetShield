"""Read-only mail traffic observability (sent, received, destinations, users, inbound senders).

Queries daily wazuh-archives-4.x-YYYY.MM.DD indices on demand for Postfix
delivery/sender log lines with a strict document sample cap to protect low-RAM
Wazuh Indexer nodes.
"""
from __future__ import annotations

import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

from services import mail_observability as core

SAMPLE_LIMIT = 2000

_TO_RE = re.compile(r"\bto=<([^>]*)>", re.IGNORECASE)
_FROM_RE = re.compile(r"\bfrom=<([^>]*)>", re.IGNORECASE)
_SASL_USER_RE = re.compile(r"\bsasl_username=([^\s,;]+)", re.IGNORECASE)
_STATUS_RE = re.compile(r"\bstatus=(sent|deferred|bounced)\b", re.IGNORECASE)
_DELAY_RE = re.compile(r"\bdelay=([0-9]+(?:\.[0-9]+)?)", re.IGNORECASE)
_POSTFIX_DAEMON_RE = re.compile(r"\bpostfix/([a-z0-9_-]+)\[", re.IGNORECASE)

_LOCAL_DELIVERY_DAEMONS = {"lmtp", "local", "virtual", "dovecot", "pipe"}


def extract_email_domain(address: str | None) -> str:
    """Return lowercased domain from an email address, or empty string."""
    cleaned = core.clean_srcuser(address).lower()
    if "@" not in cleaned:
        return ""
    domain = cleaned.rsplit("@", 1)[1].strip().rstrip(".")
    if not domain or " " in domain or len(domain) > 253:
        return ""
    return domain


def parse_postfix_delivery(
    full_log: str | None,
    internal_domains: set[str],
) -> dict[str, Any] | None:
    """Parse a Postfix delivery line (status=sent|deferred|bounced)."""
    if not full_log:
        return None
    status_m = _STATUS_RE.search(full_log)
    to_m = _TO_RE.search(full_log)
    if not status_m or not to_m:
        return None

    recipient = core.clean_srcuser(to_m.group(1)).lower()
    if not recipient:
        return None
    domain = extract_email_domain(recipient)
    status = status_m.group(1).lower()
    daemon_m = _POSTFIX_DAEMON_RE.search(full_log)
    daemon = daemon_m.group(1).lower() if daemon_m else ""
    delay_m = _DELAY_RE.search(full_log)
    delay_s = float(delay_m.group(1)) if delay_m else None

    is_internal = bool(
        (domain and domain in internal_domains)
        or (daemon in _LOCAL_DELIVERY_DAEMONS)
    )
    direction = "received" if is_internal else "sent"
    return {
        "recipient": recipient,
        "domain": domain,
        "status": status,
        "daemon": daemon,
        "direction": direction,
        "is_internal": is_internal,
        "delay_seconds": delay_s,
    }


def parse_postfix_sender(full_log: str | None) -> dict[str, Any] | None:
    """Parse sender address from postfix/qmgr (from=<...>) or smtpd (sasl_username=)."""
    if not full_log:
        return None
    sasl_m = _SASL_USER_RE.search(full_log)
    if sasl_m:
        user = core.clean_srcuser(sasl_m.group(1)).lower()
        if user:
            return {
                "sender": user,
                "domain": extract_email_domain(user),
                "is_sasl": True,
            }
    from_m = _FROM_RE.search(full_log)
    if from_m:
        sender = core.clean_srcuser(from_m.group(1)).lower()
        if not sender:
            return None  # Ignore empty bounce envelope <>
        return {
            "sender": sender,
            "domain": extract_email_domain(sender),
            "is_sasl": False,
        }
    return None


def _spike_threshold(minutes: int) -> int:
    if minutes <= 30:
        return 40
    if minutes <= 360:
        return 120
    if minutes <= 1440:
        return 300
    return 1000


def _bucket_iso(ts_str: str | None, minutes: int) -> str:
    if not ts_str:
        return ""
    try:
        dt = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
    except ValueError:
        return ts_str[:16]
    local = dt.astimezone(timezone(timedelta(hours=-3)))
    step_min = 1 if minutes <= 30 else 5 if minutes <= 120 else 15 if minutes <= 360 else 30 if minutes <= 1440 else 360
    floored = (local.minute // step_min) * step_min if step_min < 60 else 0
    hour = (local.hour // (step_min // 60)) * (step_min // 60) if step_min >= 60 else local.hour
    return local.replace(hour=hour, minute=floored, second=0, microsecond=0).isoformat()


async def traffic(minutes: int = 5, agent: str = "") -> dict[str, Any]:
    """On-demand mail traffic breakdown over daily wazuh-archives-4.x-YYYY.MM.DD indices."""
    clean_agent = (agent or "").strip()
    return await core._cached(
        ("traffic", minutes, clean_agent),
        lambda: _traffic_uncached(minutes, clean_agent),
    )


async def _traffic_uncached(minutes: int, agent: str) -> dict[str, Any]:
    bounds = core.window(minutes)
    interval = core.interval_for_minutes(minutes)
    target_index = core.archives_index_for_minutes(minutes)
    internal_domains = core.configured_internal_domains()
    target_agents = [agent] if agent else core.configured_mail_agents()
    diagnostics: list[str] = []

    base_scope: list[dict[str, Any]] = [
        {"range": {"timestamp": bounds}},
        {"terms": {"agent.name": target_agents}},
    ]

    # 1. Delivery lines (status=sent|deferred|bounced)
    raw_deliveries = await core._search_archives(
        {
            "size": SAMPLE_LIMIT,
            "track_total_hits": True,
            "sort": [{"timestamp": "desc"}],
            "_source": ["timestamp", "agent.name", "full_log"],
            "query": {
                "bool": {
                    "filter": [
                        *base_scope,
                        {
                            "bool": {
                                "should": [
                                    {"match_phrase": {"full_log": "status=sent"}},
                                    {"match_phrase": {"full_log": "status=deferred"}},
                                    {"match_phrase": {"full_log": "status=bounced"}},
                                ],
                                "minimum_should_match": 1,
                            }
                        },
                    ]
                }
            },
            "aggs": {
                "by_status": {
                    "filters": {
                        "filters": {
                            "sent": {"match_phrase": {"full_log": "status=sent"}},
                            "deferred": {"match_phrase": {"full_log": "status=deferred"}},
                            "bounced": {"match_phrase": {"full_log": "status=bounced"}},
                        }
                    }
                }
            },
        },
        index=target_index,
    )

    total_delivery_docs = core._total_hits(raw_deliveries)
    delivery_hits = (raw_deliveries.get("hits") or {}).get("hits") or []
    status_buckets = (
        ((raw_deliveries.get("aggregations") or {}).get("by_status") or {}).get("buckets") or {}
    )
    exact_sent_all = int((status_buckets.get("sent") or {}).get("doc_count") or 0)
    exact_deferred = int((status_buckets.get("deferred") or {}).get("doc_count") or 0)
    exact_bounced = int((status_buckets.get("bounced") or {}).get("doc_count") or 0)

    sent_count = 0
    received_count = 0
    deferred_count = 0
    bounced_count = 0
    destinations: dict[str, dict[str, Any]] = {}
    recipients: dict[str, dict[str, Any]] = {}
    timeline_map: dict[str, dict[str, int]] = defaultdict(lambda: {"sent": 0, "received": 0, "failed": 0})

    for hit in delivery_hits:
        src = hit.get("_source") or {}
        ts = src.get("timestamp")
        parsed = parse_postfix_delivery(src.get("full_log"), internal_domains)
        if not parsed:
            continue
        status = parsed["status"]
        direction = parsed["direction"]
        domain = parsed["domain"] or "sin-dominio"
        bucket_at = _bucket_iso(ts, minutes)

        if status == "sent":
            if direction == "received":
                received_count += 1
                if bucket_at:
                    timeline_map[bucket_at]["received"] += 1
                rec = recipients.setdefault(
                    parsed["recipient"],
                    {"user": parsed["recipient"], "count": 0, "last_at": ts},
                )
                rec["count"] += 1
            else:
                sent_count += 1
                if bucket_at:
                    timeline_map[bucket_at]["sent"] += 1
        elif status == "deferred":
            deferred_count += 1
            if bucket_at:
                timeline_map[bucket_at]["failed"] += 1
        elif status == "bounced":
            bounced_count += 1
            if bucket_at:
                timeline_map[bucket_at]["failed"] += 1

        dest = destinations.setdefault(
            domain,
            {
                "domain": domain,
                "sent": 0,
                "deferred": 0,
                "bounced": 0,
                "total": 0,
                "is_internal": parsed["is_internal"],
                "last_at": ts,
            },
        )
        dest[status] += 1
        dest["total"] += 1

    # 2. Sender lines (from=<...> / sasl_username=) for Top senders & Top inbound sender domains
    senders_sample_truncated = False
    senders_total_docs = 0
    top_senders_map: dict[str, dict[str, Any]] = {}
    inbound_domains_map: dict[str, dict[str, Any]] = {}
    try:
        raw_senders = await core._search_archives(
            {
                "size": SAMPLE_LIMIT,
                "track_total_hits": True,
                "sort": [{"timestamp": "desc"}],
                "_source": ["timestamp", "agent.name", "full_log"],
                "query": {
                    "bool": {
                        "filter": [
                            *base_scope,
                            {
                                "bool": {
                                    "should": [
                                        {"match_phrase": {"full_log": "from=<"}},
                                        {"match_phrase": {"full_log": "sasl_username="}},
                                    ],
                                    "minimum_should_match": 1,
                                }
                            },
                        ]
                    }
                },
            },
            index=target_index,
        )
        senders_total_docs = core._total_hits(raw_senders)
        sender_hits = (raw_senders.get("hits") or {}).get("hits") or []
        senders_sample_truncated = senders_total_docs > len(sender_hits)
        for hit in sender_hits:
            src = hit.get("_source") or {}
            ts = src.get("timestamp")
            parsed = parse_postfix_sender(src.get("full_log"))
            if not parsed:
                continue
            sender = parsed["sender"]
            domain = parsed["domain"]
            is_internal_sender = bool(
                parsed["is_sasl"] or (domain and domain in internal_domains) or ("@" not in sender)
            )
            if is_internal_sender:
                entry = top_senders_map.setdefault(
                    sender,
                    {"user": sender, "count": 0, "sasl_count": 0, "last_at": ts},
                )
                entry["count"] += 1
                if parsed["is_sasl"]:
                    entry["sasl_count"] += 1
            elif domain:
                inb = inbound_domains_map.setdefault(
                    domain,
                    {"domain": domain, "count": 0, "unique_senders_set": set(), "last_at": ts},
                )
                inb["count"] += 1
                inb["unique_senders_set"].add(sender)
    except Exception as exc:
        diagnostics.append(f"No se pudieron consultar emisores (from=/sasl_username=): {str(exc)[:140]}")

    deliveries_truncated = total_delivery_docs > len(delivery_hits)
    if deliveries_truncated:
        diagnostics.append(
            f"Tráfico calculado sobre los últimos {len(delivery_hits)} de {total_delivery_docs} eventos de entrega para cuidar la memoria del Indexer."
        )
    if senders_sample_truncated:
        diagnostics.append(
            f"Emisores y remitentes entrantes calculados sobre los últimos {SAMPLE_LIMIT} de {senders_total_docs} eventos."
        )
    if total_delivery_docs == 0 and senders_total_docs == 0:
        diagnostics.append(
            f"No se encontraron registros Postfix en wazuh-archives-* para {', '.join(target_agents)} en este período."
        )

    final_deferred = exact_deferred if exact_deferred else deferred_count
    final_bounced = exact_bounced if exact_bounced else bounced_count
    denom_delivery = (exact_sent_all or (sent_count + received_count)) + final_deferred + final_bounced
    delivery_rate = (
        round(100.0 * (exact_sent_all or (sent_count + received_count)) / denom_delivery, 1)
        if denom_delivery > 0
        else 100.0
    )

    total_dest_events = sum(d["total"] for d in destinations.values()) or 1
    top_destinations = sorted(
        [
            {**row, "percent": round(100.0 * row["total"] / total_dest_events, 1)}
            for row in destinations.values()
        ],
        key=lambda r: (-r["sent"], -r["total"], r["domain"]),
    )[:30]

    spike_limit = _spike_threshold(minutes)
    top_senders = sorted(
        [
            {**row, "is_spike": row["count"] >= spike_limit}
            for row in top_senders_map.values()
        ],
        key=lambda r: (-r["count"], r["user"]),
    )[:25]

    top_recipients = sorted(
        recipients.values(),
        key=lambda r: (-r["count"], r["user"]),
    )[:25]

    total_inbound = sum(d["count"] for d in inbound_domains_map.values()) or 1
    top_inbound_sender_domains = sorted(
        [
            {
                "domain": row["domain"],
                "count": row["count"],
                "percent": round(100.0 * row["count"] / total_inbound, 1),
                "unique_senders": len(row["unique_senders_set"]),
                "last_at": row["last_at"],
            }
            for row in inbound_domains_map.values()
        ],
        key=lambda r: (-r["count"], r["domain"]),
    )[:25]

    timeline = [
        {"at": ts_key, **counts}
        for ts_key, counts in sorted(timeline_map.items())
    ]

    external_domains_count = sum(1 for d in destinations.values() if not d["is_internal"])

    return {
        "minutes": minutes,
        "interval": interval,
        "selected_agent": agent,
        "target_agents": target_agents,
        "internal_domains": sorted(internal_domains),
        "sent_total": sent_count,
        "received_total": received_count,
        "deferred_total": final_deferred,
        "bounced_total": final_bounced,
        "delivery_rate_percent": delivery_rate,
        "unique_destination_domains": external_domains_count,
        "spike_threshold": spike_limit,
        "sample_size": len(delivery_hits),
        "total_delivery_docs": total_delivery_docs,
        "truncated": deliveries_truncated or senders_sample_truncated,
        "timeline": timeline,
        "top_destinations": top_destinations,
        "top_senders": top_senders,
        "top_recipients": top_recipients,
        "top_inbound_sender_domains": top_inbound_sender_domains,
        "diagnostics": diagnostics,
    }
