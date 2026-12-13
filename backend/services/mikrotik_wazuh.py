"""Build a JSON-line preview for Wazuh from a stored RouterOS event.

This module only transforms data. It does not write a file or send an event.
Wazuh's JSON decoder can extract these fields; alert rules remain a separate
manager configuration.
"""

from __future__ import annotations

import ipaddress
import re

from models.mikrotik_log import MikroTikLogEvent


_SOURCE_IP = re.compile(r"\bfrom\s+(\[[0-9a-fA-F:]+\]|[0-9a-fA-F:.]+)", re.IGNORECASE)


def explicit_source_ip(message: str) -> str | None:
    """Return an IP only when RouterOS explicitly describes it as the source."""
    for match in _SOURCE_IP.finditer(message):
        candidate = match.group(1).strip("[]")
        try:
            return str(ipaddress.ip_address(candidate))
        except ValueError:
            continue
    return None


def wazuh_json_preview(event: MikroTikLogEvent) -> dict[str, str | int]:
    """Return stable fields suitable for one JSON line in an agent-monitored file."""
    payload: dict[str, str | int] = {
        "integration": "netshield_mikrotik",
        "router": event.router_key,
        "sequence": event.sequence,
        "router_log_id": event.router_log_id,
        "router_time": event.raw_time,
        "received_at": event.received_at.isoformat() + "Z",
        "topics": event.topics,
        "message": event.message,
    }
    if event.occurred_at is not None:
        payload["occurred_at"] = event.occurred_at.isoformat() + "Z"
    source_ip = explicit_source_ip(event.message)
    if source_ip is not None:
        payload["srcip"] = source_ip
    return payload
