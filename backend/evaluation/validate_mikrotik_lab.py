"""Read-only acceptance probe for the MikroTik / Wazuh integration.

Run from backend/. The default checks TCP reachability only. --live reads the
RouterOS log buffer and current WAN/DNS state, Wazuh Manager agents, and a
bounded count of MikroTik alerts in the Indexer. It never enables collectors,
writes to the database, exports logs, or prints event contents or credentials.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import socket
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from config import get_settings
from models.mikrotik_log import MikroTikLogEvent
from services.fibot_mikrotik_incident import MIKROTIK_ALERT_RULE_IDS
from services.fibot_queries import Search, compile_search, index_search
from services.mikrotik_log_collector import encode_log, parse_event_time, router_key
from services.mikrotik_service import get_mikrotik_service
from services.mikrotik_wazuh import wazuh_json_preview
from services.wazuh_indexer import get_indexer_client
from services.wazuh_service import get_wazuh_service


def tcp_status(host: str, port: int, configured: bool) -> str:
    if not configured or not host or not port:
        return "not_configured"
    try:
        with socket.create_connection((host, port), timeout=2):
            return "reachable"
    except OSError:
        return "unreachable"


def preflight(settings) -> dict:
    parsed = urlsplit(settings.wazuh_indexer_url)
    indexer_port = parsed.port or (443 if parsed.scheme == "https" else 80)
    return {
        "routeros_api": tcp_status(settings.mikrotik_host, settings.mikrotik_port,
                                   bool(settings.mikrotik_user and settings.mikrotik_password)),
        "wazuh_manager": tcp_status(settings.wazuh_host, settings.wazuh_port,
                                    bool(settings.wazuh_user and settings.wazuh_password)),
        "wazuh_indexer": tcp_status(parsed.hostname or "", indexer_port,
                                    bool(parsed.scheme in {"http", "https"} and parsed.hostname and
                                         settings.wazuh_indexer_user and settings.wazuh_indexer_password)),
    }


async def routeros_probe(settings) -> dict:
    service = get_mikrotik_service()
    result = {}
    try:
        await service.connect()
        if not service._connected:
            return {"status": "error", "error_type": "ConnectionError"}
        reads = (
            ("logs", service.get_log_snapshot),
            ("interfaces", service.get_interfaces),
            ("default_routes", lambda: service.get_routes("0.0.0.0/0")),
            ("dhcp_clients", service.get_dhcp_clients),
            ("pppoe_clients", service.get_pppoe_clients),
            ("dns_settings", service.get_dns_settings),
        )
        for name, read in reads:
            try:
                data = await asyncio.wait_for(read(), timeout=12)
                if name == "dns_settings" and isinstance(data, dict):
                    result[name] = {"status": "ok", "present": bool(data)}
                elif name == "dns_settings" or not isinstance(data, list) or any(
                    not isinstance(row, dict) for row in data
                ):
                    result[name] = {"status": "error", "error_type": "UnexpectedShape"}
                else:
                    result[name] = {"status": "ok", "count": len(data)}
                    if name == "logs" and data:
                        latest = data[-1]
                        fingerprint, raw_json = encode_log(latest)
                        received_at = datetime.now(timezone.utc).replace(tzinfo=None)
                        preview = wazuh_json_preview(MikroTikLogEvent(
                            router_key=router_key(settings), sequence=1,
                            router_log_id=str(latest.get(".id", "")), fingerprint=fingerprint,
                            raw_time=str(latest.get("time", "")),
                            occurred_at=parse_event_time(str(latest.get("time", "")),
                                                         ZoneInfo(settings.mikrotik_log_timezone)),
                            received_at=received_at, topics=str(latest.get("topics", "")),
                            message=str(latest.get("message", "")), raw_json=raw_json,
                        ))
                        result[name]["wazuh_preview_fields"] = sorted(preview)
            except Exception as exc:
                result[name] = {"status": "error", "error_type": type(exc).__name__}
    finally:
        await service.disconnect()
    return result


async def manager_probe() -> dict:
    service = get_wazuh_service()
    try:
        raw = await service._api_request("GET", "/agents", params={"limit": 1})
        count = raw.get("data", {}).get("total_affected_items")
        return {"status": "ok", "agent_count": count if isinstance(count, int) else None}
    except Exception as exc:
        return {"status": "error", "error_type": type(exc).__name__}
    finally:
        await service.close()


async def indexer_probe(settings, agent_id: str | None, minutes: int) -> dict:
    if not agent_id:
        return {"status": "skipped", "reason": "agent_id_required"}
    anchor = datetime.now(timezone.utc)
    query = Search(source="alerts", start=anchor - timedelta(minutes=minutes),
                   end=anchor, limit=1)
    index, body = compile_search(query, [agent_id], anchor, settings.fibot_alert_time_field)
    body["query"]["bool"]["filter"].extend([
        {"terms": {"rule.id": list(MIKROTIK_ALERT_RULE_IDS)}},
        {"term": {"data.router": router_key(settings)}},
    ])
    body["size"] = 0
    body["_source"] = False
    body.pop("sort", None)
    try:
        raw = await index_search(index, body)
        total = raw["hits"]["total"]
        return {"status": "ok", "alert_count": total["value"] if isinstance(total, dict) else total,
                "count_exact": not isinstance(total, dict) or total.get("relation") == "eq",
                "window_minutes": minutes}
    except Exception as exc:
        return {"status": "error", "error_type": type(exc).__name__}
    finally:
        await get_indexer_client().close()


async def run(live: bool, agent_id: str | None, minutes: int) -> dict:
    settings = get_settings()
    report = {"checked_at": datetime.now(timezone.utc).isoformat(),
              "collector_enabled": settings.mikrotik_log_collector_enabled,
              "wan_snapshot_enabled": settings.mikrotik_wan_snapshot_enabled,
              "preflight": preflight(settings)}
    if live:
        checks = (("routeros_api", "routeros", lambda: routeros_probe(settings)),
                  ("wazuh_manager", "wazuh_manager", manager_probe),
                  ("wazuh_indexer", "wazuh_indexer", lambda: indexer_probe(settings, agent_id, minutes)))
        report["live"] = {}
        for gate, name, probe in checks:
            if report["preflight"][gate] == "reachable":
                try:
                    report["live"][name] = await probe()
                except Exception as exc:
                    report["live"][name] = {"status": "error", "error_type": type(exc).__name__}
            else:
                report["live"][name] = {"status": "skipped", "reason": report["preflight"][gate]}
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true", help="Execute read-only API queries after TCP preflight")
    parser.add_argument("--agent-id", help="Wazuh agent ID of the NetShield JSONL exporter")
    parser.add_argument("--minutes", type=int, default=15, help="Bounded Wazuh alert window (1–1440)")
    args = parser.parse_args()
    if not 1 <= args.minutes <= 1440:
        parser.error("--minutes must be between 1 and 1440")
    report = asyncio.run(run(args.live, args.agent_id, args.minutes))
    print(json.dumps(report, ensure_ascii=False, indent=2))
    if any(status != "reachable" for status in report["preflight"].values()):
        return 2
    if args.live:
        for value in report["live"].values():
            if value.get("status") in {"error", "skipped"}:
                return 2
            if isinstance(value, dict) and any(
                isinstance(part, dict) and part.get("status") == "error" for part in value.values()
            ):
                return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
