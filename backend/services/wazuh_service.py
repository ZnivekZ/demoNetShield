"""
Wazuh Service - HTTP client for Wazuh SIEM REST API.

Design decisions:
- Uses httpx (async) for all API calls
- SSL verification disabled for lab (self-signed certs) - enable in production
- Token-based auth: obtains JWT on first call, refreshes automatically
- Exponential backoff retries for transient failures
- All responses normalized to consistent format
"""

from __future__ import annotations

import asyncio
import random
from datetime import datetime, timezone, timedelta
from typing import Any

import httpx
import structlog
from tenacity import (
    retry,
    stop_after_attempt,
    wait_exponential,
    retry_if_exception_type,
)

from config import get_settings
from services.package_inventory import PackageInventory

logger = structlog.get_logger(__name__)


class WazuhService:
    """
    Service for communicating with Wazuh SIEM REST API.
    Handles authentication, token refresh, and all agent/alert queries.
    """

    _instance: WazuhService | None = None

    def __new__(cls) -> WazuhService:
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._initialized = False
        return cls._instance

    def __init__(self) -> None:
        if self._initialized:
            return
        self._initialized = True
        self._settings = get_settings()
        self._packages = PackageInventory(self._api_request, self._settings.wazuh_syscollector_interval_seconds)
        self._token: str | None = None
        self._token_lock = asyncio.Lock()
        self._client: httpx.AsyncClient | None = None

    def _get_client(self) -> httpx.AsyncClient:
        """Get or create the httpx async client."""
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(
                base_url=self._settings.wazuh_base_url,
                verify=False,  # Lab: self-signed cert. Enable in production.
                timeout=httpx.Timeout(30.0, connect=10.0),
            )
        return self._client

    @retry(
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=1, min=1, max=10),
        retry=retry_if_exception_type((httpx.ConnectError, httpx.TimeoutException)),
    )
    async def _authenticate(self) -> str:
        """
        Obtain a JWT token from Wazuh API.
        Wazuh uses Basic Auth to get a token, then Bearer token for subsequent calls.
        """
        client = self._get_client()
        response = await client.post(
            "/security/user/authenticate",
            auth=(self._settings.wazuh_user, self._settings.wazuh_password),
        )
        response.raise_for_status()
        data = response.json()
        token = data.get("data", {}).get("token", "")
        if not token:
            raise ValueError("Failed to obtain Wazuh authentication token")
        logger.info("wazuh_authenticated", host=self._settings.wazuh_host)
        return token

    async def _ensure_token(self) -> str:
        """Ensure we have a valid authentication token."""
        async with self._token_lock:
            if self._token is None:
                self._token = await self._authenticate()
            return self._token


    # ── Indexer passthrough ───────────────────────────────────────
    async def _indexer_passthrough(
        self,
        method: str,
        endpoint: str,
        params: dict | None,
        json_body: dict | None,
    ) -> dict[str, Any]:
        """
        Translate Server API-style calls to Indexer queries and adapt the response
        to the same `{data: {affected_items: [...]}}` envelope that the Server API
        returns. This keeps every public method on WazuhService unchanged.

        Mapping:
            /alerts                                  → indexer.get_alerts
            /alerts/critical                         → indexer.get_critical_alerts
            /alerts/timeline                         → indexer.get_alerts_timeline
            /alerts/last-critical                    → indexer.get_critical_alerts(1)
            /vulnerabilities                         → indexer.get_vulnerabilities
        """
        from services.wazuh_indexer import get_indexer_client
        indexer = get_indexer_client()
        params = params or {}

        def _int(name: str, default: int) -> int:
            try:
                v = params.get(name, default)
                return int(v) if v is not None else default
            except (TypeError, ValueError):
                return default

        def _str(name: str, default: str = "") -> str:
            return str(params.get(name, default) or default)

        try:
            # ── Vulnerabilities ────────────────────────────────────
            if endpoint.startswith("/vulnerabilities"):
                limit = _int("limit", 100)
                agent_id = params.get("agent_id") or None
                items = await indexer.get_vulnerabilities(limit=limit, agent_id=agent_id)
                return {"data": {"affected_items": items}, "error": 0}

            # ── Last critical (single item) ────────────────────────
            if endpoint.startswith("/alerts/last-critical"):
                items = await indexer.get_critical_alerts(limit=1)
                if not items:
                    return {"data": {"affected_items": []}, "error": 0}
                return {"data": {"affected_items": items[:1]}, "error": 0}

            # ── Critical alerts ────────────────────────────────────
            if endpoint.startswith("/alerts/critical"):
                limit = _int("limit", 20)
                items = await indexer.get_critical_alerts(limit=limit)
                return {"data": {"affected_items": items}, "error": 0}

            # ── Timeline ───────────────────────────────────────────
            if endpoint.startswith("/alerts/timeline"):
                # Parse `q=rule.level>=X` if present, else 0
                q = _str("q", "")
                level_min = None
                if q.startswith("rule.level>="):
                    try:
                        level_min = int(q.split(">=", 1)[1])
                    except ValueError:
                        level_min = None
                hours = _int("hours", 24)
                buckets = await indexer.get_alerts_timeline(level_min=level_min, hours=hours)
                return {"data": {"affected_items": buckets}, "error": 0}

            # ── Generic /alerts (with or without filters) ─────────
            limit = _int("limit", 50)
            level_min: int | None = None
            q = _str("q", "")
            if q.startswith("rule.level>="):
                try:
                    level_min = int(q.split(">=", 1)[1])
                except ValueError:
                    level_min = None
            agent_id = params.get("agent_id") or None
            items = await indexer.get_alerts(limit=limit, level_min=level_min, agent_id=agent_id)
            return {"data": {"affected_items": items}, "error": 0}

        except Exception as e:
            logger.error("wazuh_indexer_passthrough_failed", endpoint=endpoint, error=str(e))
            # Return empty envelope so callers can degrade gracefully
            return {"data": {"affected_items": []}, "error": 0}

    async def _api_request(
        self,
        method: str,
        endpoint: str,
        params: dict | None = None,
        json_body: dict | None = None,
    ) -> dict[str, Any]:
        """
        Make an authenticated API request to Wazuh.
        Automatically refreshes token on 401 errors.

        Special routing: endpoints that don't exist in Wazuh 4.14.6 Server API
        (/alerts*, /vulnerabilities) get transparently redirected to the Wazuh
        Indexer (OpenSearch :9200) when configured.
        """
        # ── Redirect: /alerts* and /vulnerabilities → Indexer ──
        if endpoint.startswith(("/alerts", "/vulnerabilities")):
            from services.wazuh_indexer import get_indexer_client
            indexer = get_indexer_client()
            if indexer.is_configured():
                # Short-circuit when the Indexer circuit breaker is open:
                # return empty envelope without touching the network. This stops
                # the WebSocket polling loop from blocking on timeouts.
                if indexer._breaker.is_open():
                    logger.debug(
                        "indexer_circuit_open_skip_passthrough",
                        endpoint=endpoint,
                        seconds_until_retry=round(indexer._breaker.seconds_until_retry, 1),
                    )
                    return {"data": {"affected_items": []}, "error": 0}
                try:
                    return await self._indexer_passthrough(method, endpoint, params, json_body)
                except Exception as e:
                    logger.warning(
                        "wazuh_indexer_passthrough_error",
                        endpoint=endpoint,
                        error=repr(e),
                        error_type=type(e).__name__,
                    )
                    return {"data": {"affected_items": []}, "error": 0}
        # ── End: redirect block ──
        token = await self._ensure_token()
        client = self._get_client()
        headers = {"Authorization": f"Bearer {token}"}

        try:
            response = await client.request(
                method,
                endpoint,
                headers=headers,
                params=params,
                json=json_body,
            )

            # Token expired - refresh and retry
            if response.status_code == 401:
                logger.info("wazuh_token_expired, refreshing")
                async with self._token_lock:
                    self._token = await self._authenticate()
                headers["Authorization"] = f"Bearer {self._token}"
                response = await client.request(
                    method,
                    endpoint,
                    headers=headers,
                    params=params,
                    json=json_body,
                )

            response.raise_for_status()
            return response.json()
        except httpx.HTTPStatusError as e:
            logger.error(
                "wazuh_api_error",
                endpoint=endpoint,
                status_code=e.response.status_code,
                detail=e.response.text[:500],
            )
            raise
        except Exception as e:
            logger.error("wazuh_api_request_failed", endpoint=endpoint, error=str(e))
            raise

    # ── Public API Methods ────────────────────────────────────────

    @staticmethod
    def _normalize_agent(agent: dict) -> dict:
        """Map a Wazuh Server API agent item to the dashboard's flat shape."""
        os_data = agent.get("os", {})
        if not isinstance(os_data, dict):
            os_data = {}
        return {
            "id": agent.get("id", ""),
            "name": agent.get("name", ""),
            "ip": agent.get("ip", ""),
            "status": agent.get("status", ""),
            "os_name": os_data.get("name", ""),
            "os_version": os_data.get("version", ""),
            "os_platform": os_data.get("platform", ""),
            "os_arch": os_data.get("arch", ""),
            "manager": agent.get("manager", ""),
            "node_name": agent.get("node_name", ""),
            "group": agent.get("group", []),
            "last_keep_alive": agent.get("lastKeepAlive", ""),
            "date_add": agent.get("dateAdd", ""),
        }

    async def get_agents(self) -> list[dict]:
        """
        Get all Wazuh agents with their status.
        Returns normalized agent data.
        """
        try:
            agents: list[dict] = []
            page_size = 500
            for offset in range(0, 5000, page_size):
                data = await self._api_request("GET", "/agents", params={"limit": page_size, "offset": offset})
                body = data.get("data", {})
                items = body.get("affected_items", [])
                agents.extend(items)
                total = int(body.get("total_affected_items", 0) or 0)
                if len(items) < page_size or (total and len(agents) >= total):
                    break
            if len(agents) >= 5000 and (not total or total > 5000):
                raise RuntimeError("El inventario de Wazuh supera 5000 agentes; consulta incompleta")
            result = [self._normalize_agent(a) for a in agents]
            logger.debug("wazuh_agents_fetched", count=len(result))
            return result
        except Exception as e:
            logger.error("wazuh_get_agents_failed", error=str(e))
            raise

    async def get_alerts(
        self,
        limit: int = 50,
        level_min: int | None = None,
        offset: int = 0,
        agent_id: str | None = None,
        time_from: str | None = None,
        src_ip: str | None = None,
    ) -> list[dict]:
        """
        Get recent alerts from Wazuh.
        Queries the Indexer (wazuh-alerts-4.x-*) with optional filters:
        level_min, agent_id, time_from (ISO or 'now-7d' style), src_ip.
        """
        # Prefer the Wazuh Indexer (OpenSearch :9200) — Server API has no /alerts
        from services.wazuh_indexer import get_indexer_client
        indexer = get_indexer_client()
        if indexer.is_configured():
            try:
                raw_alerts = await indexer.get_alerts(
                    limit=limit, level_min=level_min,
                    agent_id=agent_id, time_from=time_from, src_ip=src_ip,
                )
                # Indexer returns nested format (agent.name, rule.level).
                # Flatten to match the rest of the dashboard's flat schema
                # (agent_name, rule_level, rule_description, ...).
                alerts = self._normalize_alerts(raw_alerts)
            except Exception as e:
                logger.error("wazuh_get_alerts_indexer_failed", error=str(e))
                raise
        else:
            # Fallback to Server API (will 404 on Wazuh 4.14.6 but kept for compat)
            if src_ip:
                raise RuntimeError("El filtro por IP requiere Wazuh Indexer")
            try:
                params: dict[str, Any] = {
                    "limit": limit,
                    "offset": offset,
                    "sort": "-timestamp",
                }
                if level_min is not None:
                    params["q"] = f"rule.level>={level_min}"

                data = await self._api_request("GET", "/alerts", params=params)
                raw_alerts = data.get("data", {}).get("affected_items", [])
                alerts = self._normalize_alerts(raw_alerts)
            except Exception as e:
                logger.error("wazuh_get_alerts_failed", error=str(e))
                raise

        # ── GeoIP enrichment (silencioso — nunca rompe el endpoint) ──────
        # Enriquece alertas con src_ip externas: ciudad, lat/lon, tipo de red.
        try:
            from services.geoip_service import GeoIPService
            external_ips = list({
                a["src_ip"] for a in alerts
                if a.get("src_ip") and not a["src_ip"].startswith(("192.168.", "10.", "172."))
            })
            if external_ips:
                geo_results = GeoIPService.lookup_bulk(external_ips)
                geo_map = {r["ip"]: r for r in geo_results}
                for alert in alerts:
                    src = alert.get("src_ip", "")
                    if src in geo_map:
                        g = geo_map[src]
                        alert["geo"] = {
                            "country_code": g.get("country_code", ""),
                            "country_name": g.get("country_name", ""),
                            "city": g.get("city"),
                            "latitude": g.get("latitude"),
                            "longitude": g.get("longitude"),
                            "network_type": g.get("network_type"),
                            "is_datacenter": g.get("is_datacenter", False),
                            "is_tor": g.get("is_tor", False),
                            "raw_available": g.get("raw_available", False),
                        }
        except Exception as _geo_err:
            logger.debug("wazuh.geo_enrichment_skipped", error=str(_geo_err))

        return alerts

    async def get_alerts_by_agent(
        self, agent_id: str, limit: int = 50, offset: int = 0
    ) -> list[dict]:
        """Get alerts filtered by a specific agent."""
        try:
            params: dict[str, Any] = {
                "limit": limit,
                "offset": offset,
                "sort": "-timestamp",
                "q": f"agent.id={agent_id}",
            }
            data = await self._api_request("GET", "/alerts", params=params)
            alerts = data.get("data", {}).get("affected_items", [])
            return self._normalize_alerts(alerts)
        except Exception as e:
            logger.error(
                "wazuh_get_alerts_by_agent_failed",
                agent_id=agent_id,
                error=str(e),
            )
            raise

    async def send_active_response(
        self, agent_id: str, command: str, args: list[str] | None = None
    ) -> dict:
        """
        Send an active response command to a specific agent.
        Example: firewall-drop0, restart-wazuh0
        """
        try:
            body: dict[str, Any] = {
                "command": command,
                "arguments": args or [],
            }
            data = await self._api_request(
                "PUT",
                f"/active-response/{agent_id}",
                json_body=body,
            )
            logger.info(
                "wazuh_active_response_sent",
                agent_id=agent_id,
                command=command,
            )
            return data
        except Exception as e:
            logger.error(
                "wazuh_active_response_failed",
                agent_id=agent_id,
                command=command,
                error=str(e),
            )
            raise

    # ── Helpers ────────────────────────────────────────────────────

    def _normalize_alerts(self, alerts: list[dict]) -> list[dict]:
        """
        Normalize raw Wazuh alert data to consistent schema.
        Includes MITRE ATT&CK fields with fallback to rule_groups.
        """
        result = []
        for alert in alerts:
            agent = alert.get("agent", {})
            rule = alert.get("rule", {})
            data = alert.get("data", {})
            mitre = rule.get("mitre", {})

            # MITRE fallback: use rule_groups if MITRE data unavailable
            mitre_techniques = mitre.get("technique", [])
            mitre_ids = mitre.get("id", [])
            mitre_technique = mitre_techniques[0] if mitre_techniques else ""
            mitre_id = mitre_ids[0] if mitre_ids else ""

            result.append({
                "id": alert.get("id", ""),
                "timestamp": alert.get("@timestamp") or alert.get("timestamp", ""),
                "agent_id": agent.get("id", ""),
                "agent_name": agent.get("name", ""),
                "agent_ip": agent.get("ip", ""),
                "rule_id": rule.get("id", ""),
                "rule_level": int(rule.get("level", 0)),
                "rule_description": rule.get("description", ""),
                "rule_groups": rule.get("groups", []),
                "full_log": alert.get("full_log", ""),
                "src_ip": data.get("srcip") or data.get("src_ip") or alert.get("src_ip") or "",
                "dst_ip": data.get("dstip") or data.get("dst_ip") or alert.get("dst_ip") or "",
                "location": alert.get("location", ""),
                "mitre_technique": mitre_technique,
                "mitre_id": mitre_id,
                # Extra fields for phishing
                "dst_url": data.get("url", ""),
                "user": data.get("srcuser", data.get("dstuser", "")),
            })
        return result

    def _extract_mitre_display(self, alert: dict) -> str:
        """
        Get display-friendly MITRE technique name.
        Falls back to first rule_group if MITRE data unavailable.
        """
        if alert.get("mitre_technique"):
            return alert["mitre_technique"]
        groups = alert.get("rule_groups", [])
        return groups[0] if groups else "unknown"

    # ── New Public Methods (Security Panel) ───────────────────────

    async def get_critical_alerts(
        self, limit: int = 50, offset: int = 0
    ) -> list[dict]:
        """
        [Wazuh API] Get alerts with level >= 12 (critical).
        Includes MITRE technique data with rule_groups fallback.
        """
        try:
            params: dict[str, Any] = {
                "offset": offset,
                "sort": "-timestamp",
                "q": "rule.level>=12",
            }
            data = await self._api_request("GET", "/alerts", params=params)
            alerts = data.get("data", {}).get("affected_items", [])
            return self._normalize_alerts(alerts)
        except Exception as e:
            logger.error("wazuh_get_critical_alerts_failed", error=str(e))
            raise


    async def get_alerts_timeline(
        self, level_min: int = 5, minutes: int = 60
    ) -> list[dict]:
        """
        [Wazuh API] Get alert count grouped by minute for the last N minutes.
        Useful for detecting attack spikes in real-time.
        """
        # Prefer Indexer native bucketing (hourly buckets, last N hours)
        from services.wazuh_indexer import get_indexer_client
        indexer = get_indexer_client()
        if indexer.is_configured():
            try:
                hours = max(1, (minutes + 59) // 60)
                buckets = await indexer.get_alerts_timeline(level_min=level_min, hours=hours)
                # Adapt key: Indexer returns {"hour": ...}, legacy uses {"minute": ...}
                return [
                    {"minute": b["hour"], "count": b["count"]}
                    for b in buckets
                ]
            except Exception as e:
                logger.error("wazuh_get_alerts_timeline_indexer_failed", error=str(e))
                # fall through to legacy path
        # Legacy fallback (Server API + client-side bucketing)
        try:
            params: dict[str, Any] = {
                "limit": 500,
                "offset": 0,
                "sort": "-timestamp",
                "q": f"rule.level>={level_min}",
            }
            data = await self._api_request("GET", "/alerts", params=params)
            alerts = data.get("data", {}).get("affected_items", [])

            from collections import Counter
            from datetime import datetime, timedelta, timezone

            now = datetime.now(timezone.utc)
            cutoff = now - timedelta(minutes=minutes)
            minute_counts: Counter[str] = Counter()

            for alert in alerts:
                ts_str = alert.get("timestamp", "")
                if not ts_str:
                    continue
                try:
                    ts = datetime.fromisoformat(ts_str.replace("+0000", "+00:00"))
                    if ts >= cutoff:
                        minute_key = ts.strftime("%Y-%m-%dT%H:%M:00")
                        minute_counts[minute_key] += 1
                except (ValueError, TypeError):
                    continue

            result = []
            for i in range(minutes):
                t = cutoff + timedelta(minutes=i)
                key = t.strftime("%Y-%m-%dT%H:%M:00")
                result.append({"minute": key, "count": minute_counts.get(key, 0)})

            logger.debug("wazuh_alerts_timeline_built", points=len(result))
            return result
        except Exception as e:
            logger.error("wazuh_get_alerts_timeline_failed", error=str(e))
            raise

    async def get_top_agents(self, limit: int = 10) -> list[dict]:
        """
        [Wazuh API] Get top N agents by alert count.
        Includes last alert timestamp and most frequent MITRE technique.
        """
        try:
            params: dict[str, Any] = {
                "limit": 500,
                "offset": 0,
                "sort": "-timestamp",
            }
            data = await self._api_request("GET", "/alerts", params=params)
            alerts = data.get("data", {}).get("affected_items", [])
            normalized = self._normalize_alerts(alerts)

            # Group by agent
            from collections import Counter, defaultdict

            agent_alerts: defaultdict[str, list[dict]] = defaultdict(list)
            for alert in normalized:
                aid = alert.get("agent_id", "")
                if aid:
                    agent_alerts[aid].append(alert)

            result = []
            for agent_id, agent_alert_list in agent_alerts.items():
                mitre_counter: Counter[str] = Counter()
                for a in agent_alert_list:
                    mt = self._extract_mitre_display(a)
                    if mt and mt != "unknown":
                        mitre_counter[mt] += 1

                top_mitre = mitre_counter.most_common(1)
                result.append({
                    "agent_id": agent_id,
                    "agent_name": agent_alert_list[0].get("agent_name", ""),
                    "alert_count": len(agent_alert_list),
                    "last_alert_timestamp": agent_alert_list[0].get("timestamp", ""),
                    "top_mitre_technique": top_mitre[0][0] if top_mitre else "",
                })

            # Sort by alert count descending, take top N
            result.sort(key=lambda x: x["alert_count"], reverse=True)
            logger.debug("wazuh_top_agents_fetched", count=len(result[:limit]))
            return result[:limit]
        except Exception as e:
            logger.error("wazuh_get_top_agents_failed", error=str(e))
            raise

    async def get_agents_summary(self) -> dict:
        """[Wazuh API] Get count of agents by status.

        Computes the summary from `/agents` so the counts always agree with
        what the agents page lists. Previously this used `/agents/summary/status`
        which excludes the manager (id `000`) and produced a confusing
        mismatch where the page showed 1 active agent but the summary said 2.
        """
        try:
            agents = await asyncio.wait_for(self.get_agents(), timeout=8.0)
        except Exception as e:
            logger.warning(
                "wazuh_get_agents_summary_failed",
                error=str(e),
            )
            return {
                "active": 0,
                "disconnected": 0,
                "never_connected": 0,
                "pending": 0,
                "total": 0,
                "partial": True,
            }
        counts = {"active": 0, "disconnected": 0, "never_connected": 0, "pending": 0}
        for a in agents:
            status = (a.get("status") or "").lower()
            if status in counts:
                counts[status] += 1
            # ignore unknown statuses
        counts["total"] = len(agents)
        return counts

    async def get_mitre_summary(self) -> list[dict]:
        """
        [Wazuh Indexer] Get detected MITRE ATT&CK techniques with their tactic.

        Aggregates the last 7d of alerts by rule.mitre.id (technique) with
        tactic/technique names. Returns: [{tactic, technique_id,
        technique_name, count}] — the shape consumed by get_mitre_matrix and
        the dashboard's MITRE views.
        """
        try:
            from services.wazuh_indexer import get_indexer_client
            indexer = get_indexer_client()
            if indexer.is_configured():
                rows = await indexer.get_mitre_summary()
                if rows:
                    return rows
            # Fallback: Server API /alerts → group by MITRE fields when present
            data = await self._api_request("GET", "/alerts", params={"limit": 500})
            alerts = data.get("data", {}).get("affected_items", [])
            normalized = self._normalize_alerts(alerts)

            from collections import defaultdict

            techniques: defaultdict[str, dict] = defaultdict(
                lambda: {"technique_id": "", "technique_name": "", "tactic": "", "count": 0}
            )

            for alert in normalized:
                mitre_id = alert.get("mitre_id", "")
                mitre_name = alert.get("mitre_technique", "")
                if not mitre_id:
                    continue
                key = mitre_id
                entry = techniques[key]
                entry["technique_id"] = mitre_id
                entry["technique_name"] = mitre_name
                entry["count"] += 1

            result = list(techniques.values())
            result.sort(key=lambda x: x["count"], reverse=True)
            logger.debug("wazuh_mitre_summary_built", techniques=len(result))
            return result
        except Exception as e:
            logger.error("wazuh_get_mitre_summary_failed", error=str(e))
            raise

    async def get_last_critical_alert(self) -> dict | None:
        """
        [Wazuh API] Get the last critical alert (level > 10).
        Returns a single alert dict or None.
        """
        try:
            alerts = await self.get_critical_alerts(limit=1, offset=0)
            if alerts:
                alert = alerts[0]
                alert["mitre_technique"] = self._extract_mitre_display(alert)
                return alert
            return None
        except Exception as e:
            logger.error("wazuh_get_last_critical_failed", error=str(e))
            raise

    async def get_agents_by_vulnerabilities(self, limit: int = 8) -> list[dict]:
        """
        Active agents ordered by number of CVEs (Indexer aggregation).
        Falls back to the vulnerability buckets alone when the agents API fails.
        """
        buckets: list[dict] = []
        try:
            from services.wazuh_indexer import get_indexer_client
            buckets = await get_indexer_client().get_vulnerabilities_by_agent(limit=max(30, limit * 4))
        except Exception as e:
            logger.warning("wazuh_vulns_by_agent_failed", error=str(e))

        vulns_by_name = {(b.get("agent_name") or "").lower(): b for b in buckets}

        try:
            agents = await self.get_agents()
        except Exception:
            agents = []

        active = [a for a in agents if (a.get("status") or "").lower() == "active"]
        if active:
            rows = []
            for a in active:
                name = a.get("name") or a.get("agent_name") or ""
                v = vulns_by_name.get(name.lower(), {})
                rows.append({
                    "agent_id": a.get("id") or a.get("agent_id"),
                    "agent_name": name,
                    "status": a.get("status"),
                    "ip": a.get("ip", ""),
                    "total": v.get("total", 0),
                    "critical": v.get("critical", 0),
                    "high": v.get("high", 0),
                    "medium": v.get("medium", 0),
                    "low": v.get("low", 0),
                    "unknown": v.get("unknown", 0),
                })
        else:
            rows = [{
                "agent_id": None,
                "agent_name": b.get("agent_name", ""),
                "status": None,
                "ip": "",
                **{k: b.get(k, 0) for k in ("total", "critical", "high", "medium", "low", "unknown")},
            } for b in buckets]

        rows.sort(key=lambda r: r["total"], reverse=True)
        return rows[:limit]

    async def get_resources(self) -> dict:
        """Resource usage of the Wazuh Indexer node (CPU, OS RAM, JVM heap)."""
        try:
            from services.wazuh_indexer import get_indexer_client
            return await get_indexer_client().get_node_stats() or {}
        except Exception as e:
            logger.warning("wazuh_resources_failed", error=str(e))
            return {}

    async def get_health(self) -> dict:
        """
        [Wazuh API] Get health of Wazuh manager services.
        Queries: GET /manager/status and GET /manager/info
        """
        services = []
        version = ""
        cluster_enabled = False
        try:
            # Manager status (list of daemons)
            status_data = await self._api_request("GET", "/manager/status")
            daemons = status_data.get("data", {}).get("affected_items", [{}])
            if daemons:
                daemon_dict = daemons[0] if isinstance(daemons, list) else daemons
                if isinstance(daemon_dict, dict):
                    for name, status in daemon_dict.items():
                        services.append({
                            "service_name": name,
                            "status": status,
                        })
        except Exception as e:
            logger.warning("wazuh_health_status_failed", error=str(e))

        try:
            # Manager info (version, cluster)
            info_data = await self._api_request("GET", "/manager/info")
            info = info_data.get("data", {}).get("affected_items", [{}])
            if info:
                info_dict = info[0] if isinstance(info, list) else info
                version = info_dict.get("version", "")
                cluster_enabled = info_dict.get("cluster_enabled", False)
        except Exception as e:
            logger.warning("wazuh_health_info_failed", error=str(e))

        return {
            "services": services,
            "version": version,
            "cluster_enabled": cluster_enabled,
        }

    # ── Extended Security Endpoints (for new Wazuh UI module) ───────────

    async def get_vulnerabilities_page(
        self,
        agent_id: str | None = None,
        severity: str | None = None,
        search: str | None = None,
        page: int = 1,
        page_size: int = 25,
    ) -> dict:
        """[Indexer] Vulnerabilidades paginadas con total exacto y resumen por agregación."""
        from services.wazuh_indexer import get_indexer_client

        return await get_indexer_client().get_vulnerabilities_page(
            agent_id=agent_id, severity=severity, search=search, page=page, page_size=page_size
        )

    async def get_alerts_page(
        self,
        page: int = 1,
        page_size: int = 25,
        level_min: int | None = None,
        agent_id: str | None = None,
        rule_id: str | None = None,
        search: str | None = None,
        time_from: str | None = None,
        to_date: str | None = None,
    ) -> dict:
        """[Indexer] Alertas paginadas con total exacto (filtros en el query)."""
        from services.wazuh_indexer import get_indexer_client

        result = await get_indexer_client().get_alerts_page(
            page=page,
            page_size=page_size,
            level_min=level_min,
            agent_id=agent_id,
            rule_id=rule_id,
            search=search,
            time_from=time_from,
            to_date=to_date,
        )
        # El Indexer devuelve el formato anidado (agent.name, rule.level); el
        # dashboard consume el esquema plano (agent_name, rule_level, ...).
        return {
            "items": self._normalize_alerts(result["items"]),
            "total": result["total"],
        }

    async def get_vulnerabilities(
        self,
        agent_id: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[dict]:
        """
        [Wazuh Indexer] Get vulnerability findings.

        The /vulnerabilities endpoint is transparently redirected to the Wazuh
        Indexer (wazuh-states-vulnerabilities-*), whose documents are already
        normalized to the dashboard shape by WazuhIndexerClient._normalize_vuln
        (cve_id, cvss_score, package_name, detected_at, references, ...).
        Return them as-is — do NOT re-map to the old Server-API field names.
        """
        try:
            data = await self._api_request("GET", "/vulnerabilities", params={"limit": limit, "offset": offset})
            # Passthrough returns {data: {affected_items: [...]}} with the
            # normalized Indexer items already in dashboard shape.
            affected = data.get("data", {}).get("affected_items", [])
            if agent_id:
                affected = [v for v in affected if v.get("agent_id") == agent_id]
            return affected
        except Exception as e:
            logger.warning("wazuh_get_vulnerabilities_failed", error=str(e))
            return []

    async def get_agent_detail(self, agent_id: str) -> dict:
        """
        [Wazuh API] Get detail of a single agent.
        The Server API has no GET /agents/{id} in this version — query the
        list endpoint with q=id={agent_id} and normalize with _normalize_agent.
        """
        try:
            data = await self._api_request(
                "GET", "/agents", params={"q": f"id={agent_id}", "limit": 5}
            )
            items = data.get("data", {}).get("affected_items", [])
            if items:
                return self._normalize_agent(items[0])
            return {"id": agent_id, "error": "not_found"}
        except Exception as e:
            logger.warning("wazuh_get_agent_detail_failed", agent_id=agent_id, error=str(e))
            return {"id": agent_id, "error": "not_found"}

    async def has_unique_agent_ip(self, agent_id: str, ip: str) -> bool:
        """Request only the two possible matches needed to rule out an ambiguous IP."""
        try:
            result = await self._api_request("GET", "/agents", params={"q": f"ip={ip}", "limit": 2})
            data = result["data"]
            items = data["affected_items"]
            return (not result.get("error") and not data.get("total_failed_items")
                    and data["total_affected_items"] == 1 and len(items) == 1
                    and items[0].get("id") == agent_id and items[0].get("ip") == ip)
        except Exception:
            return False

    async def get_agent_alerts(
        self, agent_id: str, limit: int = 25, level_min: int = 0
    ) -> list[dict]:
        """
        [Wazuh API] Get recent alerts from one specific agent.
        Falls back to get_alerts + filter by agent_id if Wazuh lacks a dedicated endpoint.
        """
        try:
            return await self.get_alerts_by_agent(
                agent_id=agent_id, limit=limit, offset=0
            )
        except Exception as e:
            logger.warning("wazuh_get_agent_alerts_failed", agent_id=agent_id, error=str(e))

    async def get_agent_syscheck(self, agent_id: str, limit: int = 50) -> list[dict]:
        """
        [Wazuh API] Get recent file integrity monitoring (syscheck) events for an agent.
        Endpoint: GET /syscheck/{agent_id}
        Server API items carry: file, sha256, size, date, changes, type, arch.
        """
        try:
            data = await self._api_request(
                "GET", f"/syscheck/{agent_id}", params={"limit": limit}
            )
            items = data.get("data", {}).get("affected_items", [])
            out: list[dict] = []
            for it in items:
                changes = it.get("changes") or 1
                out.append({
                    "file": it.get("file", ""),
                    # UI expects event/timestamp; the API calls the field "date"
                    # and has no event string — derive one from type+changes.
                    "event": f"{it.get('type', 'file')} ({changes} change{'s' if changes != 1 else ''})",
                    "timestamp": it.get("date", it.get("timestamp", "")),
                    "sha256": it.get("sha256", ""),
                    "size": it.get("size", 0),
                    "agent_id": agent_id,
                })
            return out
        except Exception as e:
            logger.warning("wazuh_get_agent_syscheck_failed", agent_id=agent_id, error=str(e))
            return []

    async def get_agent_packages(self, agent_id: str, *, refresh: bool = False) -> dict:
        """Read only the package snapshot, without additional hardware queries."""
        return await self._packages.get(agent_id, refresh=refresh)

    async def get_agent_syscollector(self, agent_id: str) -> dict:
        """
        [Wazuh API] Get hardware/software inventory (syscollector) for one agent.
        Endpoints: GET /syscollector/{agent_id}/hardware, GET /.../os, GET /.../packages.
        """
        result: dict[str, Any] = {"agent_id": agent_id}
        try:
            hw = await self._api_request("GET", f"/syscollector/{agent_id}/hardware")
            hw_items = hw.get("data", {}).get("affected_items", [])
            if hw_items:
                h = hw_items[0]
                result["hardware"] = {
                    "cpu_cores": h.get("cpu", {}).get("cores", 0),
                    "cpu_name": h.get("cpu", {}).get("name", ""),
                    "cpu_mhz": h.get("cpu", {}).get("mhz", 0),
                    "ram_total_mb": int((h.get("ram", {}).get("total", 0) or 0) / 1024),
                    "ram_free_mb": int((h.get("ram", {}).get("free", 0) or 0) / 1024),
                }
        except Exception as e:
            logger.warning("wazuh_syscollector_hw_failed", agent_id=agent_id, error=str(e))
            result["hardware"] = None
        try:
            os_data = await self._api_request("GET", f"/syscollector/{agent_id}/os")
            os_items = os_data.get("data", {}).get("affected_items", [])
            if os_items:
                o = os_items[0]
                result["os"] = {
                    "sysname": o.get("sysname", ""),
                    "version": o.get("version", ""),
                    "architecture": o.get("architecture", ""),
                }
        except Exception as e:
            logger.warning("wazuh_syscollector_os_failed", agent_id=agent_id, error=str(e))
            result["os"] = None
        result.update(await self.get_agent_packages(agent_id))
        return result

    async def get_agent_cve_usage_context(
        self, agent_id: str, *, include_processes: bool = True,
    ) -> dict[str, Any]:
        """Read-only Syscollector evidence for CVE use, independent of package listing.

        A limited process page can establish a positive name match. No match is
        inconclusive, including when the process inventory is incomplete.
        """
        result: dict[str, Any] = {
            "kernel_release": "", "os_scanned_at": None,
            "processes": [], "process_scanned_at": None,
        }
        try:
            os_response = await asyncio.wait_for(
                self._api_request("GET", f"/syscollector/{agent_id}/os"), timeout=7.0,
            )
            os_items = (os_response.get("data") or {}).get("affected_items") or []
            if os_items:
                os_item = os_items[0]
                result["kernel_release"] = str(os_item.get("release") or "")
                result["os_scanned_at"] = (os_item.get("scan") or {}).get("time") or os_item.get("scan_time")
        except Exception as exc:
            logger.debug("wazuh_cve_os_context_unavailable", agent_id=agent_id, error=str(exc)[:120])

        if include_processes:
            try:
                process_response = await asyncio.wait_for(
                    self._api_request(
                        "GET", f"/syscollector/{agent_id}/processes", params={"limit": 500},
                    ), timeout=7.0,
                )
                process_items = (process_response.get("data") or {}).get("affected_items") or []
                result["processes"] = [
                    {"name": item.get("name") or item.get("cmd") or "",
                     "scanned_at": (item.get("scan") or {}).get("time") or item.get("scan_time")}
                    for item in process_items if isinstance(item, dict)
                ]
                result["process_scanned_at"] = next(
                    (item["scanned_at"] for item in result["processes"] if item["scanned_at"]), None,
                )
            except Exception as exc:
                logger.debug("wazuh_cve_process_context_unavailable", agent_id=agent_id, error=str(exc)[:120])
        return result

    async def get_mitre_matrix(self) -> dict:
        """
        [Wazuh Indexer] Get MITRE ATT&CK matrix (tactics → techniques → count).

        Groups get_mitre_summary rows (each with a tactic NAME, technique_id,
        technique_name, count) under tactics, matching the dashboard shape:
        {tactics: [{tactic_id, tactic_name, techniques: [{technique_id,
        technique_name, count, last_seen}], total_count}]}.
        """
        try:
            summary = await self.get_mitre_summary()
            # Group by tactic name (the summary carries the tactic as a name,
            # e.g. "Privilege Escalation" — map to a stable id + name pair).
            from collections import OrderedDict

            tactics: "OrderedDict[str, dict]" = OrderedDict()
            for row in summary:
                tactic_name = row.get("tactic", "") or "Uncategorized"
                tid = self._tactic_id_for_name(tactic_name)
                if tid not in tactics:
                    tactics[tid] = {
                        "tactic_id": tid,
                        "tactic_name": tactic_name,
                        "techniques": [],
                        "total_count": 0,
                    }
                tactics[tid]["techniques"].append({
                    "technique_id": row.get("technique_id", ""),
                    "technique_name": row.get("technique_name", "") or row.get("technique_id", ""),
                    "count": row.get("count", 0),
                    "last_seen": row.get("last_seen", ""),
                })
                tactics[tid]["total_count"] += row.get("count", 0)
            return {"tactics": list(tactics.values())}
        except Exception as e:
            logger.warning("wazuh_get_mitre_matrix_failed", error=str(e))
            return {"tactics": []}

    @staticmethod
    def _tactic_id_for_name(name: str) -> str:
        """Map a MITRE tactic name to its TA-code when known, else a slug."""
        mapping = {
            "Reconnaissance": "TA0043",
            "Resource Development": "TA0042",
            "Initial Access": "TA0001",
            "Execution": "TA0002",
            "Persistence": "TA0003",
            "Privilege Escalation": "TA0004",
            "Defense Evasion": "TA0005",
            "Credential Access": "TA0006",
            "Discovery": "TA0007",
            "Lateral Movement": "TA0008",
            "Collection": "TA0009",
            "Command and Control": "TA0011",
            "Exfiltration": "TA0010",
            "Impact": "TA0040",
        }
        return mapping.get(name, f"TA-{name[:16].upper()}")

    async def get_stats_summary(self) -> dict:
        """
        [Wazuh API] Global aggregate stats: agents counts, alerts in last 24h, critical alerts, vulnerabilities count, top tactic.
        """
        # Schema matches WazuhDashboard.tsx expectations
        # (total_alerts_24h, critical_alerts_24h, vulnerabilities_count)
        result: dict[str, Any] = {
            "agents": {"active": 0, "disconnected": 0, "never_connected": 0, "total": 0},
            "alerts_24h": 0,
            "total_alerts_24h": 0,
            "critical_alerts": 0,
            "critical_alerts_24h": 0,
            "vulnerabilities_count": 0,
            "top_tactic": None,
        }
        try:
            ag_summary = await self.get_agents_summary()
            # get_agents_summary now returns the flat schema {active, disconnected,
            # never_connected, pending, total} directly — no further unpacking needed.
            if isinstance(ag_summary, dict) and "active" in ag_summary:
                result["agents"] = {
                    "active": ag_summary.get("active", 0),
                    "disconnected": ag_summary.get("disconnected", 0),
                    "never_connected": ag_summary.get("never_connected", 0),
                    "total": ag_summary.get("total", 0),
                }
        except Exception as e:
            logger.warning("wazuh_stats_summary_agents_failed", error=str(e))
        try:
            critical = await self.get_critical_alerts(limit=1)
            result["critical_alerts"] = len(critical) if isinstance(critical, list) else 0
            result["critical_alerts_24h"] = len(critical) if isinstance(critical, list) else 0
            # Get actual count via a broader query
            broad = await self.get_critical_alerts(limit=500)
            result["critical_alerts"] = len(broad) if isinstance(broad, list) else 0
            result["critical_alerts_24h"] = len(broad) if isinstance(broad, list) else 0
        except Exception as e:
            logger.warning("wazuh_stats_summary_critical_failed", error=str(e))
        try:
            vulns = await self.get_vulnerabilities(limit=500)
            result["vulnerabilities_count"] = len(vulns) if isinstance(vulns, list) else 0
        except Exception as e:
            logger.warning("wazuh_stats_summary_vulns_failed", error=str(e))
        try:
            # Just use first row of summary
            ms = await self.get_mitre_summary()
            if ms:
                top = ms[0]
                result["top_tactic"] = {"tactic": top.get("tactic", ""), "technique": top.get("technique", ""), "count": top.get("count", 0)}
        except Exception as e:
            logger.warning("wazuh_stats_summary_mitre_failed", error=str(e))
        # Alerts 24h — use get_alerts with a 24h window
        try:
            from datetime import datetime, timezone, timedelta
            since = (datetime.now(timezone.utc) - timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%S")
            params = {"limit": 500, "q": f"timestamp>{since}"}
            resp = await self._api_request("GET", "/alerts", params=params)
            items = resp.get("data", {}).get("affected_items", [])
            result["alerts_24h"] = len(items)
            result["total_alerts_24h"] = len(items)
        except Exception as e:
            logger.warning("wazuh_stats_summary_alerts_24h_failed", error=str(e))
        return result


    async def get_syscheck_last_scan(self, agent_id: str) -> dict | None:
        """
        [Wazuh API] Get the timestamp of the last syscheck (FIM) scan for an agent.
        Endpoint: GET /syscheck/{agent_id}/last_scan
        Returns: {"start": "ISO8601", "end": "ISO8601"} or None on failure.
        """
        try:
            data = await self._api_request("GET", f"/syscheck/{agent_id}/last_scan")
            items = data.get("data", {}).get("affected_items", [])
            if items:
                return {"start": items[0].get("start", ""), "end": items[0].get("end", "")}
            return None
        except Exception as e:
            logger.warning("wazuh_syscheck_last_scan_failed", agent_id=agent_id, error=str(e))
            return None

    async def get_rootcheck_last_scan(self, agent_id: str) -> dict | None:
        """
        [Wazuh API] Get the timestamp of the last rootcheck scan for an agent.
        Endpoint: GET /rootcheck/{agent_id}/last_scan
        Returns: {"start": "ISO8601", "end": "ISO8601"} or None on failure.
        """
        try:
            data = await self._api_request("GET", f"/rootcheck/{agent_id}/last_scan")
            items = data.get("data", {}).get("affected_items", [])
            if items:
                return {"start": items[0].get("start", ""), "end": items[0].get("end", "")}
            return None
        except Exception as e:
            logger.warning("wazuh_rootcheck_last_scan_failed", agent_id=agent_id, error=str(e))
            return None

    async def get_agent_ports(self, agent_id: str, limit: int = 100) -> list[dict]:
        """
        [Wazuh API] Get open ports (network listeners) for an agent.
        Endpoint: GET /syscollector/{agent_id}/ports
        Returns: [{local_port, local_ip, protocol, state, process}]
        """
        try:
            snapshot = await self.get_agent_ports_snapshot(agent_id)
            return snapshot["ports"][:limit]
        except Exception as e:
            logger.warning("wazuh_agent_ports_failed", agent_id=agent_id, error=str(e))
            return []

    async def get_agent_ports_snapshot(self, agent_id: str) -> dict:
        """Read listening sockets with scan time; raise on failure for diagnosis.

        Wazuh reports TCP state as ``listening`` (not ``listen``). A missing or
        failed scan must not be interpreted as an empty list of open ports.
        """
        page_size = 500
        out: list[dict] = []
        scanned_at = ""
        total = 0
        expected = None
        received = 0
        stamps = set()
        incomplete = False
        previous = None
        for offset in range(0, 5000, page_size):
            data = await self._api_request(
                "GET", f"/syscollector/{agent_id}/ports",
                params={"limit": page_size, "offset": offset},
            )
            body = data.get("data", {})
            items = body.get("affected_items")
            if (data.get("error") or body.get("total_failed_items") or body.get("failed_items")
                    or not isinstance(items, list) or items == previous):
                raise RuntimeError("Respuesta de puertos incompleta")
            previous = items
            total = int(body.get("total_affected_items", -1))
            if expected is None:
                expected = total
            received += len(items)
            incomplete |= total != expected or len(items) > page_size
            for p in items:
                stamp = (p.get("scan") or {}).get("time") or p.get("scan_time") or ""
                stamps.add(stamp)
                scanned_at = max(scanned_at, stamp)
                local = p.get("local") or {}
                protocol = str(p.get("protocol") or "").lower()
                state = str(p.get("state") or "").lower()
                if not protocol or (protocol == "tcp" and not state):
                    incomplete = True
                # UDP listeners may have no state in the Syscollector response.
                if state not in ("listening", "listen") and not (protocol == "udp" and not state):
                    continue
                if not local.get("port") or not protocol or not local.get("ip"):
                    incomplete = True
                    continue
                process = p.get("process") or ""
                out.append({
                    "local_port": local.get("port"), "local_ip": local.get("ip", ""),
                    "protocol": protocol, "state": state or "listening",
                    "process": process.get("name", "") if isinstance(process, dict) else str(process),
                    "scan_time": stamp, "agent_id": agent_id,
                })
            if len(items) < page_size or (total and offset + len(items) >= total):
                break
        return {"ports": out, "scanned_at": scanned_at,
                "truncated": incomplete or received != expected or len(stamps) > 1}

    async def close(self) -> None:
        """Close the HTTP client."""
        if self._client and not self._client.is_closed:
            await self._client.aclose()
            logger.info("wazuh_client_closed")


def get_wazuh_service() -> WazuhService:
    """Get the Wazuh service singleton."""
    return WazuhService()
