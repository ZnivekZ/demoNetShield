"""Paginated Syscollector snapshots. Only complete, recent scans can be reused."""

from __future__ import annotations

import asyncio
from collections import OrderedDict
from datetime import datetime, timezone
from time import monotonic
from typing import Any, Awaitable, Callable

import structlog

logger = structlog.get_logger(__name__)


def scan_time(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed.astimezone(timezone.utc) if parsed.tzinfo else None
    except (ValueError, AttributeError):
        return None


class PackageInventory:
    PAGE_SIZE = 500
    MAX_ROWS = 50000
    MAX_CACHED_AGENTS = 24

    def __init__(self, request: Callable[..., Awaitable[dict]], interval_seconds: int):
        self._request = request
        self._max_age = 2 * interval_seconds
        self._slots = asyncio.Semaphore(4)
        self._locks = [asyncio.Lock() for _ in range(32)]
        self._cache: OrderedDict[str, tuple[float, dict]] = OrderedDict()

    async def get(self, agent_id: str, *, refresh: bool = False) -> dict:
        # Fixed stripes also bound memory when many different agents are queried.
        async with self._locks[hash(agent_id) % len(self._locks)]:
            cached = self._cache.get(agent_id)
            if not refresh and cached and monotonic() < cached[0]:
                self._cache.move_to_end(agent_id)
                return cached[1]
            self._cache.pop(agent_id, None)
            async with self._slots:
                result = await self._read(agent_id)
            if result["packages_status"] == "current":
                remaining = self._max_age - result["packages_age_seconds"]
                self._cache[agent_id] = (monotonic() + min(60, remaining), result)
                if len(self._cache) > self.MAX_CACHED_AGENTS:
                    self._cache.popitem(last=False)
            return result

    async def _read(self, agent_id: str) -> dict:
        packages: list[dict[str, Any]] = []
        expected = None
        times: set[datetime | None] = set()
        error = None
        previous_page = None
        deadline = monotonic() + 20
        try:
            while expected is None or len(packages) < expected:
                limit = min(self.PAGE_SIZE, self.MAX_ROWS - len(packages))
                if not limit:
                    error = "Se alcanzó el límite de paquetes por consulta."
                    break
                response = await asyncio.wait_for(
                    self._request("GET", f"/syscollector/{agent_id}/packages",
                                  params={"limit": limit, "offset": len(packages), "sort": "name,version"}),
                    timeout=deadline - monotonic(),
                )
                data = response.get("data") or {}
                items = data.get("affected_items")
                if (response.get("error") or data.get("failed_items") or data.get("total_failed_items")
                        or not isinstance(items, list) or data.get("total_affected_items") is None):
                    error = "Syscollector no devolvió una página válida con su total."
                    break
                total = int(data["total_affected_items"])
                if expected is None:
                    expected = total
                if total != expected or len(packages) + len(items) > expected or len(items) > limit:
                    error = "El inventario cambió durante la consulta."
                    break
                if (not items and len(packages) < expected) or items == previous_page:
                    error = "Syscollector interrumpió o repitió la paginación."
                    break
                previous_page = items
                for item in items:
                    if not isinstance(item, dict) or not item.get("name"):
                        raise ValueError("Invalid package record")
                    stamp = (item.get("scan") or {}).get("time") or item.get("scan_time")
                    times.add(scan_time(stamp))
                    packages.append({key: item.get(key) or "" for key in (
                        "name", "version", "vendor", "architecture", "format", "location",
                    )})
        except Exception as exc:
            logger.warning("wazuh_package_page_failed", agent_id=agent_id, offset=len(packages), error=str(exc))
            error = "No se pudo completar la consulta de paquetes a Syscollector."

        now = datetime.now(timezone.utc)
        scanned = min((t for t in times if t), default=None)
        age = (now - scanned).total_seconds() if scanned else None
        if error:
            status = "partial" if packages else "unavailable"
        elif len(times) > 1:
            status, error = "partial", "Los paquetes no pertenecen a un único escaneo verificable."
        elif age is None or age < 0:
            status, error = "unknown", "No se pudo verificar la fecha del escaneo."
        else:
            status = "current" if age <= self._max_age else "stale"
        return {
            "packages": packages, "packages_count": len(packages) if status != "unavailable" else None,
            "packages_received": len(packages), "packages_expected": expected,
            "packages_checked_at": now.isoformat(), "packages_scanned_at": scanned.isoformat() if scanned else None,
            "packages_age_seconds": age, "packages_max_age_seconds": self._max_age,
            "packages_status": status, "packages_error": error,
        }
