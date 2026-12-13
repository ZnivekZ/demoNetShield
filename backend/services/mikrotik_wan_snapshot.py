"""Collect and search bounded historical WAN/DNS snapshots without router writes.

Each read is recorded, including failures and empty menus. Timestamps are the
local observation time; they do not claim when RouterOS changed state.
"""

from __future__ import annotations

import asyncio
import json
import time
from datetime import datetime, timedelta, timezone

import structlog
from sqlalchemy import Integer, delete, func, select
from sqlalchemy.exc import SQLAlchemyError

from config import get_settings
from database import async_session_factory
from models.mikrotik_wan_snapshot import MikroTikWanSnapshot
from services.mikrotik_log_collector import iso_utc, router_key, utc_now
from services.mikrotik_service import get_mikrotik_service
from services.mikrotik_wan_transitions import detect_wan_transitions

logger = structlog.get_logger(__name__)
MAX_STORED_ROWS = 50
MAX_TRANSITION_SCAN = 200
WAN_FIELDS = {
    "dhcp_clients": ("interface", "status", "address", "gateway", "dhcp_server", "expires_after",
                     "primary_dns", "secondary_dns", "disabled", "add_default_route", "use_peer_dns"),
    "pppoe_clients": ("name", "interface", "status", "running", "disabled", "add_default_route", "use_peer_dns"),
    "dns_settings": ("servers", "dynamic_servers", "doh_enabled", "verify_doh_cert", "allow_remote_requests"),
    "routes": ("dst_address", "gateway", "gateway_status", "active", "disabled", "distance", "routing_mark"),
}


def _safe_rows(resource: str, raw: object) -> tuple[list[dict], int]:
    if resource == "dns_settings":
        raw = [raw] if raw else []
    if not isinstance(raw, list) or any(not isinstance(row, dict) for row in raw):
        raise ValueError("RouterOS devolvió un estado WAN inválido")
    rows = []
    for row in raw[:MAX_STORED_ROWS]:
        rows.append({field: value[:2048] if isinstance(value, str) else value
                     for field in WAN_FIELDS[resource]
                     if field in row and ((value := row[field]) is None or
                                          isinstance(value, (str, int, float, bool)))})
    rows.sort(key=lambda row: json.dumps(row, ensure_ascii=False, sort_keys=True))
    return rows, len(raw)


def _snapshot_row(snapshot: MikroTikWanSnapshot) -> dict:
    return {"sampled_at": iso_utc(snapshot.sampled_at), "read_status": snapshot.status,
            "rows": json.loads(snapshot.rows_json), "total_rows": snapshot.total_rows,
            "truncated": snapshot.truncated, "gap_seconds": snapshot.gap_seconds}


class MikroTikWanCollector:
    def __init__(self, *, service=None, session_factory=None, settings=None):
        self.settings = settings or get_settings()
        self.service = service or get_mikrotik_service()
        self.session_factory = session_factory or async_session_factory
        self.router_key = router_key(self.settings)
        self._lock = asyncio.Lock()

    async def poll_once(self) -> dict:
        """Read each menu independently and persist a complete collection cycle."""
        async with self._lock:
            attempts = []
            for resource in WAN_FIELDS:
                try:
                    if resource == "routes":
                        raw = await self.service.get_routes(destination="0.0.0.0/0")
                    else:
                        raw = await getattr(self.service, f"get_{resource}")()
                    rows, total = _safe_rows(resource, raw)
                    status = "observed" if total else "empty"
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    logger.warning("mikrotik_wan_source_failed", resource=resource,
                                   error_type=type(exc).__name__)
                    rows, total, status = [], 0, "error"
                attempts.append((resource, utc_now(), status, rows, total))

            interval = self.settings.mikrotik_wan_snapshot_poll_seconds
            async with self.session_factory() as db:
                for resource, sampled_at, status, rows, total in attempts:
                    previous = await db.scalar(select(MikroTikWanSnapshot.sampled_at).where(
                        MikroTikWanSnapshot.router_key == self.router_key,
                        MikroTikWanSnapshot.resource == resource)
                        .order_by(MikroTikWanSnapshot.sampled_at.desc()).limit(1))
                    elapsed = (sampled_at - previous).total_seconds() if previous else 0
                    gap_seconds = round(elapsed) if elapsed > interval * 1.5 else 0
                    db.add(MikroTikWanSnapshot(
                        router_key=self.router_key, resource=resource, sampled_at=sampled_at,
                        status=status, rows_json=json.dumps(rows, ensure_ascii=False, separators=(",", ":")),
                        total_rows=total, truncated=total > MAX_STORED_ROWS, gap_seconds=gap_seconds))
                cutoff = utc_now() - timedelta(days=self.settings.mikrotik_wan_snapshot_retention_days)
                await db.execute(delete(MikroTikWanSnapshot).where(
                    MikroTikWanSnapshot.router_key == self.router_key, MikroTikWanSnapshot.sampled_at < cutoff))
                await db.commit()
            return {"router": self.router_key, "sampled": len(attempts),
                    "failed": sum(status == "error" for _, _, status, _, _ in attempts)}

    async def run(self) -> None:
        while True:
            started = time.monotonic()
            try:
                stats = await self.poll_once()
                logger.info("mikrotik_wan_poll_complete", **stats)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning("mikrotik_wan_poll_failed", router=self.router_key,
                               error_type=type(exc).__name__)
            await asyncio.sleep(max(1, self.settings.mikrotik_wan_snapshot_poll_seconds -
                                    (time.monotonic() - started)))


async def read_stored_wan_snapshots(start: datetime, end: datetime, anchor: datetime, *, limit: int,
                                    session_factory=None, settings=None) -> dict:
    """Query local snapshots only. ``start`` and ``end`` are naive UTC bounds."""
    settings = settings or get_settings()
    session_factory = session_factory or async_session_factory
    key = router_key(settings)
    interval = settings.mikrotik_wan_snapshot_poll_seconds
    retention = settings.mikrotik_wan_snapshot_retention_days
    enabled = settings.mikrotik_wan_snapshot_enabled
    within_retention = start >= anchor.astimezone(timezone.utc).replace(tzinfo=None) - timedelta(days=retention)
    results = []
    try:
        async with session_factory() as db:
            for resource in WAN_FIELDS:
                conditions = (MikroTikWanSnapshot.router_key == key, MikroTikWanSnapshot.resource == resource,
                              MikroTikWanSnapshot.sampled_at >= start, MikroTikWanSnapshot.sampled_at < end)
                aggregate = await db.execute(select(
                    func.count(), func.min(MikroTikWanSnapshot.sampled_at),
                    func.max(MikroTikWanSnapshot.sampled_at),
                    func.sum((MikroTikWanSnapshot.status == "error").cast(Integer)),
                    func.sum((MikroTikWanSnapshot.gap_seconds > 0).cast(Integer)),
                    func.sum(MikroTikWanSnapshot.truncated.cast(Integer)),
                ).where(*conditions))
                total, first, last, errors, gaps, clipped = aggregate.one()
                snapshots = (await db.scalars(select(MikroTikWanSnapshot).where(*conditions)
                                              .order_by(MikroTikWanSnapshot.sampled_at.desc())
                                              .limit(MAX_TRANSITION_SCAN))).all()
                snapshots.reverse()
                scan = [_snapshot_row(snapshot) for snapshot in snapshots]
                baseline = await db.scalar(select(MikroTikWanSnapshot).where(
                    MikroTikWanSnapshot.router_key == key, MikroTikWanSnapshot.resource == resource,
                    MikroTikWanSnapshot.sampled_at < start)
                    .order_by(MikroTikWanSnapshot.sampled_at.desc()).limit(1))
                if baseline and (start - baseline.sampled_at).total_seconds() <= interval * 1.5:
                    scan.insert(0, _snapshot_row(baseline))
                transitions, transition_total = detect_wan_transitions(resource, scan, start=start, limit=limit)
                rows = []
                previous_signature = None
                for snapshot in snapshots[-limit:]:
                    signature = (snapshot.status, snapshot.rows_json, snapshot.total_rows, snapshot.truncated)
                    rows.append({**_snapshot_row(snapshot),
                                 "changed": previous_signature is not None and signature != previous_signature})
                    previous_signature = signature
                boundary_gap = bool(total and ((first - start).total_seconds() > interval * 1.5 or
                                               (end - last).total_seconds() > interval * 1.5))
                scan_limited = total > MAX_TRANSITION_SCAN
                incomplete = (not enabled or not within_retention or bool(errors) or bool(gaps) or
                              bool(clipped) or total > limit or boundary_gap or scan_limited or
                              transition_total > limit)
                status = ("not_checked" if not total else "error" if errors == total else
                          "partial" if incomplete else "observed")
                scope = ("Muestras locales tomadas por NetShield; hora de observación, no hora exacta del cambio. "
                         "Cada registro representa una lectura del menú, incluso si estaba vacío o falló. "
                         "El indicador de cambio compara únicamente muestras consecutivas mostradas. "
                         f"Se identificaron {transition_total} transiciones en las muestras analizadas.")
                if not enabled:
                    scope += " El recolector está desactivado."
                if not within_retention:
                    scope += " El inicio solicitado precede la retención configurada."
                if boundary_gap:
                    scope += " Faltan muestras cerca de un extremo del intervalo."
                if gaps:
                    scope += f" Hay {gaps} intervalos de recolección prolongados."
                if errors:
                    scope += f" Fallaron {errors} lecturas."
                if clipped or total > limit:
                    scope += " La muestra mostrada es incompleta."
                if scan_limited:
                    scope += f" El análisis de cambios revisó solo las últimas {MAX_TRANSITION_SCAN} muestras de la ventana."
                if transition_total > limit:
                    scope += " Se muestran solo los cambios más recientes."
                results.append({"resource": resource, "status": status, "scope": scope,
                                "total_documents": total, "truncated": total > limit or bool(clipped),
                                "coverage": {"collector_enabled": enabled, "poll_seconds": interval,
                                             "retention_days": retention, "within_retention": within_retention,
                                             "first_sample_at": iso_utc(first), "last_sample_at": iso_utc(last),
                                             "failed_reads": errors or 0, "gaps_in_window": gaps or 0,
                                             "boundary_gap": boundary_gap,
                                             "transition_scan_truncated": scan_limited,
                                             "transition_scan_limit": MAX_TRANSITION_SCAN,
                                             "transitions_found": transition_total,
                                             "transitions_shown": len(transitions)},
                                "rows": rows, "transitions": transitions})
    except (SQLAlchemyError, OSError, ValueError, TypeError) as exc:
        raise ValueError("Las muestras locales WAN/DNS no están disponibles") from exc
    return {"source": "MikroTik · muestras WAN/DNS", "window": {"sampled_at": {"gte": iso_utc(start),
                                                                               "lt": iso_utc(end)}},
            "sources": results}
