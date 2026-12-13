"""Poll RouterOS' current log buffer and retain new entries in local SQLite.

The collector detects discontinuities but cannot recover records that already
fell out of RouterOS' buffer. Remote logging is required for stronger delivery
guarantees. The application runs one collector task in its single backend
process; deployments with several backend workers need a shared worker lease.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

import structlog
from sqlalchemy import delete, func, or_, select

from config import get_settings
from database import async_session_factory
from models.mikrotik_log import MikroTikLogCollectorState, MikroTikLogEvent, MikroTikLogExportState, MikroTikLogGap
from services.mikrotik_service import get_mikrotik_service
from services.mikrotik_wazuh import wazuh_json_preview

logger = structlog.get_logger(__name__)


def utc_now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def iso_utc(value: datetime | None) -> str | None:
    return value.isoformat() + "Z" if value else None


def router_key(settings) -> str:
    return f"{settings.mikrotik_host}:{settings.mikrotik_port}"


def parse_event_time(value: str, zone: ZoneInfo) -> datetime | None:
    """Parse dated RouterOS times; never invent a date for time-only entries."""
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        parsed = None
        for fmt in ("%b/%d/%Y %H:%M:%S", "%b/%d/%Y %H:%M:%S.%f"):
            try:
                parsed = datetime.strptime(value, fmt)
                break
            except ValueError:
                continue
    if parsed is None:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=zone)
    return parsed.astimezone(timezone.utc).replace(tzinfo=None)


def encode_log(log: dict) -> tuple[str, str]:
    raw = json.dumps(log, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest(), raw


def snapshot_overlap(previous: list[str], current: list[str]) -> int:
    """Length of the longest suffix of previous matching a prefix of current."""
    if not previous or not current:
        return 0
    sequence: list[str | None] = current + [None] + previous
    prefix = [0] * len(sequence)
    for i in range(1, len(sequence)):
        j = prefix[i - 1]
        while j and sequence[i] != sequence[j]:
            j = prefix[j - 1]
        if sequence[i] == sequence[j]:
            j += 1
        prefix[i] = j
    return prefix[-1]


class MikroTikLogCollector:
    def __init__(self, *, service=None, session_factory=None, settings=None):
        self.settings = settings or get_settings()
        self.service = service or get_mikrotik_service()
        self.session_factory = session_factory or async_session_factory
        self.router_key = router_key(self.settings)
        self.zone = ZoneInfo(self.settings.mikrotik_log_timezone)
        self._lock = asyncio.Lock()

    async def poll_once(self) -> dict:
        """Import a snapshot atomically, preserving the cursor across restarts."""
        async with self._lock:
            polled_at = utc_now()
            try:
                logs = await self.service.get_log_snapshot()
            except Exception as exc:
                await self._record_error(polled_at, type(exc).__name__)
                raise
            if not isinstance(logs, list) or any(not isinstance(log, dict) for log in logs):
                await self._record_error(polled_at, "InvalidSnapshot")
                raise ValueError("RouterOS devolvió un búfer de logs inválido")

            encoded = [encode_log(log) for log in logs]
            fingerprints = [fingerprint for fingerprint, _ in encoded]
            async with self.session_factory() as db:
                state = await db.get(MikroTikLogCollectorState, self.router_key)
                if state is None:
                    state = MikroTikLogCollectorState(router_key=self.router_key, snapshot_json="[]", last_sequence=0,
                                                     gap_count=0, last_poll_count=0, last_new_count=0)
                    db.add(state)
                previous = json.loads(state.snapshot_json)
                overlap = snapshot_overlap(previous, fingerprints)
                gap = bool(previous) and overlap == 0
                if gap:
                    db.add(MikroTikLogGap(router_key=self.router_key, detected_at=polled_at,
                                         previous_success_at=state.last_success_at,
                                         previous_count=len(previous), current_count=len(logs),
                                         reason="No se encontró solapamiento entre lecturas del búfer"))
                    state.gap_count += 1
                    state.last_gap_at = polled_at
                new_logs = logs[overlap:]
                for log, (fingerprint, raw) in zip(new_logs, encoded[overlap:]):
                    state.last_sequence += 1
                    raw_time = str(log.get("time") or "")
                    db.add(MikroTikLogEvent(
                        router_key=self.router_key, sequence=state.last_sequence,
                        router_log_id=str(log.get(".id") or ""), fingerprint=fingerprint,
                        raw_time=raw_time, occurred_at=parse_event_time(raw_time, self.zone),
                        received_at=polled_at, topics=str(log.get("topics") or ""),
                        message=str(log.get("message") or ""), raw_json=raw,
                    ))
                state.snapshot_json = json.dumps(fingerprints, separators=(",", ":"))
                state.last_attempt_at = polled_at
                state.last_success_at = polled_at
                state.last_error = None
                state.last_poll_count = len(logs)
                state.last_new_count = len(new_logs)
                cutoff = polled_at - timedelta(days=self.settings.mikrotik_log_retention_days)
                await db.execute(delete(MikroTikLogEvent).where(
                    MikroTikLogEvent.router_key == self.router_key, MikroTikLogEvent.received_at < cutoff))
                await db.execute(delete(MikroTikLogGap).where(
                    MikroTikLogGap.router_key == self.router_key, MikroTikLogGap.detected_at < cutoff))
                await db.commit()
            return {"router": self.router_key, "observed": len(logs), "new": len(new_logs),
                    "gap": gap, "polled_at": iso_utc(polled_at)}

    async def _record_error(self, at: datetime, error_type: str) -> None:
        async with self.session_factory() as db:
            state = await db.get(MikroTikLogCollectorState, self.router_key)
            if state is None:
                state = MikroTikLogCollectorState(router_key=self.router_key, snapshot_json="[]", last_sequence=0,
                                                 gap_count=0, last_poll_count=0, last_new_count=0)
                db.add(state)
            state.last_attempt_at = at
            state.last_error = f"No se pudo consultar el router ({error_type})"
            await db.commit()

    async def run(self) -> None:
        while True:
            try:
                stats = await self.poll_once()
                logger.info("mikrotik_log_poll_complete", **stats)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning("mikrotik_log_poll_failed", router=self.router_key, error_type=type(exc).__name__)
            await asyncio.sleep(self.settings.mikrotik_log_poll_seconds)


async def stored_log_view(db, *, settings, limit: int, before_sequence: int | None = None,
                          topic: str | None = None, search: str | None = None) -> dict:
    """Return the latest persisted events and visible continuity state."""
    key = router_key(settings)
    state = await db.get(MikroTikLogCollectorState, key)
    export_state = await db.get(MikroTikLogExportState, key)
    constraints = [MikroTikLogEvent.router_key == key]
    if topic:
        constraints.append(func.lower(MikroTikLogEvent.topics).contains(topic.lower(), autoescape=True))
    if search:
        term = search.lower()
        constraints.append(or_(func.lower(MikroTikLogEvent.message).contains(term, autoescape=True),
                               func.lower(MikroTikLogEvent.topics).contains(term, autoescape=True)))
    matched = await db.scalar(select(func.count()).select_from(MikroTikLogEvent).where(*constraints))
    page_constraints = [*constraints]
    if before_sequence is not None:
        page_constraints.append(MikroTikLogEvent.sequence < before_sequence)
    result = await db.execute(select(MikroTikLogEvent).where(*page_constraints)
                              .order_by(MikroTikLogEvent.sequence.desc()).limit(limit + 1))
    items = result.scalars().all()
    has_more = len(items) > limit
    items = items[:limit]

    now = utc_now()
    hour_start = (now - timedelta(days=1)).replace(minute=0, second=0, microsecond=0)
    bucket = (func.strftime("%Y-%m-%dT%H:00:00", MikroTikLogEvent.received_at)
              if db.bind.dialect.name == "sqlite" else func.date_trunc("hour", MikroTikLogEvent.received_at))
    rates = await db.execute(select(bucket, func.count()).where(
        MikroTikLogEvent.router_key == key, MikroTikLogEvent.received_at >= hour_start)
        .group_by(bucket).order_by(bucket))
    counts = {str(period).replace(" ", "T")[:13]: count for period, count in rates}
    hourly = [{"hour": iso_utc(hour_start + timedelta(hours=i)),
               "count": counts.get((hour_start + timedelta(hours=i)).strftime("%Y-%m-%dT%H"), 0)}
              for i in range(25)]
    total = await db.scalar(select(func.count()).select_from(MikroTikLogEvent).where(
        MikroTikLogEvent.router_key == key))
    last_hour = await db.scalar(select(func.count()).select_from(MikroTikLogEvent).where(
        MikroTikLogEvent.router_key == key, MikroTikLogEvent.received_at >= now - timedelta(hours=1)))
    last_day = await db.scalar(select(func.count()).select_from(MikroTikLogEvent).where(
        MikroTikLogEvent.router_key == key, MikroTikLogEvent.received_at >= now - timedelta(days=1)))
    gaps = await db.execute(select(MikroTikLogGap).where(MikroTikLogGap.router_key == key)
                            .order_by(MikroTikLogGap.detected_at.desc()).limit(5))
    return {
        "router": key,
        "enabled": settings.mikrotik_log_collector_enabled,
        "poll_seconds": settings.mikrotik_log_poll_seconds,
        "retention_days": settings.mikrotik_log_retention_days,
        "export": {
            "enabled": getattr(settings, "mikrotik_log_wazuh_export_enabled", False),
            "target_path": getattr(settings, "mikrotik_log_wazuh_export_path", "") if getattr(settings, "mikrotik_log_wazuh_export_enabled", False) else None,
            "last_success_at": iso_utc(export_state.last_success_at) if export_state else None,
            "last_error": export_state.last_error if export_state else None,
            "last_sequence": export_state.last_sequence if export_state else 0,
            "last_written_count": export_state.last_written_count if export_state else 0,
            "gap_count": export_state.gap_count if export_state else 0,
        },
        "total_events": total or 0,
        "matched_events": matched or 0,
        "last_hour_events": last_hour or 0,
        "last_day_events": last_day or 0,
        "hourly": hourly,
        "has_more": has_more,
        "next_before_sequence": items[-1].sequence if has_more and items else None,
        "state": None if state is None else {
            "last_attempt_at": iso_utc(state.last_attempt_at),
            "last_success_at": iso_utc(state.last_success_at),
            "last_error": state.last_error,
            "last_poll_count": state.last_poll_count,
            "last_new_count": state.last_new_count,
            "gap_count": state.gap_count,
            "last_gap_at": iso_utc(state.last_gap_at),
        },
        "events": [{
            "id": event.id, "sequence": event.sequence,
            "router_log_id": event.router_log_id, "raw_time": event.raw_time,
            "occurred_at": iso_utc(event.occurred_at), "received_at": iso_utc(event.received_at),
            "topics": event.topics, "message": event.message, "raw": json.loads(event.raw_json),
            "wazuh_preview": wazuh_json_preview(event),
        } for event in items],
        "recent_gaps": [{
            "detected_at": iso_utc(gap.detected_at), "previous_success_at": iso_utc(gap.previous_success_at),
            "previous_count": gap.previous_count, "current_count": gap.current_count,
            "reason": gap.reason,
        } for gap in gaps.scalars()],
    }
