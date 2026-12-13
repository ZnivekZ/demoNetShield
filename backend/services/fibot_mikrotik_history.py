"""Bounded, read-only searches over MikroTik logs retained by NetShield."""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timedelta, timezone
from typing import Literal

from pydantic import Field, field_validator, model_validator
from sqlalchemy import func, or_, select
from sqlalchemy.exc import SQLAlchemyError

from config import get_settings
from database import async_session_factory
from models.mikrotik_log import MikroTikLogCollectorState, MikroTikLogEvent, MikroTikLogGap
from services.fibot_queries import ART, Arguments
from services.mikrotik_log_collector import iso_utc, router_key
from services.mikrotik_wazuh import explicit_source_ip


MAX_IP_CANDIDATES = 5000
_ADDRESS_CANDIDATE = re.compile(r"\[[0-9a-fA-F:]+\]|[0-9a-fA-F:.]+")


class MikroTikLogSearch(Arguments):
    period: Literal["5m", "15m", "1h", "24h", "7d", "hoy", "ayer"] | None = Field(
        None, description="Sin período ni fechas usa las últimas 24 h. 'hoy' y 'ayer' usan Buenos Aires.")
    start: datetime | None = Field(None, description="Inicio inclusivo con zona horaria para un intervalo explícito.")
    end: datetime | None = Field(None, description="Fin exclusivo con zona horaria para un intervalo explícito.")
    topic: str | None = Field(None, pattern=r"^[a-z][a-z0-9_-]{0,39}$",
                              description="Un topic exacto de RouterOS, por ejemplo warning o interface.")
    ip: str | None = Field(None, description="IP exacta que aparece en el mensaje, IPv4 o IPv6.")
    limit: int = Field(20, ge=1, le=50)

    @field_validator("topic", mode="before")
    @classmethod
    def normalize_topic(cls, value):
        return value.strip().lower() if isinstance(value, str) else value

    @field_validator("ip")
    @classmethod
    def valid_ip(cls, value):
        return str(ipaddress.ip_address(value)) if value is not None else None

    @model_validator(mode="after")
    def valid_interval(self):
        if (self.start is None) != (self.end is None):
            raise ValueError("El intervalo requiere inicio y fin")
        if self.start is not None:
            if self.period is not None:
                raise ValueError("Usá un período o fechas explícitas, no ambos")
            if self.start.tzinfo is None or self.end.tzinfo is None:
                raise ValueError("Inicio y fin requieren zona horaria")
        return self


def time_bounds(q: MikroTikLogSearch, anchor: datetime) -> tuple[datetime, datetime]:
    if anchor.tzinfo is None:
        raise ValueError("La hora de referencia requiere zona horaria")
    local = anchor.astimezone(ART)
    midnight = local.replace(hour=0, minute=0, second=0, microsecond=0)
    if q.start is not None:
        start, end = q.start, q.end
    elif q.period == "ayer":
        start, end = midnight - timedelta(days=1), midnight
    elif q.period == "hoy":
        start, end = midnight, local
    else:
        duration = {"5m": timedelta(minutes=5), "15m": timedelta(minutes=15),
                    "1h": timedelta(hours=1), "7d": timedelta(days=7)}.get(q.period, timedelta(days=1))
        start, end = local - duration, local
    if not timedelta(0) < end - start <= timedelta(days=90):
        raise ValueError("Usá un intervalo mayor a cero y de hasta 90 días")
    return (start.astimezone(timezone.utc).replace(tzinfo=None),
            end.astimezone(timezone.utc).replace(tzinfo=None))


def message_mentions_ip(message: str, address: str) -> bool:
    """Check validated address tokens; avoid matching 192.0.2.1 inside 192.0.2.10."""
    wanted = ipaddress.ip_address(address)
    for match in _ADDRESS_CANDIDATE.finditer(message):
        candidate = match.group().strip("[]")
        if candidate.count(".") == 3 and ":" in candidate:
            candidate = candidate.split(":", 1)[0]
        try:
            if ipaddress.ip_address(candidate) == wanted:
                return True
        except ValueError:
            continue
    return False


def _event_row(event: MikroTikLogEvent) -> dict:
    row = {
        "sequence": event.sequence,
        "event_at": iso_utc(event.occurred_at or event.received_at),
        "time_basis": "router" if event.occurred_at else "received_at",
        "received_at": iso_utc(event.received_at),
        "topics": event.topics,
        "message": event.message,
    }
    srcip = explicit_source_ip(event.message)
    if srcip:
        row["srcip"] = srcip
    return row


async def read_stored_mikrotik_logs(q: MikroTikLogSearch, anchor: datetime, *,
                                    session_factory=None, settings=None) -> dict:
    """Search the local store only; never contact RouterOS or Wazuh."""
    settings = settings or get_settings()
    session_factory = session_factory or async_session_factory
    start, end = time_bounds(q, anchor)
    key = router_key(settings)
    event_at = func.coalesce(MikroTikLogEvent.occurred_at, MikroTikLogEvent.received_at)
    conditions = [MikroTikLogEvent.router_key == key, event_at >= start, event_at < end]
    if q.topic:
        topics = func.lower(MikroTikLogEvent.topics)
        conditions.append(or_(topics == q.topic, topics.startswith(q.topic + ",", autoescape=True),
                              topics.endswith("," + q.topic, autoescape=True),
                              topics.contains("," + q.topic + ",", autoescape=True)))
    if q.ip and ipaddress.ip_address(q.ip).version == 4:
        conditions.append(MikroTikLogEvent.message.contains(q.ip, autoescape=True))

    try:
        async with session_factory() as db:
            state = await db.get(MikroTikLogCollectorState, key)
            ordering = (event_at.desc(), MikroTikLogEvent.sequence.desc())
            if q.ip:
                candidates = (await db.scalars(select(MikroTikLogEvent).where(*conditions)
                                               .order_by(*ordering).limit(MAX_IP_CANDIDATES + 1))).all()
                scan_limited = len(candidates) > MAX_IP_CANDIDATES
                matches = [event for event in candidates[:MAX_IP_CANDIDATES]
                           if message_mentions_ip(event.message, q.ip)]
                total = len(matches)
                rows = matches[:q.limit]
            else:
                scan_limited = False
                total = await db.scalar(select(func.count()).select_from(MikroTikLogEvent).where(*conditions)) or 0
                rows = (await db.scalars(select(MikroTikLogEvent).where(*conditions)
                                         .order_by(*ordering).limit(q.limit))).all()
            gaps = await db.scalar(select(func.count()).select_from(MikroTikLogGap).where(
                MikroTikLogGap.router_key == key, MikroTikLogGap.detected_at >= start,
                MikroTikLogGap.detected_at < end)) or 0
    except (SQLAlchemyError, OSError) as exc:
        raise ValueError("El histórico local de MikroTik no está disponible") from exc

    scope = ("Histórico local de MikroTik. Ventana por hora del router cuando trae fecha completa; "
             "en los demás eventos, por hora de recepción. El búfer del router puede perder eventos "
             "antes de la lectura; cero coincidencias no prueba ausencia de actividad.")
    if not state or not state.last_success_at:
        scope += " No consta ninguna lectura correcta del recolector."
    else:
        scope += f" Última lectura correcta: {iso_utc(state.last_success_at)}."
        if state.last_success_at < end - timedelta(seconds=max(60, 3 * getattr(settings, "mikrotik_log_poll_seconds", 30))):
            scope += " La última lectura es anterior al fin del intervalo consultado."
    if not settings.mikrotik_log_collector_enabled:
        scope += " El recolector está desactivado; el historial puede estar desactualizado."
    within_retention = start >= anchor.astimezone(timezone.utc).replace(tzinfo=None) - timedelta(
        days=settings.mikrotik_log_retention_days)
    if not within_retention:
        scope += " El inicio solicitado es anterior a la retención configurada."
    if gaps:
        scope += f" Se detectaron {gaps} huecos de recolección en este intervalo."
    if scan_limited:
        scope += f" La búsqueda por IP revisó como máximo {MAX_IP_CANDIDATES} candidatos; el total es un mínimo."
    data = {
        "source": "MikroTik · histórico local", "resource": "stored_logs", "group": "documents",
        "window": {"event_at": {"gte": iso_utc(start), "lt": iso_utc(end)}},
        "filters": {k: v for k, v in (("topic", q.topic), ("ip", q.ip)) if v is not None},
        "scope": scope, "total_documents": total, "truncated": scan_limited or total > q.limit,
        "coverage": {"collector_enabled": settings.mikrotik_log_collector_enabled,
                     "last_success_at": iso_utc(state.last_success_at) if state else None,
                     "gaps_in_window": gaps, "retention_days": settings.mikrotik_log_retention_days,
                     "within_retention": within_retention, "count_is_exact": not scan_limited},
        "rows": [_event_row(event) for event in rows],
    }
    if scan_limited:
        data["error_parcial"] = "Búsqueda de IP limitada a 5000 eventos candidatos; el total puede ser mayor"
    return data
