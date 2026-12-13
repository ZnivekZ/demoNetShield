"""Locally collected RouterOS logs and collector continuity state.

All timestamps in these tables are UTC without a timezone suffix, matching the
existing SQLite models. ``received_at`` is always known; ``occurred_at`` is
nullable when RouterOS only supplies a clock time without a date.
"""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import DateTime, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from database import Base


class MikroTikLogEvent(Base):
    __tablename__ = "mikrotik_log_events"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    router_key: Mapped[str] = mapped_column(String(255), nullable=False)
    sequence: Mapped[int] = mapped_column(Integer, nullable=False)
    router_log_id: Mapped[str] = mapped_column(String(80), nullable=False, default="")
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    raw_time: Mapped[str] = mapped_column(String(80), nullable=False, default="")
    occurred_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    received_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    topics: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    message: Mapped[str] = mapped_column(Text, nullable=False, default="")
    raw_json: Mapped[str] = mapped_column(Text, nullable=False)

    __table_args__ = (
        UniqueConstraint("router_key", "sequence", name="uq_mikrotik_log_router_sequence"),
        Index("ix_mikrotik_log_router_received", "router_key", "received_at"),
        Index("ix_mikrotik_log_router_occurred", "router_key", "occurred_at"),
    )


class MikroTikLogCollectorState(Base):
    __tablename__ = "mikrotik_log_collector_state"

    router_key: Mapped[str] = mapped_column(String(255), primary_key=True)
    snapshot_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    last_sequence: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_attempt_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_error: Mapped[str | None] = mapped_column(String(255), nullable=True)
    last_poll_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_new_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    gap_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_gap_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class MikroTikLogGap(Base):
    __tablename__ = "mikrotik_log_gaps"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    router_key: Mapped[str] = mapped_column(String(255), nullable=False)
    detected_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    previous_success_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    previous_count: Mapped[int] = mapped_column(Integer, nullable=False)
    current_count: Mapped[int] = mapped_column(Integer, nullable=False)
    reason: Mapped[str] = mapped_column(String(120), nullable=False)

    __table_args__ = (Index("ix_mikrotik_log_gap_router_detected", "router_key", "detected_at"),)


class MikroTikLogExportState(Base):
    """Durable cursor for the optional JSONL handoff to the local Wazuh agent."""

    __tablename__ = "mikrotik_log_export_state"

    router_key: Mapped[str] = mapped_column(String(255), primary_key=True)
    target_path: Mapped[str] = mapped_column(String(1024), nullable=False)
    last_sequence: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_attempt_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_error: Mapped[str | None] = mapped_column(String(255), nullable=True)
    last_written_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    gap_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_gap_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
