"""Bounded, sanitized snapshots of RouterOS WAN and DNS state."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import Boolean, DateTime, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from database import Base


class MikroTikWanSnapshot(Base):
    __tablename__ = "mikrotik_wan_snapshots"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    router_key: Mapped[str] = mapped_column(String(255), nullable=False)
    resource: Mapped[str] = mapped_column(String(40), nullable=False)
    sampled_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    rows_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    total_rows: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    truncated: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    gap_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    __table_args__ = (
        Index("ix_mikrotik_wan_router_resource_time", "router_key", "resource", "sampled_at"),
    )
