"""Persistent, on-demand agent diagnosis and Groq usage accounting."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import Column, DateTime, Integer, String, Text

from database import Base


def utc_now() -> datetime:
    # SQLite stores naive datetimes; all diagnosis timestamps use UTC.
    return datetime.now(timezone.utc).replace(tzinfo=None)


class AiDiagnosisRun(Base):
    __tablename__ = "ai_diagnosis_runs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    status = Column(String(20), nullable=False, default="running", index=True)
    started_at = Column(DateTime, nullable=False, default=utc_now)
    finished_at = Column(DateTime, nullable=True)
    total_agents = Column(Integer, nullable=False, default=0)
    processed_agents = Column(Integer, nullable=False, default=0)
    snapshot_json = Column(Text, nullable=False, default="{}")
    reports_json = Column(Text, nullable=False, default="[]")
    error = Column(Text, nullable=True)


class GroqUsage(Base):
    __tablename__ = "groq_usage"

    id = Column(Integer, primary_key=True, autoincrement=True)
    created_at = Column(DateTime, nullable=False, default=utc_now, index=True)
    model = Column(String(80), nullable=False, index=True)
    feature = Column(String(30), nullable=False)
    input_tokens = Column(Integer, nullable=False, default=0)
    output_tokens = Column(Integer, nullable=False, default=0)
    total_tokens = Column(Integer, nullable=False, default=0)


class GroqQuotaSnapshot(Base):
    __tablename__ = "groq_quota_snapshots"

    id = Column(Integer, primary_key=True, autoincrement=True)
    observed_at = Column(DateTime, nullable=False, default=utc_now, index=True)
    model = Column(String(80), nullable=False, index=True)
    limit_tpm = Column(Integer, nullable=True)
    remaining_tpm = Column(Integer, nullable=True)
    reset_tpm = Column(String(40), nullable=True)
    limit_rpd = Column(Integer, nullable=True)
    remaining_rpd = Column(Integer, nullable=True)
    reset_rpd = Column(String(40), nullable=True)


class GroqAudioUsage(Base):
    __tablename__ = "groq_audio_usage"

    id = Column(Integer, primary_key=True, autoincrement=True)
    created_at = Column(DateTime, nullable=False, default=utc_now, index=True)
    model = Column(String(80), nullable=False)
    bytes_sent = Column(Integer, nullable=False)


class MitreReportRun(Base):
    __tablename__ = "mitre_report_runs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    status = Column(String(20), nullable=False, default="running", index=True)
    period_hours = Column(Integer, nullable=False)
    started_at = Column(DateTime, nullable=False, default=utc_now)
    finished_at = Column(DateTime, nullable=True)
    report_json = Column(Text, nullable=False, default="{}")
    ai_json = Column(Text, nullable=True)
    ai_model = Column(String(80), nullable=True)
    tokens_used = Column(Integer, nullable=True)
    ai_error = Column(Text, nullable=True)
    error = Column(Text, nullable=True)
