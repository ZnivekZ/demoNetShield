"""Persistent, on-demand agent diagnosis and Groq usage accounting."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import JSON, Column, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint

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
    target_agent_id = Column(String(32), nullable=True)
    total_agents = Column(Integer, nullable=False, default=0)
    processed_agents = Column(Integer, nullable=False, default=0)
    snapshot_json = Column(Text, nullable=False, default="{}")
    reports_json = Column(Text, nullable=False, default="[]")
    error = Column(Text, nullable=True)


class SecurityFinding(Base):
    __tablename__ = "security_findings"
    __table_args__ = (UniqueConstraint("agent_id", "kind", "component"),)

    id = Column(Integer, primary_key=True)
    agent_id = Column(String(32), nullable=False, index=True)
    kind = Column(String(32), nullable=False)
    component = Column(Text, nullable=False)
    first_seen = Column(DateTime, nullable=False)
    last_seen = Column(DateTime, nullable=False)
    last_run_id = Column(Integer, ForeignKey("ai_diagnosis_runs.id"), nullable=False)
    priority = Column(String(16), nullable=False)
    follow_up = Column(String(24), nullable=False, default="pending")
    intervention_at = Column(DateTime)
    observation = Column(String(24), nullable=False, default="observed")
    reappearances = Column(Integer, nullable=False, default=0)


class FindingEvent(Base):
    """Immutable evidence per run. Manual updates have no run_id."""
    __tablename__ = "security_finding_events"
    __table_args__ = (UniqueConstraint("finding_id", "run_id"),)

    id = Column(Integer, primary_key=True)
    finding_id = Column(Integer, ForeignKey("security_findings.id"), nullable=False, index=True)
    run_id = Column(Integer, ForeignKey("ai_diagnosis_runs.id"), index=True)
    created_at = Column(DateTime, nullable=False, default=utc_now)
    event = Column(String(24), nullable=False)
    details = Column(JSON, nullable=False)


class FindingVerification(Base):
    """Point-in-time checks. A manual change or new observation supersedes the result."""
    __tablename__ = "finding_verifications"

    id = Column(Integer, primary_key=True)
    finding_id = Column(Integer, ForeignKey("security_findings.id"), nullable=False, index=True)
    run_id = Column(Integer, ForeignKey("ai_diagnosis_runs.id"), nullable=False)
    intervention_at = Column(DateTime)
    checked_at = Column(DateTime, nullable=False, default=utc_now)
    status = Column(String(24), nullable=False)
    evidence = Column(JSON, nullable=False)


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
