"""
NetShield Dashboard - Database Configuration
Async SQLAlchemy setup with SQLite for lab, ready for PostgreSQL migration.

Design decisions:
- Uses aiosqlite for async SQLite support
- Connection string is swappable via DATABASE_URL env var
- All models use declarative base with async session
- Session factory returns async context managers
"""

from __future__ import annotations

from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase

from config import get_settings

settings = get_settings()

# ── Engine ────────────────────────────────────────────────────────
# For SQLite: connect_args={"check_same_thread": False} is required
# For PostgreSQL: remove connect_args entirely
_connect_args = {}
if settings.database_url.startswith("sqlite"):
    _connect_args = {"check_same_thread": False}

engine = create_async_engine(
    settings.database_url,
    echo=settings.is_development,
    connect_args=_connect_args,
    # Pool settings suitable for both SQLite and PostgreSQL
    pool_pre_ping=True,
)

# ── SQLite WAL mode ───────────────────────────────────────────────
# WAL (Write-Ahead Logging) allows concurrent reads without blocking writes.
# Only applies to SQLite; no-op for PostgreSQL.
if settings.database_url.startswith("sqlite"):
    from sqlalchemy import event

    @event.listens_for(engine.sync_engine, "connect")
    def _set_sqlite_pragmas(dbapi_connection, connection_record):  # noqa: ARG001
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA synchronous=NORMAL")  # Safer than FULL, faster than default
        cursor.close()


# ── Session Factory ───────────────────────────────────────────────
async_session_factory = async_sessionmaker(
    engine,
    class_=AsyncSession,
    expire_on_commit=False,
)


# ── Base Model ────────────────────────────────────────────────────
class Base(DeclarativeBase):
    """Base class for all SQLAlchemy models."""
    pass


# ── Dependency ────────────────────────────────────────────────────
async def get_db() -> AsyncSession:
    """
    FastAPI dependency that yields an async database session.
    Usage: db: AsyncSession = Depends(get_db)
    """
    async with async_session_factory() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise
        finally:
            await session.close()


# ── Init ──────────────────────────────────────────────────────────
async def init_db() -> None:
    """Create all tables and run lightweight schema migrations. Called on application startup."""
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

        def _migrate(sync_conn):
            from sqlalchemy import inspect, text
            inspector = inspect(sync_conn)
            if "target_agent_id" not in {c["name"] for c in inspector.get_columns("ai_diagnosis_runs")}:
                sync_conn.execute(text("ALTER TABLE ai_diagnosis_runs ADD COLUMN target_agent_id VARCHAR(32)"))
            if "investigation" not in {c["name"] for c in inspector.get_columns("fibot_turns")}:
                sync_conn.execute(text("ALTER TABLE fibot_turns ADD COLUMN investigation JSON"))
            if "scope_info" not in {c["name"] for c in inspector.get_columns("fibot_turns")}:
                sync_conn.execute(text("ALTER TABLE fibot_turns ADD COLUMN scope_info JSON"))
            if "rating" not in {c["name"] for c in inspector.get_columns("fibot_turns")}:
                sync_conn.execute(text("ALTER TABLE fibot_turns ADD COLUMN rating VARCHAR(4)"))
            if "deleting" not in {c["name"] for c in inspector.get_columns("fibot_chats")}:
                sync_conn.execute(text("ALTER TABLE fibot_chats ADD COLUMN deleting BOOLEAN NOT NULL DEFAULT 0"))
            # Legacy votes belonged to the chat owner. Preserve the old column as
            # historical data, but serve votes from the per-user table after migration.
            if "fibot_legacy_ratings_migrated" not in inspector.get_table_names():
                sync_conn.execute(text("INSERT INTO fibot_feedback (turn_id,user_id,rating,reason,comment,review_status,review_note,updated) "
                    "SELECT t.id,c.owner_id,t.rating,NULL,'','pendiente','',t.created FROM fibot_turns t JOIN fibot_chats c ON c.id=t.chat_id "
                    "WHERE t.rating IN ('up','down') AND NOT EXISTS (SELECT 1 FROM fibot_feedback f WHERE f.turn_id=t.id AND f.user_id=c.owner_id)"))
                sync_conn.execute(text("CREATE TABLE fibot_legacy_ratings_migrated (version INTEGER PRIMARY KEY)"))
            if "action_logs" in inspector.get_table_names():
                columns = [c["name"] for c in inspector.get_columns("action_logs")]
                if "severity" not in columns:
                    sync_conn.execute(
                        text("ALTER TABLE action_logs ADD COLUMN severity VARCHAR(12) NOT NULL DEFAULT 'info'")
                    )
            if "candidate_config" in inspector.get_table_names():
                columns = {c["name"] for c in inspector.get_columns("candidate_config")}
                if "cursor_at" not in columns:
                    sync_conn.execute(text("ALTER TABLE candidate_config ADD COLUMN cursor_at DATETIME"))
                    # The old pilot started disabled. Keep a pause only when its
                    # last recorded run proves automatic monitoring was active.
                    sync_conn.execute(text("UPDATE candidate_config SET enabled = 1 WHERE enabled = 0 AND "
                                           "(last_run_at IS NULL OR last_run_json NOT LIKE '%\"scheduled\": true%')"))
                if "last_reconcile_at" not in columns:
                    sync_conn.execute(text("ALTER TABLE candidate_config ADD COLUMN last_reconcile_at DATETIME"))
                    sync_conn.execute(text("UPDATE candidate_config SET last_reconcile_at = CURRENT_TIMESTAMP"))
                if "excluded_ips_json" not in columns:
                    sync_conn.execute(text("ALTER TABLE candidate_config ADD COLUMN excluded_ips_json TEXT NOT NULL DEFAULT '[]'"))
            if "fibot_provider_usage" in inspector.get_table_names():
                columns = {c["name"] for c in inspector.get_columns("fibot_provider_usage")}
                if "calculated_neurons" not in columns:
                    sync_conn.execute(text("ALTER TABLE fibot_provider_usage ADD COLUMN calculated_neurons FLOAT"))
            if "block_candidates" in inspector.get_table_names():
                columns = {c["name"] for c in inspector.get_columns("block_candidates")}
                additions = {
                    "status": "VARCHAR(32) NOT NULL DEFAULT 'cumple_criterio'",
                    "max_level": "INTEGER NOT NULL DEFAULT 0",
                    "observed_count": "INTEGER NOT NULL DEFAULT 0",
                    "attempt_count": "INTEGER",
                    "threshold_count": "INTEGER",
                    "status_reason": "TEXT NOT NULL DEFAULT ''",
                    "legacy_coverage": "BOOLEAN NOT NULL DEFAULT 1",
                }
                for name, definition in additions.items():
                    if name not in columns:
                        sync_conn.execute(text(f"ALTER TABLE block_candidates ADD COLUMN {name} {definition}"))
                sync_conn.execute(text("UPDATE block_candidates SET status_reason = 'Decisión heredada del piloto; cobertura de alertas incompleta' WHERE legacy_coverage = 1 AND status_reason = ''"))
            if "candidate_evaluations" in inspector.get_table_names():
                columns = {c["name"] for c in inspector.get_columns("candidate_evaluations")}
                if "base_key" not in columns:
                    sync_conn.execute(text("ALTER TABLE candidate_evaluations ADD COLUMN base_key VARCHAR(64)"))
                    sync_conn.execute(text("CREATE INDEX IF NOT EXISTS ix_candidate_evaluations_base_key ON candidate_evaluations (base_key)"))
            if "candidate_observations" in inspector.get_table_names():
                sync_conn.execute(text(
                    "CREATE INDEX IF NOT EXISTS ix_candidate_observations_day_ip_at "
                    "ON candidate_observations (day, ip, at)"
                ))

        await conn.run_sync(_migrate)



async def close_db() -> None:
    """Dispose engine connections. Called on application shutdown."""
    await engine.dispose()


# ── Model Registration ────────────────────────────────────────────
# Import all models so SQLAlchemy includes them in metadata.create_all()
def _register_models() -> None:  # noqa: F401
    from models import action_log, ip_label, user  # noqa: F401
    from models import telegram  # noqa: F401
    from models import daily_digest, agent_category_override  # noqa: F401
    from models import ai_diagnosis  # noqa: F401
    from models import block_candidate  # noqa: F401
    from models import fibot  # noqa: F401
    from models import saved_report, prepared_report  # noqa: F401
    from models import mikrotik_log  # noqa: F401
    from models import mikrotik_wan_snapshot  # noqa: F401



_register_models()
