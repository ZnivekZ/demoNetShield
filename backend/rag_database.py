"""Independent PostgreSQL store. Never changes the main SQLite connection."""
import asyncio
from pathlib import Path
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker
from config import get_settings

_engine = None
_sessions = None


def engine():
    global _engine, _sessions
    settings = get_settings()
    if not settings.rag_enabled or not settings.rag_database_url:
        raise ValueError("La biblioteca RAG no está configurada.")
    if not settings.rag_database_url.startswith("postgresql+asyncpg://"):
        raise ValueError("RAG_DATABASE_URL debe usar PostgreSQL con asyncpg.")
    if _engine is None:
        _engine = create_async_engine(settings.rag_database_url, pool_pre_ping=True,
                                     pool_size=3, max_overflow=2, pool_timeout=5,
                                     connect_args={"timeout": 5, "command_timeout": 15})
        _sessions = async_sessionmaker(_engine, expire_on_commit=False)
    return _engine


def session():
    engine()
    return _sessions()


async def migrate():
    async with engine().begin() as conn:
        await conn.execute(text("SELECT pg_advisory_xact_lock(74901301)"))
        await conn.execute(text("CREATE EXTENSION IF NOT EXISTS vector"))
        await conn.execute(text("CREATE TABLE IF NOT EXISTS rag_schema (version integer PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())"))
        for path in sorted((Path(__file__).parent / "migrations" / "rag").glob("*.sql")):
            version = int(path.name.split("_")[0])
            if await conn.scalar(text("SELECT 1 FROM rag_schema WHERE version=:v"), {"v": version}):
                continue
            for statement in path.read_text().split(";"):
                if statement.strip():
                    await conn.execute(text(statement))
            await conn.execute(text("INSERT INTO rag_schema(version) VALUES (:v)"), {"v": version})


async def close():
    global _engine, _sessions
    if _engine is not None:
        await _engine.dispose()
    _engine = _sessions = None


if __name__ == "__main__":
    async def main():
        if not get_settings().rag_enabled:
            print("RAG deshabilitado; migraciones omitidas sin modificar el corpus.")
            return
        try:
            await migrate()
            print("Migraciones RAG aplicadas.")
        finally:
            await close()
    asyncio.run(main())
