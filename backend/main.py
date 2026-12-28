"""
NetShield Dashboard - Main Application Entry Point

FastAPI application with:
- CORS configured for frontend (localhost:5173)
- All routers registered (mikrotik, wazuh, network, reports)
- WebSocket endpoint for real-time traffic data
- Database initialization on startup
..
- Structured logging with structlog
- Graceful shutdown of service connections
-*-
"""

from __future__ import annotations

import asyncio
import json
import logging
import sys
import time
from contextlib import asynccontextmanager

import structlog
import uvicorn
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request

from config import get_settings
from services import blocklist_store
from services.blocklist_push import push_blocklist
from database import close_db, init_db
from routers import cli, mikrotik, network, reports, security, vlans, wazuh
from routers import glpi as glpi_router
from routers import geoip as geoip_router
from routers import views as views_router
from routers import widgets as widgets_router
from routers import public_tickets as public_tickets_router
from routers import blocklist as blocklist_router
from routers import ai_diagnosis as ai_diagnosis_router
from routers import fibot as fibot_router
from routers import fibot_documents
from routers import network_activity as network_activity_router
from routers import block_candidates as block_candidates_router
from routers import proxies as proxies_router
from routers import mail as mail_router

from routers import reputation as reputation_router
from routers import dhcp as dhcp_router
from routers import auth as auth_router
from routers import digest as digest_router
from services.mikrotik_service import get_mikrotik_service
from services.wazuh_service import get_wazuh_service
from services.glpi_service import get_glpi_service
from services.geoip_service import GeoIPService
from services.telegram_service import get_telegram_service
from services.telegram_scheduler import get_telegram_scheduler
from services.report_scheduler import get_report_scheduler
from services.glpi_collector import get_glpi_collector

# ── Structured Logging Setup ─────────────────────────────────────

settings = get_settings()

structlog.configure(
    processors=[
        structlog.contextvars.merge_contextvars,
        structlog.processors.add_log_level,
        structlog.processors.StackInfoRenderer(),
        structlog.dev.set_exc_info,
        structlog.processors.TimeStamper(fmt="iso"),
        structlog.dev.ConsoleRenderer() if settings.is_development
        else structlog.processors.JSONRenderer(),
    ],
    wrapper_class=structlog.make_filtering_bound_logger(
        logging.getLevelName(settings.log_level)
    ),
    context_class=dict,
    # PrintLoggerFactory on its own does NOT accept arbitrary kwargs
    # (it accepts only an `event` positional). Use stdlib LoggerFactory so
    # that calls like logger.warning("...", breaker=self.name, cooldown_seconds=...)
    # work — they would otherwise raise TypeError on every log call from
    # services/resilience.py (CircuitBreaker) and silently break the
    # resilience machinery. The processors still produce JSON output.
    logger_factory=structlog.stdlib.LoggerFactory(),
    cache_logger_on_first_use=True,
)

logger = structlog.get_logger(__name__)


# ── Application Lifespan ─────────────────────────────────────────

# ── Event Loop Lag Monitor ────────────────────────────────────────
# Diagnostic: detects when the asyncio event loop is blocked (by sync I/O,
# CPU-bound work, or a hung to_thread). A blocked loop makes httpx report
# spurious ConnectTimeout('') on unrelated calls (e.g. Wazuh Indexer),
# because the connect timer expires while the loop cannot service the socket.
async def _event_loop_lag_monitor(threshold_s: float = 1.0, interval_s: float = 0.5):
    """Log a warning whenever the event loop is blocked longer than threshold_s.

    Also captures asyncio.all_tasks() snapshot at the moment of the lag so you
    can see WHICH coroutine was holding the loop (typically the one running
    sync I/O or CPU-bound work directly on the loop instead of via to_thread).
    """
    import asyncio as _a
    import traceback as _tb
    loop = _a.get_running_loop()
    while True:
        t0 = loop.time()
        await _a.sleep(interval_s)
        drift = loop.time() - t0 - interval_s
        if drift >= threshold_s:
            # Capture stack of each running task so we can find the culprit
            running_tasks = []
            for task in _a.all_tasks():
                if task is not _a.current_task() and not task.done():
                    stack = task.get_stack(limit=4)
                    if stack:
                        running_tasks.append({
                            "name": task.get_name(),
                            "coro": getattr(task, "_coro", None).__qualname__
                                    if hasattr(task, "_coro") and task._coro
                                    else str(type(task)),
                            "stack": _tb.format_list(stack),
                        })
            logger.error(
                "event_loop_blocked",
                blocked_seconds=round(drift, 2),
                running_tasks=running_tasks[:5],
                hint="A coroutine ran sync I/O or CPU-bound work on the loop; "
                     "this causes spurious ConnectTimeout on httpx calls.",
            )


async def _blocklist_scheduler() -> None:
    """
    Empuja la blocklist al router cada N minutos (0 = nunca).

    Por defecto el intervalo es 0: el push es SIEMPRE manual. Cuando se
    configura un intervalo, se revisa cada 30 s si toca.
    """
    last_push = 0.0
    while True:
        await asyncio.sleep(30)
        try:
            pruned = blocklist_store.prune()
            if pruned:
                logger.info("blocklist_pruned_expired", removed=pruned)

            interval = blocklist_store.settings().get("push_interval_minutes", 0)
            if interval <= 0:
                continue
            if time.time() - last_push < interval * 60:
                continue
            last_push = time.time()
            result = await push_blocklist()
            logger.info("blocklist_scheduled_push", ok=result.get("ok"), total=result.get("total"))
        except asyncio.CancelledError:
            raise
        except Exception as e:  # noqa: BLE001
            logger.warning("blocklist_scheduler_error", error=str(e)[:200])


# MikroTik es de SÓLO LECTURA. Estas rutas antes escribían en el router y
# quedan bloqueadas; la única escritura permitida es la blocklist
# (`POST /api/blocklist/push`) y el alta/baja de IPs en su lista.
# Red de seguridad: aunque los endpoints de escritura ya no existen, cualquier
# POST/PUT/PATCH/DELETE a estas rutas se rechaza igual.
_READ_ONLY_PREFIXES: tuple[str, ...] = (
    "/api/dhcp",
    "/api/vlans",
    "/api/mikrotik/queues",
    "/api/security/quarantine",
)


class MikroTikReadOnlyMiddleware(BaseHTTPMiddleware):
    """Rechaza escrituras a MikroTik fuera de la lista de bloqueo."""

    async def dispatch(self, request: Request, call_next):
        if request.method not in ("GET", "HEAD", "OPTIONS"):
            path = request.url.path
            if any(path.startswith(p) for p in _READ_ONLY_PREFIXES):
                logger.warning("mikrotik_write_blocked", path=path, method=request.method)
                return JSONResponse(
                    status_code=403,
                    content={
                        "success": False,
                        "data": None,
                        "error": "MikroTik es de sólo lectura. Usá la Lista de bloqueo (/blocklist) "
                                 "y su push manual.",
                    },
                )
        return await call_next(request)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Manage application startup and shutdown."""
    # Startup
    logger.info("netshield_starting", env=settings.app_env)
    await init_db()
    if settings.fibot_auto_scope or settings.fibot_scope_shadow:
        from services.fibot_inventory import refresh_loop
        app.state.fibot_inventory_task = asyncio.create_task(refresh_loop(), name="fibot_inventory")
    from services.fibot_memory import backfill_memory
    app.state.fibot_memory_task = asyncio.create_task(backfill_memory(), name="fibot_memory_backfill")
    from services import rag
    rag.start()
    logger.info("database_initialized")
    from services.block_candidate_service import scheduler as candidate_scheduler
    app.state.candidate_task = asyncio.create_task(candidate_scheduler(), name="candidate_scheduler")
    from services.ai_diagnosis_service import mark_interrupted_runs
    await mark_interrupted_runs()
    from services.mitre_report_service import mark_interrupted_reports
    await mark_interrupted_reports()

    # Migrate legacy 'admin' user to credentials defined in .env (if needed)
    from services.auth_service import get_auth_service
    auth_service = get_auth_service()
    await auth_service.migrate_default_admin()

    # Create default admin user if no users exist
    await auth_service.ensure_default_admin()

    # MikroTik is connected on-demand (lazy): the first endpoint that
    # needs RouterOS data will call mt_service._ensure_connected() and
    # bind the connection then. Connecting during startup caused the
    # backend to take ~3s to come online when MikroTik was down, which
    # is bad UX and unnecessary — the WS loop and REST endpoints will
    # catch the broken connection via the circuit breaker.
    mt_service = get_mikrotik_service()
    logger.info(
        "mikrotik_lazy_connect",
        msg="MikroTik connections are established on first use, not at startup",
    )
    if settings.mikrotik_log_collector_enabled:
        from services.mikrotik_log_collector import MikroTikLogCollector
        app.state.mikrotik_log_collector_task = asyncio.create_task(
            MikroTikLogCollector(service=mt_service).run(), name="mikrotik_log_collector")
        logger.info("mikrotik_log_collector_started", poll_seconds=settings.mikrotik_log_poll_seconds)
    if settings.mikrotik_wan_snapshot_enabled:
        from services.mikrotik_wan_snapshot import MikroTikWanCollector
        app.state.mikrotik_wan_snapshot_task = asyncio.create_task(
            MikroTikWanCollector(service=mt_service).run(), name="mikrotik_wan_snapshot")
        logger.info("mikrotik_wan_snapshot_started", poll_seconds=settings.mikrotik_wan_snapshot_poll_seconds)
    if settings.mikrotik_log_wazuh_export_enabled:
        from services.mikrotik_wazuh_exporter import MikroTikWazuhExporter
        app.state.mikrotik_wazuh_export_task = asyncio.create_task(
            MikroTikWazuhExporter().run(), name="mikrotik_wazuh_jsonl_exporter")
        logger.info("mikrotik_wazuh_jsonl_exporter_started",
                    poll_seconds=settings.mikrotik_log_wazuh_export_poll_seconds)

    # Initialize GeoIP service (loads .mmdb readers into memory)
    GeoIPService.initialize()

    # Initialize Telegram bot and scheduler
    try:
        tg_service = get_telegram_service()
        await tg_service.connect()
    except Exception as e:
        logger.warning("telegram_initial_connection_failed", error=str(e))
    try:
        tg_scheduler = get_telegram_scheduler()
        await tg_scheduler.start()
    except Exception as e:
        logger.warning("telegram_scheduler_start_failed", error=str(e))

    # Start GLPI Collector (periodic sync every 5 min)
    try:
        glpi_collector = get_glpi_collector()
        await glpi_collector.start()
    except Exception as e:
        logger.warning("glpi_collector_start_failed", error=str(e))

    # Scheduler del push de la blocklist (única escritura permitida a MikroTik)
    app.state.blocklist_task = asyncio.create_task(_blocklist_scheduler())

    # Start Report Scheduler (automated AI report generation)
    try:
        report_scheduler = get_report_scheduler()
        await report_scheduler.start()
    except Exception as e:
        logger.warning("report_scheduler_start_failed", error=str(e))

    # Start event-loop lag monitor (diagnostic for ConnectTimeout issues)
    _lag_monitor_task = asyncio.create_task(_event_loop_lag_monitor())
    logger.info("event_loop_lag_monitor_started")

    # Initialize CISA KEV catalog (downloads on startup, falls back to local cache)
    try:
        from services.cisa_kev_service import get_cisa_kev_service
        cisa_kev = get_cisa_kev_service()
        asyncio.create_task(cisa_kev.initialize())
        logger.info("cisa_kev_init_scheduled")
    except Exception as e:
        logger.warning("cisa_kev_init_failed", error=str(e))

    # Daily Digest auto-scheduler (opt-in via DIGEST_AUTO_GENERATE=true)
    if settings.digest_auto_generate:
        try:
            from apscheduler.schedulers.asyncio import AsyncIOScheduler
            from apscheduler.triggers.cron import CronTrigger
            from services.digest_service import get_digest_service

            _digest_scheduler = AsyncIOScheduler()

            async def _run_scheduled_digest():
                """Generate daily digest at 08:00 AM ART (UTC-3 = 11:00 UTC)."""
                try:
                    from database import async_session_factory
                    async with async_session_factory() as db:
                        svc = get_digest_service()
                        await svc.generate(method="scheduled", db=db, force=False)
                        logger.info("digest_scheduled_generation_complete")
                except Exception as exc:
                    logger.error("digest_scheduled_generation_failed", error=str(exc))

            _digest_scheduler.add_job(
                _run_scheduled_digest,
                CronTrigger(hour=11, minute=0, timezone="UTC"),  # 08:00 ART = 11:00 UTC
                id="daily_digest",
                replace_existing=True,
            )
            _digest_scheduler.start()
            app.state.digest_scheduler = _digest_scheduler
            logger.info("digest_auto_scheduler_started", cron="11:00 UTC (08:00 ART)")
        except Exception as e:
            logger.warning("digest_scheduler_start_failed", error=str(e))

    yield

    # Stop the lag monitor
    _lag_monitor_task.cancel()

    # Shutdown
    logger.info("netshield_shutting_down")
    from services.ai_diagnosis_service import service as ai_diagnosis_service
    await ai_diagnosis_service.stop()
    from services.mitre_report_service import service as mitre_report_service
    await mitre_report_service.stop()
    task = getattr(app.state, "blocklist_task", None)
    if task:
        task.cancel()
    task = getattr(app.state, "candidate_task", None)
    if task:
        task.cancel()
    task = getattr(app.state, "fibot_inventory_task", None)
    if task:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
    task = getattr(app.state, "fibot_memory_task", None)
    if task:
        task.cancel()
    task = getattr(app.state, "mikrotik_log_collector_task", None)
    if task:
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
    task = getattr(app.state, "mikrotik_wan_snapshot_task", None)
    if task:
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
    task = getattr(app.state, "mikrotik_wazuh_export_task", None)
    if task:
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
    try:
        mt_service = get_mikrotik_service()
        await mt_service.disconnect()
    except Exception:
        pass
    try:
        wazuh_service = get_wazuh_service()
        await wazuh_service.close()
    except Exception:
        pass
    try:
        glpi_service = get_glpi_service()
        await glpi_service.close()
    except Exception:
        pass
    try:
        glpi_collector = get_glpi_collector()
    except Exception:
        pass
    try:
        report_scheduler = get_report_scheduler()
        await report_scheduler.stop()
    except Exception:
        pass
    try:
        tg_scheduler = get_telegram_scheduler()
        await tg_scheduler.stop()
    except Exception:
        pass
    try:
        tg_service = get_telegram_service()
        await tg_service.close()
    except Exception:
        pass
    await rag.stop()
    await close_db()
    logger.info("netshield_shutdown_complete")


# ── FastAPI App ───────────────────────────────────────────────────

app = FastAPI(
    title="NetShield Dashboard API",
    description="Security monitoring and control platform for MikroTik + Wazuh environments",
    version="1.0.0",
    lifespan=lifespan,
    docs_url="/docs" if settings.is_development else None,
    redoc_url="/redoc" if settings.is_development else None,
)

# ── CORS ──────────────────────────────────────────────────────────

# ── JWT Auth Middleware ─────────────────────────────────────────────

# Routes that DON'T require authentication
_PUBLIC_PATHS: frozenset[str] = frozenset({
    "/api/auth/login",
    "/api/auth/logout",
    "/api/health",
    "/health",
    "/",
    "/docs",
    "/redoc",
    "/openapi.json",
    "/blocklist.txt",
    "/blocklist.json",
    "/api/blocklist/export.txt",
    "/api/blocklist/export.json",
})

class JWTAuthMiddleware(BaseHTTPMiddleware):
    """
    Global HTTP middleware that validates JWT tokens on every request.

    - Public paths (login, logout, health, docs) pass through without validation.
    - CORS preflight OPTIONS requests pass through.
    - WebSocket paths (/ws/*) pass through — they handle auth at the connection level.
    - All other paths require a valid 'Authorization: Bearer <token>' header.
    - Returns standard APIResponse envelope on 401 so the frontend interceptor
      catches it consistently.
    """

    async def dispatch(self, request: Request, call_next):
        # Allow CORS preflight OPTIONS requests through
        if request.method == "OPTIONS":
            return await call_next(request)

        path = request.url.path

        # Allow public paths and WebSocket upgrades through
        if path in _PUBLIC_PATHS or path.startswith("/ws") or path.startswith("/api/public/"):
            return await call_next(request)

        # Validate Bearer token
        authorization = request.headers.get("Authorization", "")
        if not authorization.startswith("Bearer "):
            return JSONResponse(
                status_code=401,
                content={"success": False, "data": None, "error": "Token de autenticación requerido"},
            )

        token = authorization.split(" ", 1)[1]

        # Lazy import to avoid circular dependency at module load time
        from services.auth_service import decode_token
        payload = decode_token(token)

        if payload is None:
            return JSONResponse(
                status_code=401,
                content={"success": False, "data": None, "error": "Token inválido o expirado"},
            )

        return await call_next(request)


app.add_middleware(JWTAuthMiddleware)
app.add_middleware(MikroTikReadOnlyMiddleware)

# ── CORS (added last so it wraps all middlewares and intercepts preflight first) ───
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ── Routers ───────────────────────────────────────────────────────

app.include_router(mikrotik.router)
app.include_router(wazuh.router)
app.include_router(network.router)
app.include_router(reports.router)
app.include_router(vlans.router)
app.include_router(security.router)
app.include_router(cli.router)
app.include_router(glpi_router.router)
app.include_router(geoip_router.router)
app.include_router(views_router.router)
app.include_router(widgets_router.router)
app.include_router(dhcp_router.router)
app.include_router(auth_router.router)
app.include_router(public_tickets_router.router)
app.include_router(blocklist_router.router)
app.include_router(blocklist_router.export_router)

app.include_router(reputation_router.router)
app.include_router(digest_router.router)
app.include_router(ai_diagnosis_router.router)
app.include_router(fibot_router.router)
app.include_router(fibot_documents.router)
app.include_router(network_activity_router.router)
app.include_router(block_candidates_router.router)
app.include_router(proxies_router.router)
app.include_router(mail_router.router)



# ── Root & Health Check ───────────────────────────────────────────

from fastapi.responses import RedirectResponse

@app.get("/", include_in_schema=False)
async def root():
    """Redirect to docs or show info."""
    return RedirectResponse(url="/docs")

@app.get("/api/health")
@app.get("/health")
async def health_check():
    """Health check endpoint for monitoring."""
    return {
        "success": True,
        "data": {
            "status": "healthy",
            "version": "1.0.0",
            "environment": settings.app_env,
        },
        "error": None,
    }


@app.get("/api/health/services")
async def get_services_health():
    """
    Resilience diagnostics: state of every per-service circuit breaker
    and ThreadPoolExecutor registered with `services.resilience`.

    Useful when the dashboard looks empty: hit this endpoint and you'll
    see which service has its breaker open (= short-circuiting calls).
    """
    from services.resilience import get_resilience_registry

    registry = get_resilience_registry()
    breakers = registry.breakers
    executors = registry.executors

    breaker_payload = {}
    for name, breaker in breakers.items():
        snap = breaker.snapshot()
        breaker_payload[name] = snap

    executor_payload = {
        name: {
            "name": ex.name,
            # `max_workers` is the only public knob we set on the pool
            "max_workers": getattr(ex._executor, "_max_workers", None),
        }
        for name, ex in executors.items()
    }

    overall = "healthy"
    for snap in breaker_payload.values():
        if snap["state"] == "open":
            overall = "degraded"
            break

    return {
        "success": True,
        "data": {
            "overall": overall,
            "breakers": breaker_payload,
            "executors": executor_payload,
        },
        "error": None,
    }


# ── Action Log History ────────────────────────────────────────────

@app.get("/api/actions/history")
async def get_action_history(
    # Parámetros de paginación estilo frontend (page/page_size)
    page: int = 1,
    page_size: int = 50,
    # Parámetros legacy mantenidos por retrocompatibilidad
    limit: int | None = None,
    offset: int | None = None,
    # Filtros
    severity: str | None = None,
    action_type: str | None = None,
    performed_by: str | None = None,
    search: str | None = None,
    date_from: str | None = None,
    date_to: str | None = None,
    target_ip: str | None = None,
):
    """
    Historial de auditoría con filtros server-side y paginación real.

    Params (paginación):
        page         — Número de página 1-based (default 1)
        page_size    — Registros por página (default 50)
        limit/offset — Parámetros legacy (se ignoran si se usa page/page_size)

    Params (filtros):
        severity     — Filtrar por nivel exacto: critical|high|medium|low|info
        action_type  — Filtrar por prefijo de action_type (ej: "auth_")
        performed_by — Filtrar por operador exacto
        target_ip    — Filtrar por IP objetivo exacta
        search       — Búsqueda libre en target_ip, comment, details y action_type
        date_from    — ISO datetime inicio del rango (ej: "2026-06-01T00:00:00")
        date_to      — ISO datetime fin del rango (ej: "2026-06-28T23:59:59")
    """
    from datetime import datetime as dt
    from sqlalchemy import func as sqlfunc, select
    from database import async_session_factory
    from models.action_log import ActionLog

    # Calcular offset a partir de page/page_size
    effective_page_size = limit if limit is not None else page_size
    effective_offset = offset if offset is not None else (page - 1) * effective_page_size

    try:
        async with async_session_factory() as session:
            # ── Construir query base ───────────────────────────────────────
            base_q = select(ActionLog)
            count_q = select(sqlfunc.count(ActionLog.id))

            # ── Aplicar filtros ────────────────────────────────────────────
            conditions = []

            if severity:
                conditions.append(ActionLog.severity == severity)

            if action_type:
                conditions.append(ActionLog.action_type.startswith(action_type))

            if performed_by:
                conditions.append(ActionLog.performed_by == performed_by)

            if target_ip:
                conditions.append(ActionLog.target_ip == target_ip)

            if search:
                pattern = f"%{search}%"
                from sqlalchemy import or_
                conditions.append(or_(
                    ActionLog.target_ip.ilike(pattern),
                    ActionLog.comment.ilike(pattern),
                    ActionLog.details.ilike(pattern),
                    ActionLog.action_type.ilike(pattern),
                    ActionLog.performed_by.ilike(pattern),
                ))

            if date_from:
                try:
                    dt_from = dt.fromisoformat(date_from)
                    conditions.append(ActionLog.created_at >= dt_from)
                except ValueError:
                    pass

            if date_to:
                try:
                    dt_to = dt.fromisoformat(date_to)
                    conditions.append(ActionLog.created_at <= dt_to)
                except ValueError:
                    pass

            if conditions:
                from sqlalchemy import and_
                base_q = base_q.where(and_(*conditions))
                count_q = count_q.where(and_(*conditions))

            # ── Conteo total (para metadata de paginación) ─────────────────
            total_result = await session.execute(count_q)
            total = total_result.scalar_one()

            # ── Página actual ──────────────────────────────────────────────
            result = await session.execute(
                base_q
                .order_by(ActionLog.created_at.desc())
                .offset(effective_offset)
                .limit(effective_page_size)
            )
            logs = result.scalars().all()

            items = [
                {
                    "id": log.id,
                    "action_type": log.action_type,
                    "severity": log.severity,
                    "target_ip": log.target_ip,
                    "details": json.loads(log.details) if log.details else None,
                    "performed_by": log.performed_by,
                    "comment": log.comment,
                    "created_at": log.created_at.isoformat(),
                }
                for log in logs
            ]

            # ── Metadata de paginación en el formato que espera el frontend ─
            total_pages = max(1, (total + effective_page_size - 1) // effective_page_size)
            current_page = (effective_offset // effective_page_size) + 1

            return {
                "success": True,
                "data": {
                    "items": items,
                    "pagination": {
                        "page": current_page,
                        "page_size": effective_page_size,
                        "total": total,
                        "total_pages": total_pages,
                        "has_next": current_page < total_pages,
                        "has_prev": current_page > 1,
                    },
                    "filters_applied": {
                        "severity": severity,
                        "action_type": action_type,
                        "performed_by": performed_by,
                        "search": search,
                        "target_ip": target_ip,
                        "date_from": date_from,
                        "date_to": date_to,
                    },
                },
                "error": None,
            }

    except Exception as e:
        logger.error("api_action_history_error", error=str(e))
        return {"success": False, "data": None, "error": str(e)}


@app.get("/api/audit/config")
async def get_audit_config():
    """
    Retorna la configuración actual del sistema de auditoría (read-only).
    Los cambios se hacen en .env y requieren reinicio del backend.
    """
    from services.audit_service import get_audit_config_info
    try:
        return {"success": True, "data": get_audit_config_info(), "error": None}
    except Exception as e:
        return {"success": False, "data": None, "error": str(e)}


# ── WebSocket: Real-time Traffic ──────────────────────────────────

class ConnectionManager:
    """Manages WebSocket connections for real-time updates."""

    def __init__(self):
        self.active_connections: list[WebSocket] = []

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)
        logger.info("websocket_connected", total=len(self.active_connections))

    def disconnect(self, websocket: WebSocket):
        self.active_connections.remove(websocket)
        logger.info("websocket_disconnected", total=len(self.active_connections))

    async def broadcast(self, data: dict):
        """Send data to all connected WebSocket clients."""
        disconnected = []
        for connection in self.active_connections:
            try:
                await connection.send_json(data)
            except Exception:
                disconnected.append(connection)
        for conn in disconnected:
            try:
                self.active_connections.remove(conn)
            except ValueError:
                pass


manager = ConnectionManager()


@app.websocket("/ws/traffic")
async def websocket_traffic(websocket: WebSocket):
    """
    WebSocket endpoint for real-time traffic updates.
    Sends traffic data every 2 seconds to all connected clients.
    Also includes connection count and alert summary.
    """
    await manager.connect(websocket)
    mt_service = get_mikrotik_service()
    tick = 0
    try:
        while True:
            try:
                traffic = await mt_service.get_traffic()
                connections = await mt_service.get_connections()
                await websocket.send_json({
                    "type": "traffic",
                    "data": {
                        "traffic": traffic,
                        "active_connections": len(connections),
                        "timestamp": __import__("time").strftime("%Y-%m-%dT%H:%M:%S"),
                    },
                })
            except Exception as e:
                await websocket.send_json({
                    "type": "error",
                    "data": {"message": f"Failed to fetch data: {str(e)}"},
                })
            tick += 1
            await asyncio.sleep(2)  # Update every 2 seconds
    except WebSocketDisconnect:
        manager.disconnect(websocket)
    except Exception as e:
        logger.error("websocket_error", error=str(e))
        manager.disconnect(websocket)


@app.websocket("/ws/alerts")
async def websocket_alerts(websocket: WebSocket):
    """
    WebSocket endpoint for real-time alert notifications.
    Polls Wazuh for new alerts every 5 seconds.
    """
    await manager.connect(websocket)
    wazuh_service = get_wazuh_service()
    last_alert_id = None
    tick = 0

    try:
        while True:
            try:
                alerts = await wazuh_service.get_alerts(limit=10)
                if alerts and alerts[0].get("id") != last_alert_id:
                    last_alert_id = alerts[0].get("id")
                    await websocket.send_json({"type": "alerts", "data": {"alerts": alerts}})
            except Exception as e:
                await websocket.send_json({
                    "type": "error",
                    "data": {"message": f"Wazuh error: {str(e)}"},
                })
            tick += 1
            await asyncio.sleep(5)  # Poll every 5 seconds
    except WebSocketDisconnect:
        manager.disconnect(websocket)
    except Exception as e:
        logger.error("websocket_alerts_error", error=str(e))
        manager.disconnect(websocket)


# ── WebSocket: VLAN Traffic ───────────────────────────────────────

vlan_traffic_manager = ConnectionManager()


@app.websocket("/ws/vlans/traffic")
async def websocket_vlan_traffic(websocket: WebSocket):
    """
    WebSocket endpoint for real-time VLAN traffic updates.
    Sends traffic data every 2 seconds with alert status per VLAN.
    Status is 'alert' if any Wazuh alert IP falls within the VLAN's subnet.
    """
    import ipaddress
    import time as _time

    await vlan_traffic_manager.connect(websocket)
    mt_service = get_mikrotik_service()
    wazuh_service = get_wazuh_service()
    tick = 0

    try:
        while True:
            try:
                vlan_traffic = await mt_service.get_vlan_traffic()
                vlan_addresses = await mt_service.get_vlan_addresses()
                iface_subnets: dict[str, list] = {}
                for addr in vlan_addresses:
                    iface = addr["interface"]
                    try:
                        network = ipaddress.ip_network(addr["address"], strict=False)
                        iface_subnets.setdefault(iface, []).append(network)
                    except ValueError:
                        pass
                alert_ips: set[str] = set()
                try:
                    alerts = await wazuh_service.get_alerts(limit=50)
                    for alert in alerts:
                        for ip_field in ["src_ip", "dst_ip", "agent_ip"]:
                            ip_str = alert.get(ip_field, "")
                            if ip_str:
                                alert_ips.add(ip_str)
                except Exception:
                    pass
                for vt in vlan_traffic:
                    vlan_name = vt["name"]
                    subnets = iface_subnets.get(vlan_name, [])
                    for ip_str in alert_ips:
                        try:
                            ip = ipaddress.ip_address(ip_str)
                            if any(ip in subnet for subnet in subnets):
                                vt["status"] = "alert"
                                break
                        except ValueError:
                            pass
                await websocket.send_json({
                    "type": "vlan_traffic",
                    "data": {"timestamp": _time.strftime("%Y-%m-%dT%H:%M:%S"), "vlans": vlan_traffic},
                })
            except Exception as e:
                await websocket.send_json({
                    "type": "error",
                    "data": {"message": f"VLAN traffic error: {str(e)}"},
                })
            tick += 1
            await asyncio.sleep(2)
    except WebSocketDisconnect:
        vlan_traffic_manager.disconnect(websocket)
    except Exception as e:
        logger.error("websocket_vlan_traffic_error", error=str(e))
        vlan_traffic_manager.disconnect(websocket)


# ── WebSocket: Security Alerts (Multi-source) ──────────────────

security_alert_manager = ConnectionManager()

# Phishing rule groups for filtering
_PHISHING_GROUPS = {
    "web_attack", "phishing", "malicious_url",
    "suspicious_download", "credential_harvesting",
    "web", "attack", "web-attack",
}


@app.websocket("/ws/security/alerts")
async def websocket_security_alerts(websocket: WebSocket):
    """
    WebSocket endpoint for real-time security notifications.
    Polls Wazuh every 15s for high-severity alerts and phishing detections.
    Polls MikroTik every 10s for interface status changes.
    """
    await security_alert_manager.connect(websocket)
    wazuh_service = get_wazuh_service()
    mt_service = get_mikrotik_service()

    threshold = settings.alert_notification_threshold
    last_wazuh_alert_id = None
    last_interface_state: dict[str, bool] = {}
    tick = 0

    try:
        while True:
            notifications = []

            # ── Wazuh polling (every 15s = tick % 3 == 0, each tick is 5s)
            if tick % 3 == 0:
                try:
                    alerts = await wazuh_service.get_alerts(limit=20, level_min=threshold)
                    for alert in alerts:
                        alert_id = alert.get("id", "")
                        if alert_id == last_wazuh_alert_id:
                            break
                        level = int(alert.get("rule_level", 0))
                        groups = set(g.lower() for g in alert.get("rule_groups", []))
                        is_phishing = bool(groups & _PHISHING_GROUPS)
                        if is_phishing:
                            notifications.append({
                                "type": "phishing_detected",
                                "level": "critical" if level >= 12 else "high",
                                "title": f"Phishing detectado: {alert.get('agent_name', '')}",
                                "detail": alert.get("rule_description", ""),
                                "actions": ["block_ip", "sinkhole_domain", "dismiss"],
                                "data": {"alert_id": alert_id, "agent_name": alert.get("agent_name", ""),
                                         "src_ip": alert.get("src_ip", ""), "dst_url": alert.get("dst_url", ""),
                                         "rule_level": level},
                            })
                        elif level > threshold:
                            severity = "critical" if level >= 12 else "high" if level >= 8 else "medium"
                            notifications.append({
                                "type": "wazuh_alert",
                                "level": severity,
                                "title": f"Alerta nivel {level}: {alert.get('agent_name', '')}",
                                "detail": alert.get("rule_description", ""),
                                "actions": ["block_ip", "quarantine", "dismiss"],
                                "data": {"alert_id": alert_id, "agent_name": alert.get("agent_name", ""),
                                         "agent_id": alert.get("agent_id", ""), "src_ip": alert.get("src_ip", ""),
                                         "rule_level": level, "mitre_technique": alert.get("mitre_technique", "")},
                            })
                    if alerts:
                        last_wazuh_alert_id = alerts[0].get("id", "")
                except Exception as e:
                    logger.warning("ws_security_wazuh_poll_failed", error=str(e))

            # ── MikroTik polling (every 10s = tick % 2 == 0)
            if tick % 2 == 0:
                # Skip MikroTik polling when the breaker is open.
                # Prevents the WS loop from initiating a connect() that
                # would saturate the thread pool and starve the rest of
                # the backend.
                if mt_service._breaker.is_open():
                    if tick % 30 == 0:  # log only occasionally
                        logger.warning(
                            "ws_mikrotik_circuit_open_skip",
                            seconds_until_retry=round(
                                mt_service._breaker.seconds_until_retry, 1
                            ),
                        )
                else:
                    try:
                        interfaces = await mt_service.get_interfaces()
                        for iface in interfaces:
                            name = iface.get("name", "")
                            running = iface.get("running", False)
                            was_running = last_interface_state.get(name)
                            if was_running is True and not running:
                                notifications.append({
                                    "type": "interface_down",
                                    "level": "critical",
                                    "title": f"Interfaz caída: {name}",
                                    "detail": f"La interfaz {name} ({iface.get('type', '')}) dejó de responder.",
                                    "actions": ["dismiss"],
                                    "data": {"interface": name, "type": iface.get("type", "")},
                                })
                            last_interface_state[name] = running
                    except Exception as e:
                        logger.warning("ws_security_mikrotik_poll_failed", error=str(e))

            if notifications:
                for notif in notifications:
                    try:
                        await websocket.send_json(notif)
                    except Exception:
                        break

            tick += 1
            await asyncio.sleep(5)

    except WebSocketDisconnect:
        security_alert_manager.disconnect(websocket)
    except Exception as e:
        logger.error("websocket_security_alerts_error", error=str(e))
        security_alert_manager.disconnect(websocket)

# ── WebSocket: Suricata Alerts ──────────────────────────────

suricata_alert_manager = ConnectionManager()


@app.websocket("/ws/suricata/alerts")
async def websocket_suricata_alerts(websocket: WebSocket):
    """
    WebSocket endpoint para alertas Suricata en tiempo real.
    - Real mode: consulta el Wazuh API cada 10s filtrando rule.groups=suricata.
    Frontend suricata/AlertsView se suscribe para recibir alertas sin polling.
    """
    await suricata_alert_manager.connect(websocket)
    wazuh_service = get_wazuh_service()
    last_alert_id: str | None = None
    tick = 0

    try:
        while True:
            try:
                # Real: consultar Wazuh con rule.groups=suricata
                sur_service = get_suricata_service()
                alerts = await sur_service.get_alerts(limit=10)
                if alerts and alerts[0].get("id") != last_alert_id:
                    last_alert_id = alerts[0].get("id")
                    await websocket.send_json({
                        "type": "suricata_alert",
                        "data": alerts[0],
                    })
            except Exception as e:
                await websocket.send_json({
                    "type": "error",
                    "data": {"message": f"Suricata WS error: {str(e)}"},
                })
            tick += 1
            await asyncio.sleep(5)  # Poll every 5s
    except WebSocketDisconnect:
        suricata_alert_manager.disconnect(websocket)
    except Exception as e:
        logger.error("websocket_suricata_alerts_error", error=str(e))
        suricata_alert_manager.disconnect(websocket)


# ── Run ───────────────────────────────────────────────────────────

if __name__ == "__main__":
    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=8000,
        reload=settings.is_development,
        log_level=settings.log_level.lower(),
    )
