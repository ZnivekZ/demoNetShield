"""Read-only observability of mail servers (patora + future servers) via Wazuh Indexer."""
from __future__ import annotations

import ipaddress
import re

import structlog
from fastapi import APIRouter, Depends, HTTPException, Query

from schemas.common import APIResponse
from services import mail_apache_correlation as apache_corr
from services import mail_observability as mail
from services import mail_traffic

logger = structlog.get_logger(__name__)
router = APIRouter(prefix="/api/mail", tags=["Mail"])
MAX_MINUTES = 7 * 24 * 60
_AGENT_RE = re.compile(r"^[\w.-]{0,64}$")


async def valid_period(minutes: int = Query(5, ge=5, le=MAX_MINUTES)) -> int:
    return minutes


async def valid_agent(agent: str = Query("", max_length=64)) -> str:
    clean = agent.strip()
    if clean and not _AGENT_RE.fullmatch(clean):
        raise HTTPException(422, "Nombre de servidor/agente inválido")
    return clean


@router.get("/overview")
async def overview(
    minutes: int = Depends(valid_period),
    include_local: bool = Query(False),
    agent: str = Depends(valid_agent),
) -> APIResponse:
    try:
        return APIResponse.ok(
            await mail.overview(minutes=minutes, include_local=include_local, agent=agent)
        )
    except Exception as exc:
        logger.error("mail_overview_failed", minutes=minutes, agent=agent, error=str(exc))
        raise HTTPException(502, f"No se pudo consultar el panel de mail: {exc}") from exc


@router.get("/accounts/{account}")
async def account_detail(
    account: str,
    minutes: int = Depends(valid_period),
    include_local: bool = Query(False),
    agent: str = Depends(valid_agent),
) -> APIResponse:
    cleaned = mail.clean_srcuser(account)
    if not cleaned or len(cleaned) > 254 or any(ord(ch) < 32 for ch in cleaned) or "/" in cleaned:
        raise HTTPException(422, "Cuenta inválida")
    try:
        return APIResponse.ok(
            await mail.account_detail(
                cleaned, minutes=minutes, include_local=include_local, agent=agent
            )
        )
    except Exception as exc:
        logger.error("mail_account_detail_failed", account=cleaned, minutes=minutes, error=str(exc))
        raise HTTPException(502, f"No se pudo consultar el detalle de la cuenta: {exc}") from exc


@router.get("/events")
async def events(
    minutes: int = Depends(valid_period),
    include_local: bool = Query(False),
    account: str = Query("", max_length=254),
    ip: str = Query("", max_length=64),
    rule_id: str = Query("", max_length=16),
    page: int = Query(1, ge=1, le=200),
    page_size: int = Query(25, ge=1, le=100),
    agent: str = Depends(valid_agent),
) -> APIResponse:
    clean_ip = ip.strip()
    if clean_ip:
        try:
            clean_ip = str(ipaddress.ip_address(clean_ip))
        except ValueError as exc:
            raise HTTPException(422, "Dirección IP inválida") from exc
    clean_rule = rule_id.strip()
    if clean_rule and not clean_rule.isdigit():
        raise HTTPException(422, "ID de regla inválido")
    try:
        return APIResponse.ok(
            await mail.events(
                minutes=minutes,
                include_local=include_local,
                account=account,
                ip=clean_ip,
                rule_id=clean_rule,
                page=page,
                page_size=page_size,
                agent=agent,
            )
        )
    except Exception as exc:
        logger.error("mail_events_failed", minutes=minutes, error=str(exc))
        raise HTTPException(502, f"No se pudieron consultar los eventos de mail: {exc}") from exc


@router.get("/compromises")
async def compromises(
    days: int = Query(7, ge=1, le=30),
    include_local: bool = Query(False),
    agent: str = Depends(valid_agent),
) -> APIResponse:
    try:
        return APIResponse.ok(
            await mail.compromises(days=days, include_local=include_local, agent=agent)
        )
    except Exception as exc:
        logger.error("mail_compromises_failed", days=days, agent=agent, error=str(exc))
        raise HTTPException(502, f"No se pudieron verificar posibles compromisos: {exc}") from exc


@router.get("/smtp")
async def smtp_postfix(
    minutes: int = Depends(valid_period),
    agent: str = Depends(valid_agent),
) -> APIResponse:
    try:
        return APIResponse.ok(await mail.smtp_postfix(minutes=minutes, agent=agent))
    except Exception as exc:
        logger.error("mail_smtp_failed", minutes=minutes, agent=agent, error=str(exc))
        raise HTTPException(502, f"No se pudieron consultar las alertas SMTP/Postfix: {exc}") from exc


@router.get("/coverage")
async def coverage(
    minutes: int = Depends(valid_period),
    agent: str = Depends(valid_agent),
) -> APIResponse:
    try:
        return APIResponse.ok(await mail.coverage(minutes=minutes, agent=agent))
    except Exception as exc:
        logger.error("mail_coverage_failed", minutes=minutes, agent=agent, error=str(exc))
        raise HTTPException(502, f"No se pudo consultar la cobertura de mail: {exc}") from exc


@router.get("/traffic")
async def traffic(
    minutes: int = Depends(valid_period),
    agent: str = Depends(valid_agent),
) -> APIResponse:
    try:
        return APIResponse.ok(await mail_traffic.traffic(minutes=minutes, agent=agent))
    except Exception as exc:
        logger.error("mail_traffic_failed", minutes=minutes, agent=agent, error=str(exc))
        raise HTTPException(502, f"No se pudo consultar el tráfico de correo: {exc}") from exc


@router.get("/apache-correlation")
async def apache_correlation(
    minutes: int = Depends(valid_period),
    agent: str = Depends(valid_agent),
) -> APIResponse:
    try:
        return APIResponse.ok(await apache_corr.apache_correlation(minutes=minutes, agent=agent))
    except Exception as exc:
        logger.error("mail_apache_correlation_failed", minutes=minutes, agent=agent, error=str(exc))
        raise HTTPException(
            502, f"No se pudo consultar la correlación con Apache: {exc}"
        ) from exc
