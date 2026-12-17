"""Read-only observability of the mail server (patora / Dovecot + Postfix) via Wazuh Indexer."""
from __future__ import annotations

import ipaddress

import structlog
from fastapi import APIRouter, Depends, HTTPException, Query

from schemas.common import APIResponse
from services import mail_observability as mail

logger = structlog.get_logger(__name__)
router = APIRouter(prefix="/api/mail", tags=["Mail"])
MAX_MINUTES = 7 * 24 * 60


async def valid_period(minutes: int = Query(5, ge=5, le=MAX_MINUTES)) -> int:
    return minutes


@router.get("/overview")
async def overview(
    minutes: int = Depends(valid_period),
    include_local: bool = Query(False),
) -> APIResponse:
    try:
        return APIResponse.ok(await mail.overview(minutes=minutes, include_local=include_local))
    except Exception as exc:
        logger.error("mail_overview_failed", minutes=minutes, error=str(exc))
        raise HTTPException(502, f"No se pudo consultar el panel de mail: {exc}") from exc


@router.get("/accounts/{account}")
async def account_detail(
    account: str,
    minutes: int = Depends(valid_period),
    include_local: bool = Query(False),
) -> APIResponse:
    cleaned = mail.clean_srcuser(account)
    if not cleaned or len(cleaned) > 254 or any(ord(ch) < 32 for ch in cleaned) or "/" in cleaned:
        raise HTTPException(422, "Cuenta inválida")
    try:
        return APIResponse.ok(
            await mail.account_detail(cleaned, minutes=minutes, include_local=include_local)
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
            )
        )
    except Exception as exc:
        logger.error("mail_events_failed", minutes=minutes, error=str(exc))
        raise HTTPException(502, f"No se pudieron consultar los eventos de mail: {exc}") from exc


@router.get("/compromises")
async def compromises(
    days: int = Query(7, ge=1, le=30),
    include_local: bool = Query(False),
) -> APIResponse:
    try:
        return APIResponse.ok(await mail.compromises(days=days, include_local=include_local))
    except Exception as exc:
        logger.error("mail_compromises_failed", days=days, error=str(exc))
        raise HTTPException(502, f"No se pudieron verificar posibles compromisos: {exc}") from exc


@router.get("/smtp")
async def smtp_postfix(minutes: int = Depends(valid_period)) -> APIResponse:
    try:
        return APIResponse.ok(await mail.smtp_postfix(minutes=minutes))
    except Exception as exc:
        logger.error("mail_smtp_failed", minutes=minutes, error=str(exc))
        raise HTTPException(502, f"No se pudieron consultar las alertas SMTP/Postfix: {exc}") from exc


@router.get("/coverage")
async def coverage(minutes: int = Depends(valid_period)) -> APIResponse:
    try:
        return APIResponse.ok(await mail.coverage(minutes=minutes))
    except Exception as exc:
        logger.error("mail_coverage_failed", minutes=minutes, error=str(exc))
        raise HTTPException(502, f"No se pudo consultar la cobertura de mail: {exc}") from exc
