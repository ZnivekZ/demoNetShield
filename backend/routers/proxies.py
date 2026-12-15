"""Read-only observability of web proxies through Wazuh Indexer."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query

from schemas.common import APIResponse
from services import proxy_observability as proxy

router = APIRouter(prefix="/api/proxies", tags=["Proxies"])
PERIODS = (1, 6, 24, 168)


async def valid_period(hours: int = Query(24)) -> int:
    if hours not in PERIODS:
        raise HTTPException(422, "Período inválido: elegí 1, 6, 24 o 168 horas")
    return hours


@router.get("/sources")
async def sources() -> APIResponse:
    try:
        return APIResponse.ok(await proxy.discover_sources())
    except Exception as exc:
        raise HTTPException(502, f"No se pudo consultar la cobertura de proxies: {exc}") from exc


@router.get("/overview")
async def overview(hours: int = Depends(valid_period)) -> APIResponse:
    try:
        return APIResponse.ok(await proxy.overview(hours))
    except Exception as exc:
        raise HTTPException(502, f"No se pudo consultar el tráfico de proxies: {exc}") from exc


@router.get("/sites/{domain}")
async def site_detail(domain: str, hours: int = Depends(valid_period)) -> APIResponse:
    if len(domain) > 253 or "/" in domain or not proxy.domain_name(domain):
        raise HTTPException(422, "Dominio inválido")
    try:
        return APIResponse.ok(await proxy.site_detail(domain, hours))
    except Exception as exc:
        raise HTTPException(502, f"No se pudo consultar el sitio: {exc}") from exc


@router.get("/ips/multi-site")
async def multi_site_ips(hours: int = Depends(valid_period), page: int = Query(1, ge=1),
                         page_size: int = Query(25, ge=1, le=100)) -> APIResponse:
    try:
        return APIResponse.ok(await proxy.multi_site_ips(hours, page, page_size))
    except Exception as exc:
        raise HTTPException(502, f"No se pudieron consultar las IP: {exc}") from exc
