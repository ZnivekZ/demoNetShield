"""Read-only observability of web proxies through Wazuh Indexer."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query

from schemas.common import APIResponse
from services import proxy_observability as proxy

router = APIRouter(prefix="/api/proxies", tags=["Proxies"])
LEGACY_HOURS = (1, 6, 24, 168)
MAX_MINUTES = 7 * 24 * 60


async def valid_period(minutes: int | None = Query(None),
                       hours: int | None = Query(None)) -> int:
    if minutes is not None and hours is not None:
        raise HTTPException(422, "Elegí minutos u horas, no ambos")
    if hours is not None:
        if hours not in LEGACY_HOURS:
            raise HTTPException(422, "Período en horas inválido")
        return hours * 60
    value = 5 if minutes is None else minutes
    if value < 5 or value > MAX_MINUTES:
        raise HTTPException(422, "El período debe estar entre 5 minutos y 7 días")
    return value


@router.get("/sources")
async def sources() -> APIResponse:
    try:
        return APIResponse.ok(await proxy.discover_sources())
    except Exception as exc:
        raise HTTPException(502, f"No se pudo consultar la cobertura de proxies: {exc}") from exc


@router.get("/catalog")
async def catalog() -> APIResponse:
    try:
        return APIResponse.ok(await proxy.site_catalog())
    except Exception as exc:
        raise HTTPException(502, f"No se pudo consultar el catálogo de sitios: {exc}") from exc


@router.get("/overview")
async def overview(minutes: int = Depends(valid_period)) -> APIResponse:
    try:
        return APIResponse.ok(await proxy.overview(minutes))
    except Exception as exc:
        raise HTTPException(502, f"No se pudo consultar el tráfico de proxies: {exc}") from exc


@router.get("/sites/{domain}")
async def site_detail(domain: str, minutes: int = Depends(valid_period)) -> APIResponse:
    if len(domain) > 253 or "/" in domain or not proxy.domain_name(domain):
        raise HTTPException(422, "Dominio inválido")
    try:
        return APIResponse.ok(await proxy.site_detail(domain, minutes))
    except Exception as exc:
        raise HTTPException(502, f"No se pudo consultar el sitio: {exc}") from exc


@router.get("/ips/multi-site")
async def multi_site_ips(minutes: int = Depends(valid_period), page: int = Query(1, ge=1),
                         page_size: int = Query(25, ge=1, le=100)) -> APIResponse:
    try:
        return APIResponse.ok(await proxy.multi_site_ips(minutes, page, page_size))
    except Exception as exc:
        raise HTTPException(502, f"No se pudieron consultar las IP: {exc}") from exc
