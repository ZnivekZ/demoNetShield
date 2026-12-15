"""Read-only observability of web proxies through Wazuh Indexer."""
from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, HTTPException, Query

from schemas.common import APIResponse
from services import proxy_observability as proxy

router = APIRouter(prefix="/api/proxies", tags=["Proxies"])
Period = Literal[1, 6, 24, 168]


@router.get("/sources")
async def sources() -> APIResponse:
    try:
        return APIResponse.ok(await proxy.discover_sources())
    except Exception as exc:
        raise HTTPException(502, f"No se pudo consultar la cobertura de proxies: {exc}") from exc


@router.get("/overview")
async def overview(hours: Period = Query(24)) -> APIResponse:
    try:
        return APIResponse.ok(await proxy.overview(hours))
    except Exception as exc:
        raise HTTPException(502, f"No se pudo consultar el tráfico de proxies: {exc}") from exc


@router.get("/sites/{domain}")
async def site_detail(domain: str, hours: Period = Query(24)) -> APIResponse:
    if len(domain) > 253 or "/" in domain or not proxy.domain_name(domain):
        raise HTTPException(422, "Dominio inválido")
    try:
        return APIResponse.ok(await proxy.site_detail(domain, hours))
    except Exception as exc:
        raise HTTPException(502, f"No se pudo consultar el sitio: {exc}") from exc


@router.get("/ips/multi-site")
async def multi_site_ips(hours: Period = Query(24), page: int = Query(1, ge=1),
                         page_size: int = Query(25, ge=1, le=100)) -> APIResponse:
    try:
        return APIResponse.ok(await proxy.multi_site_ips(hours, page, page_size))
    except Exception as exc:
        raise HTTPException(502, f"No se pudieron consultar las IP: {exc}") from exc
