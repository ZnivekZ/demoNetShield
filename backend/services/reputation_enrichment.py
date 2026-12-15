"""Best-effort, read-only enrichment for the Reputation workbench.

Every provider fails independently. Active remote measurements are exposed as
separate actions so a lookup never submits a scan or spends probe credits.
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import re
import time
from copy import deepcopy
from datetime import datetime, timezone
from urllib.parse import quote, urlsplit, urlunsplit

import httpx

from config import get_settings

HEADERS = {"User-Agent": "NetShield-Facultad/1.0 (security research)"}
TIMEOUT = httpx.Timeout(12.0, connect=5.0)
CACHE_TTL = 600
_CACHE: dict[tuple[str, str], tuple[float, dict]] = {}


def _cached(kind: str, target: str) -> dict | None:
    entry = _CACHE.get((kind, target))
    if entry and time.monotonic() < entry[0]:
        return deepcopy(entry[1])
    return None


def _remember(kind: str, target: str, value: dict) -> dict:
    if len(_CACHE) >= 256:
        oldest = min(_CACHE, key=lambda key: _CACHE[key][0])
        _CACHE.pop(oldest, None)
    sources = value.get("sources", {})
    transient = any(source.get("status") in {"error", "rate_limited", "unconfigured"}
                    for source in sources.values())
    _CACHE[(kind, target)] = (time.monotonic() + (60 if transient else CACHE_TTL), deepcopy(value))
    return value


def _source(status: str, data=None, error: str | None = None) -> dict:
    return {"status": status, "data": data, "error": error,
            "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}


def _unconfigured(key: str) -> dict:
    return _source("unconfigured", error=f"Falta configurar {key}")


async def _request(client: httpx.AsyncClient, method: str, url: str, *, params=None,
                   headers=None, data=None, json=None, follow_redirects=False) -> dict:
    try:
        response = await client.request(method, url, params=params, headers=headers,
                                        data=data, json=json, follow_redirects=follow_redirects)
        if response.status_code == 429:
            return _source("rate_limited", error="Cuota o límite de solicitudes alcanzado")
        if response.status_code == 404:
            return _source("no_data")
        if response.status_code in {401, 403}:
            return _source("error", error="Credencial inválida o acceso denegado")
        response.raise_for_status()
        payload = response.json()
        if isinstance(payload, dict) and payload.get("Error") == "Not found":
            return _source("no_data")
        if isinstance(payload, dict) and payload.get("success") is False:
            message = str(payload.get("message") or "Consulta rechazada")[:160]
            if any(marker in message.lower() for marker in (
                "insufficient credits", "credits exhausted", "quota exceeded", "rate limit exceeded"
            )):
                return _source("rate_limited", error=message)
            return _source("error", error=message)
        if isinstance(payload, dict) and payload.get("query_status") in {"no_result", "no_results", "invalid_search_term"}:
            return _source("no_data")
        return _source("ok", payload)
    except (httpx.HTTPError, ValueError) as exc:
        return _source("error", error=f"{type(exc).__name__}: consulta no disponible")


def _record(result: dict, keys: tuple[str, ...]) -> dict:
    if result["status"] == "ok" and isinstance(result["data"], dict):
        result["data"] = {key: result["data"].get(key) for key in keys
                          if key in result["data"]}
    return result


def normalize_web(raw: str) -> tuple[str, str]:
    value = raw.strip()
    if not value or len(value) > 2048 or any(c.isspace() for c in value):
        raise ValueError("Ingresá una URL o dominio válido")
    if "://" not in value:
        value = "https://" + value
    parsed = urlsplit(value)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("Sólo se aceptan URL HTTP(S) públicas")
    try:
        host = parsed.hostname.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError as exc:
        raise ValueError("Dominio inválido") from exc
    if "." not in host or host.endswith((".local", ".internal", ".localhost")):
        raise ValueError("Se necesita un dominio público")
    if not re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", host):
        raise ValueError("Dominio inválido")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None and not ip.is_global:
        raise ValueError("No se permiten destinos privados o reservados")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Puerto inválido") from exc
    if port not in (None, 80, 443):
        raise ValueError("Sólo se aceptan puertos HTTP(S) estándar")
    netloc = host if port is None else f"{host}:{port}"
    return urlunsplit((parsed.scheme, netloc, parsed.path or "/", parsed.query, "")), host


def normalize_mail(raw: str) -> tuple[str | None, str]:
    value = raw.strip().lower()
    if len(value) > 254 or not value or any(c.isspace() for c in value):
        raise ValueError("Ingresá un correo o dominio válido")
    if "@" in value:
        if value.count("@") != 1 or not value.split("@")[0]:
            raise ValueError("Correo inválido")
        local, domain = value.split("@")
        if len(local) > 64 or not re.fullmatch(r"[a-z0-9.!#$%&'*+/=?^_`{|}~-]+", local):
            raise ValueError("Correo inválido")
    else:
        domain = value
    try:
        domain = domain.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("Dominio inválido") from exc
    if not re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", domain):
        raise ValueError("Dominio inválido")
    return (value if "@" in value else None), domain


async def _dns(client: httpx.AsyncClient, domain: str, kind: str) -> dict:
    result = await _request(client, "GET", "https://dns.google/resolve",
                            params={"name": domain, "type": kind})
    result = _record(result, ("Status", "Answer", "AD", "Comment"))
    if result["status"] == "ok" and (result["data"].get("Status") != 0 or not result["data"].get("Answer")):
        result["status"] = "no_data"
    return result


async def _threatfox(client: httpx.AsyncClient, term: str, key: str) -> dict:
    if not key:
        return _unconfigured("THREATFOX_AUTH_KEY")
    result = await _request(client, "POST", "https://threatfox-api.abuse.ch/api/v1/",
                            headers={"Auth-Key": key},
                            json={"query": "search_ioc", "search_term": term})
    return _record(result, ("query_status", "data"))


async def _phishtank(client: httpx.AsyncClient, url: str, key: str) -> dict:
    result = await _request(client, "POST", "https://checkurl.phishtank.com/checkurl/",
                            headers={"User-Agent": "phishtank/netshield-facultad"},
                            data={"url": url, "format": "json", **({"app_key": key} if key else {})})
    if not key and result["error"] == "Credencial inválida o acceso denegado":
        result["error"] = "PhishTank rechazó la consulta anónima desde este servidor"
    return result


async def ip_context(raw: str) -> dict:
    ip = str(ipaddress.ip_address(raw.strip()))
    if not ipaddress.ip_address(ip).is_global:
        return {"target": ip, "sources": {}, "note": "IP no pública: sin consulta externa"}
    if cached := _cached("ip", ip):
        return cached
    cfg = get_settings()
    async with httpx.AsyncClient(timeout=TIMEOUT, headers=HEADERS) as client:
        calls = {
            "internetdb": _request(client, "GET", f"https://internetdb.shodan.io/{ip}"),
            "ripe": _request(client, "GET", "https://stat.ripe.net/data/network-info/data.json",
                             params={"resource": ip}),
            "ipqualityscore": _request(client, "GET",
                f"https://www.ipqualityscore.com/api/json/ip/{cfg.ipqualityscore_api_key}/{ip}")
                if cfg.ipqualityscore_api_key else asyncio.sleep(0, result=_unconfigured("IPQUALITYSCORE_API_KEY")),
            "otx": _request(client, "GET", f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general",
                headers={"X-OTX-API-KEY": cfg.otx_api_key})
                if cfg.otx_api_key and ":" not in ip else asyncio.sleep(0, result=(
                    _source("no_data", error="OTX IPv4 no admite esta dirección") if ":" in ip
                    else _unconfigured("OTX_API_KEY"))),
            "threatfox": _threatfox(client, ip, cfg.threatfox_auth_key),
        }
        values = await asyncio.gather(*calls.values())
    sources = dict(zip(calls, values))
    sources["internetdb"] = _record(sources["internetdb"], ("ip", "ports", "hostnames", "cpes", "vulns", "tags"))
    sources["ipqualityscore"] = _record(sources["ipqualityscore"],
        ("success", "fraud_score", "proxy", "vpn", "tor", "bot_status", "recent_abuse", "ISP", "country_code"))
    sources["ripe"] = _record(sources["ripe"], ("data",))
    sources["otx"] = _record(sources["otx"], ("pulse_info", "reputation", "country_name", "asn"))
    return _remember("ip", ip, {"target": ip, "sources": sources})


async def web_lookup(raw: str) -> dict:
    url, domain = normalize_web(raw)
    if cached := _cached("web", url):
        return cached
    cfg = get_settings()
    async with httpx.AsyncClient(timeout=TIMEOUT, headers=HEADERS) as client:
        calls = {
            "safebrowsing": _request(client, "GET", "https://safebrowsing.googleapis.com/v5/urls:search",
                params={"key": cfg.safebrowsing_api_key, "urls": url, "alt": "json"})
                if cfg.safebrowsing_api_key else asyncio.sleep(0, result=_unconfigured("SAFEBROWSING_API_KEY")),
            "phishtank": _phishtank(client, url, cfg.phishtank_app_key),
            "urlhaus": _request(client, "POST", "https://urlhaus-api.abuse.ch/v1/url/",
                headers={"Auth-Key": cfg.urlhaus_auth_key}, data={"url": url})
                if cfg.urlhaus_auth_key else asyncio.sleep(0, result=_unconfigured("URLHAUS_AUTH_KEY")),
            "threatfox": _threatfox(client, url, cfg.threatfox_auth_key),
            "urlscan": _request(client, "GET", "https://urlscan.io/api/v1/search/",
                params={"q": f"page.domain:{domain}", "size": 5},
                headers={"API-Key": cfg.urlscan_api_key} if cfg.urlscan_api_key else None),
            "rdap": _request(client, "GET", f"https://rdap.org/domain/{domain}", follow_redirects=True),
            "a": _dns(client, domain, "A"),
            "aaaa": _dns(client, domain, "AAAA"),
        }
        values = await asyncio.gather(*calls.values())
    sources = dict(zip(calls, values))
    sources["safebrowsing"] = _record(sources["safebrowsing"], ("threats", "cacheDuration"))
    sources["phishtank"] = _record(sources["phishtank"], ("results", "meta"))
    sources["urlhaus"] = _record(sources["urlhaus"], ("query_status", "url_status", "threat", "tags", "date_added"))
    sources["urlscan"] = _record(sources["urlscan"], ("results", "total", "search_date_limit_days"))
    if sources["urlscan"]["status"] == "ok":
        sources["urlscan"]["data"]["results"] = [
            {"task": row.get("task"), "page": row.get("page"), "result": row.get("result")}
            for row in (sources["urlscan"]["data"].get("results") or [])[:5] if isinstance(row, dict)]
    sources["rdap"] = _record(sources["rdap"], ("ldhName", "events", "nameservers", "entities", "status"))
    return _remember("web", url, {"target": url, "domain": domain, "sources": sources})


async def mail_lookup(raw: str) -> dict:
    address, domain = normalize_mail(raw)
    if cached := _cached("mail", address or domain):
        return cached
    cfg = get_settings()
    async with httpx.AsyncClient(timeout=TIMEOUT, headers=HEADERS) as client:
        calls = {
            "mx": _dns(client, domain, "MX"),
            "spf": _dns(client, domain, "TXT"),
            "dmarc": _dns(client, f"_dmarc.{domain}", "TXT"),
            "mta_sts": _dns(client, f"_mta-sts.{domain}", "TXT"),
            "disify": _request(client, "GET", (f"https://disify.com/api/email/{quote(address, safe='')}"
                if address else f"https://disify.com/api/domain/{domain}"),
                headers={"X-Api-Key": cfg.disify_api_key} if cfg.disify_api_key else None),
        }
        if address:
            calls.update({
                "ipqualityscore": _request(client, "GET",
                    f"https://www.ipqualityscore.com/api/json/email/{cfg.ipqualityscore_api_key}/{quote(address, safe='')}")
                    if cfg.ipqualityscore_api_key else asyncio.sleep(0, result=_unconfigured("IPQUALITYSCORE_API_KEY")),
                "xposedornot": _request(client, "GET", f"https://api.xposedornot.com/v1/check-email/{quote(address, safe='')}"),
                "gravatar": _request(client, "GET", "https://api.gravatar.com/v3/profiles/" +
                    hashlib.sha256(address.encode()).hexdigest(),
                    headers={"Authorization": f"Bearer {cfg.gravatar_api_key}"} if cfg.gravatar_api_key else None),
                "github": _request(client, "GET", "https://api.github.com/search/users",
                    params={"q": f"{address} in:email", "per_page": 5}),
            })
        values = await asyncio.gather(*calls.values())
    sources = dict(zip(calls, values))
    for name, marker in (("spf", "v=spf1"), ("dmarc", "v=DMARC1"), ("mta_sts", "v=STSv1")):
        source = sources[name]
        if source["status"] == "ok" and isinstance(source["data"], dict):
            answers = [row for row in (source["data"].get("Answer") or [])
                       if marker.lower() in str(row.get("data", "")).lower()]
            source["data"]["Answer"] = answers
            if not answers:
                source["status"] = "no_data"
    for name, keys in {
        "disify": ("format", "domain", "disposable", "dns", "mx", "confidence", "signals"),
        "ipqualityscore": ("success", "fraud_score", "recent_abuse", "disposable", "leaked", "valid", "deliverability"),
        "xposedornot": ("breaches", "status"),
        "gravatar": ("profile_url", "display_name", "description", "links", "avatar_url"),
        "github": ("total_count", "items"),
    }.items():
        if name in sources:
            sources[name] = _record(sources[name], keys)
    if "github" in sources and sources["github"]["status"] == "ok":
        sources["github"]["data"]["items"] = [
            {"login": row.get("login"), "html_url": row.get("html_url")}
            for row in (sources["github"]["data"].get("items") or [])[:5] if isinstance(row, dict)]
    return _remember("mail", address or domain,
        {"target": address or domain, "domain": domain, "mode": "email" if address else "domain",
         "sources": sources})


async def urlscan_submit(raw: str) -> dict:
    url, _ = normalize_web(raw)
    cfg = get_settings()
    if not cfg.urlscan_api_key:
        return _unconfigured("URLSCAN_API_KEY")
    async with httpx.AsyncClient(timeout=TIMEOUT, headers=HEADERS) as client:
        return _record(await _request(client, "POST", "https://urlscan.io/api/v1/scan/",
            headers={"API-Key": cfg.urlscan_api_key}, json={"url": url, "visibility": "unlisted"}),
            ("uuid", "result", "api", "visibility", "message"))


async def urlscan_result(scan_id: str) -> dict:
    if not re.fullmatch(r"[0-9a-fA-F-]{36}", scan_id):
        raise ValueError("ID de escaneo inválido")
    cfg = get_settings()
    headers = {"API-Key": cfg.urlscan_api_key} if cfg.urlscan_api_key else None
    async with httpx.AsyncClient(timeout=TIMEOUT, headers=HEADERS) as client:
        return _record(await _request(client, "GET", f"https://urlscan.io/api/v1/result/{scan_id}/",
            headers=headers), ("task", "page", "verdicts", "stats", "lists"))


async def observatory_scan(raw: str) -> dict:
    _, domain = normalize_web(raw)
    async with httpx.AsyncClient(timeout=httpx.Timeout(30.0), headers=HEADERS) as client:
        return _record(await _request(client, "POST", "https://observatory-api.mdn.mozilla.net/api/v2/scan",
            params={"host": domain}),
            ("grade", "score", "scanned_at", "status_code", "tests_failed", "tests_passed", "details_url", "error"))


async def globalping_start(target: str, kind: str, locations: list[str]) -> dict:
    if kind not in {"ping", "traceroute", "mtr", "dns", "http"}:
        raise ValueError("Tipo de medición no válido")
    measurement_options = None
    if kind == "http":
        url, target = normalize_web(target)
        parsed = urlsplit(url)
        request = {"method": "GET", "path": parsed.path or "/"}
        if parsed.query:
            request["query"] = parsed.query
        measurement_options = {"protocol": parsed.scheme.upper(), "request": request}
        if parsed.port:
            measurement_options["port"] = parsed.port
    elif kind == "dns":
        _, target = normalize_mail(target)
    else:
        try:
            address = ipaddress.ip_address(target)
        except ValueError:
            _, target = normalize_mail(target)
        else:
            if not address.is_global:
                raise ValueError("La medición requiere una IP pública")
            target = str(address)
    if not locations or len(locations) > 3 or not all(re.fullmatch(r"[\w .,-]{2,60}", x) for x in locations):
        raise ValueError("Elegí hasta tres ubicaciones válidas")
    cfg = get_settings()
    headers = {"Authorization": f"Bearer {cfg.globalping_api_token}"} if cfg.globalping_api_token else None
    payload = {"type": kind, "target": target, "limit": len(locations) or 1,
               "locations": [{"magic": item} for item in locations]}
    if measurement_options:
        payload["measurementOptions"] = measurement_options
    # Globalping accepts location strings as `magic` selectors.
    async with httpx.AsyncClient(timeout=TIMEOUT, headers=HEADERS) as client:
        return _record(await _request(client, "POST", "https://api.globalping.io/v1/measurements",
            headers=headers, json=payload), ("id", "status", "createdAt"))


async def globalping_result(measurement_id: str) -> dict:
    if not re.fullmatch(r"[A-Za-z0-9_-]{6,64}", measurement_id):
        raise ValueError("Medición inválida")
    async with httpx.AsyncClient(timeout=TIMEOUT, headers=HEADERS) as client:
        return _record(await _request(client, "GET", f"https://api.globalping.io/v1/measurements/{measurement_id}"),
                       ("id", "status", "results", "createdAt", "type", "target"))
