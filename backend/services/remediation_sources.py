"""Bounded, read-only public CVE context for technical remediation guidance."""

from __future__ import annotations

import re
from html.parser import HTMLParser
from urllib.parse import urlparse

import httpx

from services.cisa_kev_service import get_cisa_kev_service

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
VENDOR_HOSTS = frozenset({
    "security-tracker.debian.org", "www.debian.org", "ubuntu.com",
    "access.redhat.com", "msrc.microsoft.com", "learn.microsoft.com",
    "httpd.apache.org", "www.php.net", "www.kernel.org",
    "chromium.org", "www.chromium.org",
})
CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$")


class _VisibleText(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.parts: list[str] = []
        self.hidden = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in ("script", "style", "noscript"):
            self.hidden += 1

    def handle_endtag(self, tag: str) -> None:
        if tag in ("script", "style", "noscript") and self.hidden:
            self.hidden -= 1

    def handle_data(self, data: str) -> None:
        if not self.hidden and data.strip():
            self.parts.append(data.strip())


def _vendor_url(url: str) -> bool:
    try:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        return parsed.scheme == "https" and parsed.port in (None, 443) and host in VENDOR_HOSTS
    except ValueError:
        return False


async def _vendor_excerpt(client: httpx.AsyncClient, url: str, cve_id: str) -> str:
    if not _vendor_url(url):
        return ""
    try:
        async with client.stream("GET", url, follow_redirects=False) as response:
            response.raise_for_status()
            if "text/html" not in response.headers.get("content-type", ""):
                return ""
            chunks = bytearray()
            async for chunk in response.aiter_bytes():
                chunks.extend(chunk)
                if len(chunks) >= 65_536:
                    break
        parser = _VisibleText()
        parser.feed(chunks.decode("utf-8", errors="replace"))
        text = re.sub(r"\s+", " ", " ".join(parser.parts))
        position = text.lower().find(cve_id.lower())
        return text[max(0, position - 250): position + 1750] if position >= 0 else ""
    except (httpx.HTTPError, ValueError):
        return ""


async def fetch_nvd_record(client: httpx.AsyncClient, cve_id: str) -> dict | None:
    response = await client.get(NVD_API, params={"cveId": cve_id})
    response.raise_for_status()
    body = response.json()
    if body.get("totalResults") == 0:
        return None
    for entry in body.get("vulnerabilities") or []:
        record = entry.get("cve") or {}
        if record.get("id") == cve_id:
            return record
    raise ValueError("NVD did not return the requested ID")


def vendor_advisories(cve: dict) -> list[str]:
    return [r["url"] for r in cve.get("references", [])
            if _vendor_url(r.get("url", "")) and
            any(tag in (r.get("tags") or []) for tag in ("Vendor Advisory", "Patch"))]


async def get_remediation_context(cve_id: str) -> dict:
    """Return official catalog/NVD facts and bounded vendor text when available."""
    cve_id = cve_id.strip().upper()
    if not CVE_PATTERN.fullmatch(cve_id):
        return {"cve_id": cve_id, "sources": [], "guidance": ""}

    sources: list[dict] = []
    kev = get_cisa_kev_service()
    entry = kev.entries_by_cve().get(cve_id) if kev.is_loaded() else None
    if entry:
        sources.append({
            "kind": "cisa_kev", "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            "text": str(entry.get("requiredAction") or "")[:1200],
            "date_added": entry.get("dateAdded"),
        })

    async with httpx.AsyncClient(timeout=6.0, follow_redirects=False) as client:
        try:
            cve = await fetch_nvd_record(client, cve_id)
            if not cve:
                return {"cve_id": cve_id, "sources": sources}
            descriptions = cve.get("descriptions") or []
            description = next((d.get("value", "") for d in descriptions if d.get("lang") == "en"), "")
            sources.append({"kind": "nvd", "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                            "published": cve.get("published"), "last_modified": cve.get("lastModified"),
                            "text": description[:1500]})
            for url in vendor_advisories(cve)[:2]:
                excerpt = await _vendor_excerpt(client, url, cve_id)
                if excerpt:
                    sources.append({"kind": "vendor_advisory", "url": url, "text": excerpt})
        except (httpx.HTTPError, ValueError, KeyError, TypeError):
            pass

    return {"cve_id": cve_id, "sources": sources}


async def diagnosis_context(cve_id: str) -> dict:
    """Reuse the investigator's cached records, never send agent details to providers."""
    from services.cve_catalogs import get_catalogs

    catalog = await get_catalogs(cve_id)
    links = []
    for src in catalog["sources"]:
        if src["status"] != "found":
            continue
        kind = src["name"]
        body = catalog.get("action") if kind == "CISA KEV" else catalog.get("description")
        links.append({"kind": kind, "url": src["url"], "text": str(body or "")[:800],
                      "checked_at": src["checked_at"]})
    if not any(src["status"] == "rejected" for src in catalog["sources"]):
        for url in catalog["advisories"]:
            if _vendor_url(url):
                links.append({"kind": "Aviso del proveedor", "url": url, "text": ""})
        rules = catalog["rules"]
    else:
        rules = []
    return {"cve_id": cve_id, "sources": links, "rules": rules}


def correction_for_package(snapshot: dict, entries: list[dict], context: dict) -> dict | None:
    """Only publish an exact fix for an unambiguous vendor range and installed DEBs."""
    from services.cve_investigation import _platform, _match_package

    platform, release, code = _platform(snapshot)
    if not platform or not release or not entries or context.get("cve_id") != entries[0]["cve_id"]:
        return None
    versions = set()
    provider = platform.title()
    if not any(s.get("kind") == provider and s.get("url") for s in context.get("sources", [])):
        return None
    for item in entries:
        matching = [rule for rule in context.get("rules", []) if rule["platform"] == platform
                    and rule["name"] == item.get("package")
                    and (rule.get("release") == release or (code and rule.get("codename") == code))]
        if not any(rule["source"] == provider for rule in matching):
            return None
        pkg = {"version": item.get("version"), "architecture": item.get("arch"), "format": item.get("format")}
        for rule in matching:
            if not rule["fixed"] or _match_package(pkg, rule, (snapshot.get("os_arch") or "").lower()) != "potential":
                return None
            versions.add(rule["fixed"])
    return {"provider": provider, "fixed": versions.pop()} if len(versions) == 1 else None
