"""Read-only public metadata by exact CVE. No endpoint data leaves NetShield."""

import asyncio
from datetime import datetime, timezone
from html import unescape
from urllib.parse import parse_qs, urlparse

import httpx
from cachetools import TTLCache

from services.cisa_kev_service import get_cisa_kev_service, REFRESH_HOURS
from services.package_inventory import scan_time
from services.remediation_sources import CVE_PATTERN, fetch_nvd_record, vendor_advisories

CTI = "https://cti.wazuh.com/vulnerabilities/cves/"
OSV = "https://api.osv.dev/v1/vulns/"
KEV = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
_cache = TTLCache(maxsize=48, ttl=900)
_public_slots = asyncio.Semaphore(4)


async def _document(client, source, cve_id):
    if source == "NVD":
        return await fetch_nvd_record(client, cve_id)
    is_cti = source == "Wazuh CTI"
    key = f"{source.upper()}-{cve_id}"
    url = CTI + cve_id + "/json5" if is_cti else OSV + key
    response = await client.get(url)
    if response.status_code == 404:
        return None
    response.raise_for_status()
    data = response.json()
    if is_cti:
        if data["cveMetadata"]["cveId"] != cve_id:
            raise ValueError("Unexpected CTI record")
    elif data.get("id") != key:
        raise ValueError("Unexpected OSV record")
    return data


async def _lookup(client, source, cve_id):
    key = (source, cve_id)
    if key in _cache:
        return _cache[key]
    try:
        async with _public_slots:
            record = await asyncio.wait_for(_document(client, source, cve_id), 12)
        status = "found" if record else "missing"
        if record and (record.get("withdrawn") or record.get("vulnStatus") == "Rejected"
                       or (record.get("cveMetadata") or {}).get("state") == "REJECTED"):
            status, record = "rejected", None
    except (ValueError, KeyError, TypeError, AttributeError, httpx.HTTPError, TimeoutError):
        status, record = "unavailable", None
    result = (status, record or {}, datetime.now(timezone.utc).isoformat())
    if status != "unavailable":
        _cache[key] = result
    return result


async def _kev(cve_id):
    service = get_cisa_kev_service()
    try:
        await asyncio.wait_for(service.refresh() if service.is_loaded() else service.initialize(), 10)
    except (TimeoutError, httpx.HTTPError):
        pass
    stamp = service.last_updated()
    updated = scan_time(stamp)
    entry = service.entries_by_cve().get(cve_id)
    fresh = updated and 0 <= (datetime.now(timezone.utc) - updated).total_seconds() < REFRESH_HOURS * 3600
    status = "found" if entry else "missing" if fresh and service.is_loaded() else "unavailable"
    return {"name": "CISA KEV", "url": KEV, "status": status, "checked_at": stamp,
            "updated_at": (entry or {}).get("dateAdded")}, (entry or {}).get("requiredAction")


def _osv_rules(record, provider):
    for item in record.get("affected", []):
        package = item.get("package", {})
        ecosystem = package.get("ecosystem", "").split(":")
        if not ecosystem or ecosystem[0] != provider:
            continue
        release = next((part for part in ecosystem if part[:1].isdigit()), "")
        if not release:
            continue
        # A source package is not necessarily the name of any installed binary.
        binaries = (item.get("ecosystem_specific") or {}).get("binaries") or []
        names = {b["binary_name"] for b in binaries if isinstance(b, dict) and b.get("binary_name")}
        if not names and package.get("name"):
            names.add(package["name"])
        qualifiers = parse_qs(urlparse(package.get("purl") or "").query)
        arch = qualifiers.get("arch", ["source"])[0]
        ranges = item.get("ranges") or []
        if len(ranges) != 1 or ranges[0].get("type") != "ECOSYSTEM":
            continue
        events = ranges[0].get("events", [])
        if not events or len(events) > 2 or "introduced" not in events[0]:
            continue
        if len(events) == 2 and "fixed" not in events[1]:
            continue
        for name in sorted(names):
            yield {"name": name, "platform": provider.lower(), "release": release, "source": provider,
                   "arch": None if arch == "source" else arch, "start": events[0]["introduced"],
                   "fixed": events[-1].get("fixed"), "versions": item.get("versions") or []}


def _cti_rules(containers):
    for block in containers.get("adp", []):
        for item in block.get("affected", []):
            platform = {"canonical": "ubuntu", "debian": "debian"}.get(item.get("vendor"))
            versions = item.get("versions", [])
            if not platform or not item.get("product") or len(versions) != 1:
                continue
            v = versions[0]
            if (v.get("status") != "affected" or v.get("changes") or not v.get("lessThan")
                    or not v.get("version") or v.get("versionType") not in ("deb", "custom")):
                continue
            for code in item.get("platforms", []):
                yield {"name": item["product"], "platform": platform, "codename": code,
                       "start": v["version"], "fixed": v["lessThan"], "source": "Wazuh CTI",
                       "arch": None, "versions": []}


def _products(nvd, cna):
    products = set()
    for item in cna.get("affected", []):
        if item.get("product"):
            products.add(item["product"])
    for config in nvd.get("configurations", []):
        for node in config.get("nodes", []):
            for match in node.get("cpeMatch", []):
                fields = match.get("criteria", "").split(":")
                if match.get("vulnerable") and len(fields) >= 5:
                    products.add(fields[4].replace("_", " "))
    return sorted(products)


async def get_catalogs(cve_id: str) -> dict:
    if not CVE_PATTERN.fullmatch(cve_id):
        raise ValueError("Identificador de CVE inválido")
    urls = {"NVD": "https://nvd.nist.gov/vuln/detail/" + cve_id, "Wazuh CTI": CTI + cve_id,
            "Ubuntu": "https://osv.dev/vulnerability/UBUNTU-" + cve_id,
            "Debian": "https://osv.dev/vulnerability/DEBIAN-" + cve_id}
    async with httpx.AsyncClient(timeout=10, follow_redirects=False) as client:
        *results, kev = await asyncio.gather(*(_lookup(client, name, cve_id) for name in urls),
                                            _kev(cve_id), return_exceptions=True)
    records, sources, rules = {}, [], []
    for (name, url), result in zip(urls.items(), results):
        status, record, stamp = result if not isinstance(result, Exception) else ("unavailable", {}, None)
        meta = record.get("cveMetadata") or {}
        updated = record.get("lastModified") or meta.get("dateUpdated") or record.get("modified")
        try:
            if name in ("Ubuntu", "Debian"):
                rules.extend(list(_osv_rules(record, name)))
            elif name == "Wazuh CTI":
                rules.extend(list(_cti_rules(record.get("containers") or {})))
        except (TypeError, AttributeError, KeyError, ValueError):
            status, record = "unavailable", {}
        records[name] = record
        sources.append({"name": name, "url": url, "status": status, "checked_at": stamp, "updated_at": updated})
    if isinstance(kev, Exception):
        kev = ({"name": "CISA KEV", "url": KEV, "status": "unavailable", "checked_at": None, "updated_at": None}, None)
    sources.append(kev[0])
    nvd, cti = records["NVD"], records["Wazuh CTI"]
    cna = (cti.get("containers") or {}).get("cna", {})
    descriptions = (nvd.get("descriptions") or []) + (cna.get("descriptions") or [])
    description = next((d["value"] for lang in ("es", "en") for d in descriptions
                        if d.get("lang") == lang and d.get("value")), None)
    metrics = nvd.get("metrics") or {}
    score = next((m["cvssData"] for kind in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2")
                  for m in metrics.get(kind, []) if m.get("cvssData")), {})
    advisories = vendor_advisories(nvd)
    for name, url in (("Ubuntu", "https://ubuntu.com/security/"),
                      ("Debian", "https://security-tracker.debian.org/tracker/")):
        if records[name]:
            advisories.append(url + cve_id)
    return {
        "sources": sources, "rules": rules, "action": kev[1],
        "description": unescape(description or records["Ubuntu"].get("details") or records["Debian"].get("details") or "") or None,
        "published": nvd.get("published") or (cti.get("cveMetadata") or {}).get("datePublished"),
        "severity": score.get("baseSeverity"), "score": score.get("baseScore"),
        "products": _products(nvd, cna) or sorted({r["name"] for r in rules}),
        "advisories": list(dict.fromkeys(advisories)),
    }
