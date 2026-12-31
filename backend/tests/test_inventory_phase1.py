"""Offline regression tests for Wazuh inventory completeness, filters and export."""

import asyncio
import csv
import io
import os
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

os.environ.setdefault("JWT_SECRET_KEY", "0123456789abcdef0123456789abcdef")

from routers.wazuh import export_vulnerabilities, get_active_cve_inventory
from services.package_inventory import PackageInventory
from services.wazuh_indexer import WazuhIndexerClient


def page(items, total):
    return {"data": {"affected_items": items, "total_affected_items": total}}


def packages(count, hours=0):
    stamp = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()
    return [{"name": f"package-{i}", "version": "1", "scan": {"time": stamp}} for i in range(count)]


class PackageInventoryTests(unittest.IsolatedAsyncioTestCase):
    async def test_reads_past_50_and_short_pages_and_reuses_snapshot(self):
        rows = packages(551)
        request = AsyncMock(side_effect=[page(rows[:50], 551), page(rows[50:550], 551), page(rows[550:], 551)])
        service = PackageInventory(request, 3600)
        a, b = await asyncio.gather(service.get("001"), service.get("001"))
        self.assertEqual(a, b)
        self.assertEqual([call.kwargs["params"]["offset"] for call in request.await_args_list], [0, 50, 550])
        self.assertEqual(a["packages"][-1]["name"], "package-550")
        self.assertEqual(a["packages_received"], a["packages_expected"])
        self.assertEqual(a["packages_status"], "current")
        self.assertNotEqual(a["packages_scanned_at"], a["packages_checked_at"])

    async def test_partial_and_failed_requests_never_reused_as_clean(self):
        request = AsyncMock(side_effect=[page(packages(2), 3), TimeoutError(), TimeoutError(), page(packages(1), 1)])
        service = PackageInventory(request, 3600)
        partial = await service.get("002")
        self.assertEqual(partial["packages_status"], "partial")
        self.assertEqual((partial["packages_received"], partial["packages_expected"]), (2, 3))
        self.assertTrue(partial["packages_error"])
        missing = await service.get("002")
        self.assertEqual(missing["packages_status"], "unavailable")
        self.assertIsNone(missing["packages_count"])
        self.assertEqual((await service.get("002"))["packages_status"], "current")

    async def test_bad_pages_and_unverifiable_dates(self):
        first = page(packages(1), 2)
        for pages, status in [
            ([first, first], "partial"), ([first, page([], 2)], "partial"),
            ([first, page(packages(1), 3)], "partial"), ([{}], "unavailable"),
            ([page([{"name": "unknown"}], 1)], "unknown"), ([page([], 0)], "unknown"),
            ([page(packages(1, hours=3), 1)], "stale"),
            ([page(packages(1) + packages(1, hours=1), 2)], "partial"),
        ]:
            with self.subTest(pages=pages):
                service = PackageInventory(AsyncMock(side_effect=pages), 3600)
                self.assertEqual((await service.get("003"))["packages_status"], status)

    async def test_bounds_parallel_reads_and_expires_cache(self):
        active = peak = calls = 0

        async def request(*args, **kwargs):
            nonlocal active, peak, calls
            calls += 1
            active += 1
            peak = max(peak, active)
            await asyncio.sleep(0.001)
            active -= 1
            return page(packages(1), 1)

        service = PackageInventory(request, 3600)
        with patch("services.package_inventory.monotonic", return_value=10):
            await asyncio.gather(*(service.get(str(i)) for i in range(12)))
            await service.get("1")
        self.assertLessEqual(peak, 4)
        self.assertEqual(calls, 12)
        with patch("services.package_inventory.monotonic", return_value=71):
            await service.get("1")
        self.assertEqual(calls, 13)


class InventoryRouteTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        one = {"cve_id": "CVE-2026-1234", "agent_id": "001", "agent_name": "linux",
               "package_name": "foo", "package_version": "1", "severity": "high"}
        self.indexer = SimpleNamespace(get_current_vulnerability_findings=AsyncMock(return_value=[
            one, one, {**one, "package_version": "2"},
            {**one, "agent_id": "002", "agent_name": "windows", "package_name": "bar", "severity": "critical"},
            {**one, "cve_id": "CVE-2026-5555"}, {**one, "cve_id": "CVE-2026-7777", "status": "Solved"},
        ]))
        self.kev = SimpleNamespace(is_loaded=lambda: True, refresh=AsyncMock(), initialize=AsyncMock(),
                                   last_updated=lambda: None, entries_by_cve=lambda: {"CVE-2026-1234": {}})
        self.enterContext(patch("routers.wazuh.get_indexer_client", return_value=self.indexer))
        self.enterContext(patch("routers.wazuh.get_cisa_kev_service", return_value=self.kev))
        self.filters = dict(severity=None, agent_id=None, search=None, kev_only=False)

    async def read(self, **overrides):
        return await get_active_cve_inventory(page=1, page_size=1, include_usage=False,
                                              **{**self.filters, **overrides})

    async def test_totals_span_all_pages_and_csv_uses_same_evidence(self):
        data = (await self.read()).data
        self.assertEqual((data["pagination"]["total"], data["agent_count"], data["finding_count"]), (2, 2, 4))
        self.assertEqual(len(data["items"]), 1)
        self.assertEqual((await self.read(kev_only=True)).data["finding_count"], 3)
        filters = dict(self.filters, kev_only=True, search="foo", severity="high", agent_id="001")
        data = (await self.read(**filters)).data
        self.assertEqual((data["agent_count"], data["finding_count"]), (1, 2))
        self.assertEqual(data["items"][0]["severity"], "high")
        response = await export_vulnerabilities(**filters)
        rows = list(csv.DictReader(io.StringIO(response.body.decode("utf-8-sig")), delimiter=";"))
        self.assertEqual([row["Version"] for row in rows], ["1", "2"])
        self.assertTrue(all(row["CISA KEV"] == "Sí" and row["Agente ID"] == "001" for row in rows))
        self.assertEqual((await self.read(search="windows")).data["finding_count"], 1)

    async def test_csv_preserves_existing_export_limit(self):
        with patch("routers.wazuh.MAX_FETCH", 2):
            self.assertEqual((await export_vulnerabilities(**self.filters)).status_code, 413)

    async def test_unavailable_catalog_and_indexer_are_distinct_from_zero(self):
        self.kev.is_loaded = lambda: False
        self.assertFalse((await self.read(kev_only=True)).success)
        self.assertIsNone((await self.read()).data["items"][0]["is_kev"])
        self.assertEqual((await self.read(search="absent")).data["pagination"]["total"], 0)
        self.indexer.get_current_vulnerability_findings.side_effect = TimeoutError()
        failure = await self.read()
        self.assertFalse(failure.success)
        self.assertIsNone(failure.data)
        self.assertGreaterEqual((await export_vulnerabilities(**self.filters)).status_code, 400)

    async def test_indexer_rejects_missing_index_and_short_scroll(self):
        indexer = WazuhIndexerClient()
        for raw in [{}, {"hits": {"hits": []}}, {"_shards": {"total": 0}, "hits": {"hits": []}},
                    {"hits": {"total": {"value": 2}, "hits": []}},
                    {"timed_out": True, "hits": {"hits": []}}]:
            client = SimpleNamespace(post=AsyncMock(return_value=Mock(json=lambda: raw)))
            with patch.object(indexer, "is_configured", return_value=True), \
                    patch.object(indexer, "_get_client", return_value=client), \
                    patch.object(indexer, "_breaker", Mock(is_open=lambda: False)):
                with self.assertRaises(RuntimeError):
                    await indexer.get_current_vulnerability_findings()
