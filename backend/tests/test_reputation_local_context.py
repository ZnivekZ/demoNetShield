"""The Reputation IP panel must receive an IP-filtered local context."""

import unittest
from unittest.mock import AsyncMock, patch

from routers.crowdsec import get_ip_context
from services.wazuh_indexer import WazuhIndexerClient


class _CrowdSec:
    async def get_ip_context_crowdsec(self, ip):
        return {"ip": ip}


class _MikroTik:
    async def get_arp_table(self, ip=None):
        return [{"ip_address": ip, "interface": "ether1"}]

    async def get_address_list(self, name):
        return [{"address": "8.8.8.8", "list": name}]


class _Wazuh:
    async def get_alerts(self, limit=20, src_ip=None):
        return [{"agent_name": "agent-1", "src_ip": src_ip}]


class ReputationLocalContextTests(unittest.IsolatedAsyncioTestCase):
    async def test_hybrid_context_uses_available_methods_and_ip_filter(self):
        response = await get_ip_context("8.8.8.8", _CrowdSec(), _MikroTik(), _Wazuh())
        self.assertTrue(response.success)
        self.assertTrue(response.data["mikrotik"]["in_arp"])
        self.assertTrue(response.data["wazuh"]["available"])
        self.assertEqual(response.data["wazuh"]["alerts_count"], 1)

    async def test_wazuh_failure_is_not_reported_as_zero_alerts(self):
        wazuh = _Wazuh()
        wazuh.get_alerts = AsyncMock(side_effect=RuntimeError("Indexer unavailable"))
        response = await get_ip_context("8.8.8.8", _CrowdSec(), _MikroTik(), wazuh)
        self.assertTrue(response.success)
        self.assertFalse(response.data["wazuh"]["available"])
        self.assertIsNone(response.data["wazuh"]["alerts_count"])

    async def test_indexer_filters_alerts_by_source_ip(self):
        indexer = WazuhIndexerClient()
        with patch.object(indexer, "is_configured", return_value=True), \
             patch.object(indexer, "_search", new_callable=AsyncMock, return_value=[]) as search:
            await indexer.get_alerts(limit=20, src_ip="8.8.8.8")

        filters = search.call_args.kwargs["query"]["bool"]["must"]
        self.assertIn({"bool": {"should": [
            {"term": {"data.srcip": "8.8.8.8"}},
            {"term": {"data.src_ip": "8.8.8.8"}},
            {"term": {"src_ip": "8.8.8.8"}},
        ], "minimum_should_match": 1}}, filters)


if __name__ == "__main__":
    unittest.main()
