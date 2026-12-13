"""The acceptance probe must keep lab data out of its report and use bounded reads."""

import json
from types import SimpleNamespace
from unittest import IsolatedAsyncioTestCase
from unittest.mock import AsyncMock, patch

from evaluation import validate_mikrotik_lab as probe


class LabValidationTests(IsolatedAsyncioTestCase):
    async def test_routeros_probe_only_reports_counts_and_preview_field_names(self):
        fake = SimpleNamespace(
            _connected=True,
            connect=AsyncMock(),
            disconnect=AsyncMock(),
            get_log_snapshot=AsyncMock(return_value=[{
                ".id": "*1", "time": "12:00:00", "topics": "system,error",
                "message": "password=secret-123 from 192.0.2.1",
            }]),
            get_interfaces=AsyncMock(return_value=[{"name": "secret-interface"}]),
            get_routes=AsyncMock(return_value=[]),
            get_dhcp_clients=AsyncMock(return_value=[]),
            get_pppoe_clients=AsyncMock(return_value=[]),
            get_dns_settings=AsyncMock(return_value={"servers": "192.0.2.53"}),
        )
        settings = SimpleNamespace(mikrotik_host="192.0.2.2", mikrotik_port=8728,
                                   mikrotik_log_timezone="America/Argentina/Buenos_Aires")

        with patch.object(probe, "get_mikrotik_service", return_value=fake):
            report = await probe.routeros_probe(settings)

        self.assertEqual(report["logs"]["count"], 1)
        self.assertIn("message", report["logs"]["wazuh_preview_fields"])
        self.assertEqual(report["interfaces"]["count"], 1)
        self.assertEqual(report["dns_settings"], {"status": "ok", "present": True})
        self.assertNotIn("secret-123", json.dumps(report))
        self.assertNotIn("192.0.2.1", json.dumps(report))
        self.assertNotIn("secret-interface", json.dumps(report))
        fake.disconnect.assert_awaited_once()

    async def test_indexer_probe_counts_scoped_alerts_without_fetching_documents(self):
        captured = {}

        async def fake_search(index, body):
            captured["index"] = index
            captured["body"] = body
            return {"hits": {"total": {"value": 3, "relation": "eq"}, "hits": []}}

        indexer = SimpleNamespace(close=AsyncMock())
        settings = SimpleNamespace(fibot_alert_time_field="timestamp",
                                   mikrotik_host="192.0.2.2", mikrotik_port=8728)

        with patch.object(probe, "index_search", side_effect=fake_search), \
             patch.object(probe, "get_indexer_client", return_value=indexer):
            report = await probe.indexer_probe(settings, "007", 15)

        self.assertEqual(report, {"status": "ok", "alert_count": 3, "count_exact": True,
                                  "window_minutes": 15})
        self.assertEqual(captured["body"]["size"], 0)
        self.assertIs(captured["body"]["_source"], False)
        filters = captured["body"]["query"]["bool"]["filter"]
        self.assertIn({"terms": {"agent.id": ["007"]}}, filters)
        self.assertIn({"term": {"data.router": "192.0.2.2:8728"}}, filters)
        self.assertIn({"terms": {"rule.id": list(probe.MIKROTIK_ALERT_RULE_IDS)}}, filters)
        indexer.close.assert_awaited_once()
