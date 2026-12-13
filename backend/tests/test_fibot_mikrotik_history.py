"""Historical MikroTik reads for Fibot use only the local, bounded event store."""

import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from pydantic import ValidationError
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from models.mikrotik_log import MikroTikLogCollectorState, MikroTikLogEvent, MikroTikLogGap
from services import fibot
from services.fibot_mikrotik_history import MikroTikLogSearch, read_stored_mikrotik_logs, time_bounds


ANCHOR = datetime(2026, 12, 10, 15, tzinfo=timezone.utc)
ROUTER = "192.0.2.1:8728"


def event(sequence, minute, topics, message, *, occurred=True, router=ROUTER):
    stamp = datetime(2026, 12, 10, 14, minute)
    return MikroTikLogEvent(router_key=router, sequence=sequence, router_log_id=f"*{sequence}",
                            fingerprint=str(sequence), raw_time=f"14:{minute:02d}:00",
                            occurred_at=stamp if occurred else None,
                            received_at=datetime(2026, 12, 10, 14, 59) if not occurred else stamp,
                            topics=topics, message=message, raw_json=json.dumps({"message": message}))


class QueryValidationTests(unittest.TestCase):
    def test_rejects_unsafe_filters_and_ambiguous_intervals(self):
        for args in (
            {"topic": "warning,account"}, {"ip": "192.0.2.1/remove"},
            {"start": ANCHOR.isoformat()}, {"start": "2026-12-10T14:00:00", "end": ANCHOR.isoformat()},
            {"period": "5m", "start": "2026-12-10T14:00:00Z", "end": ANCHOR.isoformat()},
            {"limit": 51},
        ):
            with self.subTest(args=args), self.assertRaises(ValidationError):
                MikroTikLogSearch.model_validate(args)
        self.assertEqual(MikroTikLogSearch(topic=" WARNING ").topic, "warning")

    def test_fibot_offers_separate_historical_tool_without_agents(self):
        request, _, _ = fibot.first_request("¿Qué pasó hace cinco minutos en MikroTik?", [], ANCHOR, [])
        names = {tool["function"]["name"] for tool in request["tools"]}
        self.assertIn("consultar_logs_mikrotik", names)
        self.assertIn("histórico local", request["messages"][0]["content"])

    def test_yesterday_uses_buenos_aires_calendar_boundaries(self):
        start, end = time_bounds(MikroTikLogSearch(period="ayer"), ANCHOR)
        self.assertEqual((start.isoformat(), end.isoformat()),
                         ("2026-12-09T03:00:00", "2026-12-10T03:00:00"))


class LocalHistoryTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(tempdir.cleanup)
        self.engine = create_async_engine(f"sqlite+aiosqlite:///{Path(tempdir.name) / 'history.db'}")
        self.addAsyncCleanup(self.engine.dispose)
        async with self.engine.begin() as connection:
            await connection.run_sync(MikroTikLogEvent.__table__.create)
            await connection.run_sync(MikroTikLogCollectorState.__table__.create)
            await connection.run_sync(MikroTikLogGap.__table__.create)
        self.sessions = async_sessionmaker(self.engine, expire_on_commit=False)
        self.settings = SimpleNamespace(mikrotik_host="192.0.2.1", mikrotik_port=8728,
                                        mikrotik_log_collector_enabled=True, mikrotik_log_retention_days=90)
        async with self.sessions() as db:
            db.add_all([
                event(1, 56, "warning,account", "denied winbox connect from 192.0.2.10"),
                event(2, 57, "warning,account", "denied winbox connect from 192.0.2.1"),
                event(3, 58, "interface,info", "ether1 link down", occurred=False),
                event(4, 40, "interface,info", "ether1 link up"),
                event(1, 58, "warning", "other router event", router="198.51.100.1:8728"),
                MikroTikLogCollectorState(router_key=ROUTER, snapshot_json="[]", last_sequence=4,
                                          last_success_at=datetime(2026, 12, 10, 14, 59),
                                          gap_count=1, last_poll_count=4, last_new_count=1),
                MikroTikLogGap(router_key=ROUTER, detected_at=datetime(2026, 12, 10, 14, 56),
                                previous_count=10, current_count=4, reason="gap"),
            ])
            await db.commit()

    async def search(self, **args):
        return await read_stored_mikrotik_logs(MikroTikLogSearch(**args), ANCHOR,
                                                session_factory=self.sessions, settings=self.settings)

    async def test_time_topic_and_router_scope_with_coverage(self):
        data = await self.search(period="5m", topic="warning", limit=1)
        self.assertEqual(data["total_documents"], 2)
        self.assertEqual(len(data["rows"]), 1)
        self.assertTrue(data["truncated"])
        self.assertEqual(data["window"]["event_at"]["gte"], "2026-12-10T14:55:00Z")
        self.assertEqual(data["coverage"]["gaps_in_window"], 1)
        self.assertIn("huecos", data["scope"])
        self.assertIn("Última lectura correcta", data["scope"])
        self.assertNotIn("raw_json", data["rows"][0])
        self.assertEqual((await self.search(period="5m", topic="warn"))["total_documents"], 0)
        all_recent = await self.search(period="5m")
        self.assertEqual({row["sequence"] for row in all_recent["rows"]}, {1, 2, 3})
        clock_only = next(row for row in all_recent["rows"] if row["sequence"] == 3)
        self.assertEqual(clock_only["time_basis"], "received_at")

    async def test_ip_is_exact_and_does_not_match_longer_address(self):
        data = await self.search(period="5m", ip="192.0.2.1")
        self.assertEqual(data["total_documents"], 1)
        self.assertEqual(data["rows"][0]["sequence"], 2)
        self.assertEqual(data["rows"][0]["srcip"], "192.0.2.1")

    async def test_partial_scan_is_reported(self):
        with patch("services.fibot_mikrotik_history.MAX_IP_CANDIDATES", 1):
            data = await self.search(period="5m", ip="192.0.2.1")
        self.assertFalse(data["coverage"]["count_is_exact"])
        self.assertTrue(data["truncated"])
        self.assertIn("error_parcial", data)

    async def test_empty_store_does_not_claim_no_activity(self):
        self.settings.mikrotik_host = "203.0.113.1"
        data = await self.search(period="5m")
        self.assertEqual(data["total_documents"], 0)
        self.assertIn("No consta ninguna lectura correcta", data["scope"])
        self.assertIn("no prueba ausencia de actividad", data["scope"])

    async def test_window_beyond_retention_is_marked_incomplete(self):
        self.settings.mikrotik_log_retention_days = 1
        data = await self.search(period="7d")
        self.assertFalse(data["coverage"]["within_retention"])
        self.assertIn("anterior a la retención", data["scope"])

    async def test_fibot_executes_history_without_router_or_wazuh_scope(self):
        steps = []

        async def step(label, detail):
            steps.append(label)

        with patch.object(fibot, "read_stored_mikrotik_logs", new_callable=AsyncMock) as reader:
            reader.return_value = await self.search(period="5m", ip="192.0.2.1")
            data = await fibot.execute("consultar_logs_mikrotik", {"period": "5m", "ip": "192.0.2.1"},
                                       [], ANCHOR, step, set())
        reader.assert_awaited_once()
        self.assertEqual(data["total_documents"], 1)
        self.assertEqual(steps, ["Consulta al histórico local de MikroTik", "Respuesta del histórico local"])

    async def test_chat_receives_historical_evidence_without_wazuh_agents(self):
        historical = await self.search(period="5m", topic="warning", ip="192.0.2.1")
        tool_call = {"role": "assistant", "content": None, "tool_calls": [{
            "id": "history-read", "type": "function", "function": {
                "name": "consultar_logs_mikrotik",
                "arguments": json.dumps({"period": "5m", "topic": "warning", "ip": "192.0.2.1"}),
            },
        }]}
        model = AsyncMock(side_effect=[
            (tool_call, {"tokens": 100}),
            ({"role": "assistant", "content": "Hay un acceso rechazado en el histórico local."},
             {"tokens": 80, "finish_reason": "stop"}),
        ])
        settings = SimpleNamespace(fibot_model="openai/gpt-oss-120b", fibot_browser_search=False,
                                   fibot_turn_tokens=18000, fibot_auto_model=False,
                                   fibot_model_attempts=8, groq_api_key="fake")
        step = AsyncMock()
        save = AsyncMock()
        with patch.object(fibot, "get_settings", return_value=settings), \
             patch.object(fibot.fibot_cloudflare, "configured", return_value=False), \
             patch.object(fibot, "ask_groq", model), \
             patch.object(fibot, "read_stored_mikrotik_logs", new_callable=AsyncMock,
                          return_value=historical):
            status, answer = await fibot.investigate("¿Hubo accesos desde 192.0.2.1 hace 5 minutos?",
                                                      [], ANCHOR, [], step, save)
        self.assertEqual((status, answer), ("done", "Hay un acceso rechazado en el histórico local."))
        save.assert_awaited_once()
        self.assertIn("coverage", json.dumps(model.await_args_list[1].args[0]["messages"]))
