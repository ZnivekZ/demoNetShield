"""File-backed local tests for RouterOS log collection without a real router."""

import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock
from zoneinfo import ZoneInfo

from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy import select
from unittest.mock import patch

from routers import mikrotik as mikrotik_router
from models.mikrotik_log import MikroTikLogCollectorState, MikroTikLogEvent, MikroTikLogExportState, MikroTikLogGap
from services.mikrotik_log_collector import MikroTikLogCollector, parse_event_time, snapshot_overlap, stored_log_view, utc_now
from services.mikrotik_service import MikroTikService
from services.mikrotik_wazuh import explicit_source_ip, wazuh_json_preview


def log(number, message=None):
    return {".id": f"*{number}", "time": f"2026-12-09 11:33:{number:02d}",
            "topics": "system,info", "message": message or f"event {number}", "buffer": "memory"}


class OverlapTests(unittest.TestCase):
    def test_overlap_covers_repeated_messages_and_rotation(self):
        self.assertEqual(snapshot_overlap(["a", "b", "c"], ["b", "c", "d"]), 2)
        self.assertEqual(snapshot_overlap(["a"], ["a", "a"]), 1)
        self.assertEqual(snapshot_overlap(["a", "b"], ["a", "b"]), 2)
        self.assertEqual(snapshot_overlap(["a"], ["z"]), 0)

    def test_dated_time_is_utc_and_clock_only_is_unknown(self):
        zone = ZoneInfo("America/Argentina/Buenos_Aires")
        self.assertEqual(parse_event_time("2026-12-09 11:33:52", zone), datetime(2026, 12, 9, 14, 33, 52))
        self.assertEqual(parse_event_time("dec/09/2026 11:33:52", zone), datetime(2026, 12, 9, 14, 33, 52))
        self.assertIsNone(parse_event_time("11:33:52", zone))

    def test_wazuh_preview_keeps_time_provenance_and_explicit_source_ip(self):
        event = SimpleNamespace(router_key="192.0.2.1:8728", sequence=7, router_log_id="*7",
                                raw_time="11:33:52", occurred_at=None,
                                received_at=datetime(2026, 12, 9, 14, 33, 53),
                                topics="warning",
                                message="denied winbox/dude connect from 89.187.170.129")
        preview = wazuh_json_preview(event)
        self.assertEqual(preview["integration"], "netshield_mikrotik")
        self.assertEqual(preview["router_time"], "11:33:52")
        self.assertEqual(preview["received_at"], "2026-12-09T14:33:53Z")
        self.assertEqual(preview["srcip"], "89.187.170.129")
        self.assertNotIn("occurred_at", preview)
        event.occurred_at = datetime(2026, 12, 9, 14, 33, 52)
        self.assertEqual(wazuh_json_preview(event)["occurred_at"], "2026-12-09T14:33:52Z")

    def test_source_ip_is_not_inferred_from_unrelated_or_invalid_addresses(self):
        self.assertIsNone(explicit_source_ip("assigned 10.2.61.22 to AA:BB:CC:DD:EE:FF"))
        self.assertIsNone(explicit_source_ip("denied connect from 999.187.170.129"))
        self.assertEqual(explicit_source_ip("login failure from [2001:db8::1] via ssh"), "2001:db8::1")


class CollectorTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        database = Path(self.tempdir.name) / "collector.db"
        self.engine = create_async_engine(f"sqlite+aiosqlite:///{database}")
        self.addAsyncCleanup(self.engine.dispose)
        async with self.engine.begin() as connection:
            await connection.run_sync(MikroTikLogEvent.__table__.create)
            await connection.run_sync(MikroTikLogCollectorState.__table__.create)
            await connection.run_sync(MikroTikLogGap.__table__.create)
            await connection.run_sync(MikroTikLogExportState.__table__.create)
        self.sessions = async_sessionmaker(self.engine, expire_on_commit=False)
        self.settings = SimpleNamespace(mikrotik_host="192.0.2.1", mikrotik_port=8728,
                                        mikrotik_log_timezone="America/Argentina/Buenos_Aires",
                                        mikrotik_log_retention_days=90, mikrotik_log_poll_seconds=30,
                                        mikrotik_log_collector_enabled=True)
        self.service = SimpleNamespace(get_log_snapshot=AsyncMock())
        self.collector = MikroTikLogCollector(service=self.service, session_factory=self.sessions,
                                              settings=self.settings)

    async def view(self):
        async with self.sessions() as db:
            return await stored_log_view(db, settings=self.settings, limit=50)

    async def test_repeat_rotation_restart_and_gap(self):
        a, b, c, d, e = [log(i) for i in range(1, 6)]
        self.service.get_log_snapshot.return_value = [a, b]
        self.assertEqual((await self.collector.poll_once())["new"], 2)
        self.assertEqual((await self.collector.poll_once())["new"], 0)

        self.service.get_log_snapshot.return_value = [a, b, c]
        self.assertEqual((await self.collector.poll_once())["new"], 1)
        self.service.get_log_snapshot.return_value = [b, c, d]
        self.assertEqual((await self.collector.poll_once())["new"], 1)

        restarted = MikroTikLogCollector(service=self.service, session_factory=self.sessions, settings=self.settings)
        self.assertEqual((await restarted.poll_once())["new"], 0)
        self.service.get_log_snapshot.return_value = [e]
        self.assertTrue((await restarted.poll_once())["gap"])

        view = await self.view()
        self.assertEqual([event["sequence"] for event in view["events"]], [5, 4, 3, 2, 1])
        self.assertEqual(view["state"]["gap_count"], 1)
        self.assertEqual(view["state"]["last_new_count"], 1)
        self.assertEqual(view["recent_gaps"][0]["previous_count"], 3)
        self.assertEqual(view["events"][-1]["raw"], a)
        self.assertEqual(view["events"][-1]["occurred_at"], "2026-12-09T14:33:01Z")

    async def test_failure_keeps_cursor_and_next_poll_recovers(self):
        a, b = log(1), log(2)
        self.service.get_log_snapshot.return_value = [a]
        await self.collector.poll_once()
        self.service.get_log_snapshot.side_effect = RuntimeError("router secret in exception")
        with self.assertRaises(RuntimeError):
            await self.collector.poll_once()
        failed = await self.view()
        self.assertEqual(failed["state"]["last_error"], "No se pudo consultar el router (RuntimeError)")
        self.assertEqual(len(failed["events"]), 1)

        self.service.get_log_snapshot.side_effect = None
        self.service.get_log_snapshot.return_value = [a, b]
        self.assertEqual((await self.collector.poll_once())["new"], 1)
        recovered = await self.view()
        self.assertIsNone(recovered["state"]["last_error"])
        self.assertEqual(len(recovered["events"]), 2)

    async def test_existing_endpoint_still_reads_recent_router_logs(self):
        service = object.__new__(MikroTikService)
        service._api_call = AsyncMock(return_value=[log(1), log(2)])
        recent = await service.get_logs(limit=1)
        service._api_call.assert_awaited_once_with("/log")
        self.assertEqual(recent[0]["message"], "event 2")
        self.assertEqual(len(recent), 1)

    async def test_collected_endpoint_exposes_status_and_raw_event(self):
        self.service.get_log_snapshot.return_value = [log(1)]
        await self.collector.poll_once()
        async with self.sessions() as db:
            with patch.object(mikrotik_router, "get_settings", return_value=self.settings):
                response = await mikrotik_router.get_collected_logs(
                    limit=1, before_sequence=None, topic=None, search=None, db=db)
        self.assertTrue(response.success)
        self.assertEqual(response.data["events"][0]["raw"], log(1))
        self.assertEqual(response.data["events"][0]["wazuh_preview"]["message"], "event 1")
        self.assertEqual(response.data["state"]["last_poll_count"], 1)
        self.assertEqual(response.data["recent_gaps"], [])
        self.assertEqual(response.data["total_events"], 1)
        self.assertEqual(sum(point["count"] for point in response.data["hourly"]), 1)

    async def test_paginated_search_reads_all_stored_events(self):
        self.service.get_log_snapshot.return_value = [log(i) for i in range(1, 6)]
        await self.collector.poll_once()
        async with self.sessions() as db:
            first = await stored_log_view(db, settings=self.settings, limit=2)
            second = await stored_log_view(db, settings=self.settings, limit=2,
                                           before_sequence=first["next_before_sequence"])
            search = await stored_log_view(db, settings=self.settings, limit=2, search="event 2")
        self.assertEqual([event["sequence"] for event in first["events"]], [5, 4])
        self.assertEqual([event["sequence"] for event in second["events"]], [3, 2])
        self.assertTrue(first["has_more"])
        self.assertEqual(search["matched_events"], 1)
        self.assertEqual(search["events"][0]["message"], "event 2")

    async def test_retention_prunes_old_received_events(self):
        self.service.get_log_snapshot.return_value = [log(1)]
        await self.collector.poll_once()
        async with self.sessions() as db:
            event = await db.scalar(select(MikroTikLogEvent))
            event.received_at = utc_now() - timedelta(days=91)
            await db.commit()
        self.assertEqual((await self.collector.poll_once())["new"], 0)
        self.assertEqual((await self.view())["events"], [])
