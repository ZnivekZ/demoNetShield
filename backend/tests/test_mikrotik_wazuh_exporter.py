"""Local JSONL export tests; no router, Wazuh agent or real lab required."""

import json
import os
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from config import Settings
from models.mikrotik_log import MikroTikLogCollectorState, MikroTikLogEvent, MikroTikLogExportState, MikroTikLogGap
from services.mikrotik_log_collector import MikroTikLogCollector, stored_log_view
from services.mikrotik_wazuh_exporter import MikroTikWazuhExporter


ROUTER = "192.0.2.1:8728"


def event(sequence: int, message: str | None = None) -> MikroTikLogEvent:
    text = message or f"event {sequence}"
    return MikroTikLogEvent(router_key=ROUTER, sequence=sequence, router_log_id=f"*{sequence}",
                            fingerprint=str(sequence), raw_time=f"2026-12-10 12:00:{sequence:02d}",
                            occurred_at=datetime(2026, 12, 10, 15, 0, sequence),
                            received_at=datetime(2026, 12, 10, 15, 0, sequence),
                            topics="system,info", message=text, raw_json=json.dumps({"message": text}))


class ExportSettingsTests(unittest.TestCase):
    def test_path_is_required_and_absolute_only_when_enabled(self):
        base = {"_env_file": None, "jwt_secret_key": "x" * 32}
        Settings(**base, mikrotik_log_wazuh_export_enabled=False)
        with self.assertRaises(ValidationError):
            Settings(**base, mikrotik_log_wazuh_export_enabled=True,
                     mikrotik_log_wazuh_export_path="relative/log.jsonl")
        enabled = Settings(**base, mikrotik_log_wazuh_export_enabled=True,
                           mikrotik_log_wazuh_export_path="/tmp/mikrotik.jsonl")
        self.assertTrue(enabled.mikrotik_log_wazuh_export_enabled)


class ExporterTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(tempdir.cleanup)
        self.root = Path(tempdir.name)
        self.path = self.root / "mikrotik.jsonl"
        self.engine = create_async_engine(f"sqlite+aiosqlite:///{self.root / 'events.db'}")
        self.addAsyncCleanup(self.engine.dispose)
        async with self.engine.begin() as connection:
            for model in (MikroTikLogEvent, MikroTikLogCollectorState, MikroTikLogGap, MikroTikLogExportState):
                await connection.run_sync(model.__table__.create)
        self.sessions = async_sessionmaker(self.engine, expire_on_commit=False)
        self.settings = SimpleNamespace(mikrotik_host="192.0.2.1", mikrotik_port=8728,
                                        mikrotik_log_wazuh_export_enabled=True,
                                        mikrotik_log_wazuh_export_path=str(self.path),
                                        mikrotik_log_wazuh_export_poll_seconds=5,
                                        mikrotik_log_collector_enabled=False,
                                        mikrotik_log_poll_seconds=30, mikrotik_log_retention_days=90,
                                        mikrotik_log_timezone="America/Argentina/Buenos_Aires")
        self.exporter = MikroTikWazuhExporter(settings=self.settings, session_factory=self.sessions)

    async def insert(self, *events):
        async with self.sessions() as db:
            db.add_all(events)
            await db.commit()

    def lines(self):
        return [json.loads(line) for line in self.path.read_text(encoding="utf-8").splitlines()]

    async def state(self):
        async with self.sessions() as db:
            return await db.get(MikroTikLogExportState, ROUTER)

    async def test_writes_one_line_per_event_and_deduplicates_repeated_polls(self):
        await self.insert(event(1), event(2, "denied from 198.51.100.7\nvia winbox"))
        self.assertEqual((await self.exporter.poll_once())["written"], 2)
        self.assertEqual((await self.exporter.poll_once())["written"], 0)
        restarted = MikroTikWazuhExporter(settings=self.settings, session_factory=self.sessions)
        self.assertEqual((await restarted.poll_once())["written"], 0)
        lines = self.lines()
        self.assertEqual([line["sequence"] for line in lines], [1, 2])
        self.assertEqual(lines[1]["srcip"], "198.51.100.7")
        self.assertEqual(lines[1]["message"], "denied from 198.51.100.7\nvia winbox")
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        self.assertTrue(self.path.read_bytes().endswith(b"\n"))
        self.assertEqual((await self.state()).last_sequence, 2)

    async def test_file_tail_recovers_uncommitted_cursor_and_partial_line(self):
        await self.insert(event(1), event(2))
        await self.exporter.poll_once()
        async with self.sessions() as db:
            state = await db.get(MikroTikLogExportState, ROUTER)
            state.last_sequence = 0  # Simulate crash after fsync but before DB commit.
            await db.commit()
        self.assertEqual((await self.exporter.poll_once())["written"], 0)
        self.assertEqual([line["sequence"] for line in self.lines()], [1, 2])
        self.assertEqual((await self.state()).last_sequence, 2)

        with self.path.open("ab") as output:
            output.write(b'{"integration":"netshield_mikrotik","sequence":3')
        await self.insert(event(3))
        self.assertEqual((await self.exporter.poll_once())["written"], 1)
        self.assertEqual([line["sequence"] for line in self.lines()], [1, 2, 3])

    async def test_missing_directory_keeps_cursor_and_retry_recovers(self):
        self.path = self.root / "missing" / "mikrotik.jsonl"
        self.settings.mikrotik_log_wazuh_export_path = str(self.path)
        self.exporter = MikroTikWazuhExporter(settings=self.settings, session_factory=self.sessions)
        await self.insert(event(1))
        with self.assertRaises(FileNotFoundError):
            await self.exporter.poll_once()
        failed = await self.state()
        self.assertEqual(failed.last_sequence, 0)
        self.assertIn("FileNotFoundError", failed.last_error)
        self.path.parent.mkdir()
        self.assertEqual((await self.exporter.poll_once())["written"], 1)
        self.assertIsNone((await self.state()).last_error)

    async def test_gap_and_rotated_file_start_from_saved_cursor(self):
        await self.insert(event(1), event(3))
        await self.exporter.poll_once()
        self.assertEqual((await self.state()).gap_count, 1)
        rotated = self.root / "mikrotik.jsonl.1"
        os.rename(self.path, rotated)
        await self.insert(event(4))
        self.assertEqual((await self.exporter.poll_once())["written"], 1)
        self.assertEqual([line["sequence"] for line in self.lines()], [4])
        self.assertEqual([json.loads(line)["sequence"] for line in rotated.read_text().splitlines()], [1, 3])

    async def test_recolector_view_exposes_export_status(self):
        await self.insert(event(1))
        await self.exporter.poll_once()
        async with self.sessions() as db:
            view = await stored_log_view(db, settings=self.settings, limit=1)
        self.assertTrue(view["export"]["enabled"])
        self.assertEqual(view["export"]["last_sequence"], 1)
        self.assertEqual(view["export"]["last_written_count"], 1)

    async def test_collector_to_jsonl_uses_same_conversion_as_recolector_detail(self):
        raw = {".id": "*1", "time": "2026-12-10 12:00:01", "topics": "warning,account",
               "message": "denied winbox/dude connect from 198.51.100.8", "buffer": "memory"}
        collector = MikroTikLogCollector(service=SimpleNamespace(get_log_snapshot=AsyncMock(return_value=[raw])),
                                         session_factory=self.sessions, settings=self.settings)
        self.assertEqual((await collector.poll_once())["new"], 1)
        self.assertEqual((await self.exporter.poll_once())["written"], 1)
        async with self.sessions() as db:
            view = await stored_log_view(db, settings=self.settings, limit=1)
        self.assertEqual(self.lines()[0], view["events"][0]["wazuh_preview"])
        self.assertEqual(self.lines()[0]["srcip"], "198.51.100.8")
