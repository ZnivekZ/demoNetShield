"""Focused tests for the isolated candidate decision pipeline."""

import os
import asyncio
import unittest
from datetime import date, datetime
from unittest.mock import AsyncMock, patch
import json

import httpx

os.environ.setdefault("JWT_SECRET_KEY", "test-secret-for-candidates-32-chars-long")

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from database import Base
from models.block_candidate import BlockCandidate, CandidateConfig, CandidateEvaluation, CandidateMissingOrigin, CandidateRule
from routers import block_candidates as candidate_router
from services import block_candidate_service as service


class CandidatePipelineTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        async def wake_loop():
            while True:
                await asyncio.sleep(0.01)
        self.waker = asyncio.create_task(wake_loop())
        self.engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        async with self.engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)
        self.sessions = async_sessionmaker(self.engine, expire_on_commit=False)
        self.original_factory = service.async_session_factory
        service.async_session_factory = self.sessions

    async def asyncTearDown(self):
        service.async_session_factory = self.original_factory
        await self.engine.dispose()
        self.waker.cancel()

    def test_normalizes_windows_ip_and_deduplicates_alert_archive(self):
        raw = {"id": "same-event", "@timestamp": "2026-11-11T03:05:00Z",
               "agent": {"id": "004", "name": "server"},
               "data": {"win": {"eventdata": {"ipAddress": "198.51.100.7"}}},
               "rule": {"id": "60122", "level": 12, "description": "Windows logon failure"}}
        archive = service.normalize_event(raw, "archives")
        alert = service.normalize_event(raw, "alerts")
        self.assertEqual(alert.ip, "198.51.100.7")
        self.assertEqual(len(service.deduplicate([archive, alert])), 1)
        self.assertEqual(service.deduplicate([archive, alert])[0].source, "alerts")
        self.assertEqual(service.deduplicate([archive, alert])[0].sources, ("alerts", "archives"))
        archive_rule = CandidateRule(category="critical", sources="archives", min_level=12,
                                     pattern="", rule_ids_json="[]")
        self.assertTrue(service.matches(archive_rule, service.deduplicate([archive, alert])[0]))

    def test_window_counts_across_midnight_art(self):
        rule = CandidateRule(id=1, name="SSH", category="ssh", sources="both", decision_mode="automatic",
                             enabled=True, min_level=0, min_count=5, window_minutes=10, pattern="", rule_ids_json="[]")
        times = ["02:59", "03:01", "03:02", "03:03", "03:04"]
        events = [service.Event(str(i), "8.8.8.8", datetime(2026, 11, 11, int(t[:2]), int(t[3:])),
                                "001", "agent", "archives", "", 0, "sshd Failed password", [], f"sshd[{100+i}] Failed password")
                  for i, t in enumerate(times)]
        start, end = service.day_bounds(date(2026, 11, 11))
        windows = service.windows_for_rule(rule, events, start, end)
        self.assertEqual(len(windows), 1)
        self.assertEqual(len(windows[0]), 5)
        copies = [service.Event(str(i+10), "8.8.8.8", event.at, "001", "agent", "alerts", "", 0,
                                "PAM login failed", [], event.log) for i, event in enumerate(events)]
        self.assertEqual(service.attempt_count(rule, events + copies), (5, True))

    async def test_recent_list_uses_alert_times_across_midnight_and_one_row_per_ip(self):
        events = [service.Event(str(index), ip, at, "009", "zoraxy", "alerts", "5710", 5,
                                "sshd failed", [], "sshd failed")
                  for index, (ip, at) in enumerate([
                      ("198.51.100.1", datetime(2026, 11, 11, 2, 58)),
                      ("198.51.100.1", datetime(2026, 11, 11, 3, 1)),
                      ("198.51.100.2", datetime(2026, 11, 11, 2, 58)),
                      ("198.51.100.3", datetime(2026, 11, 11, 2, 50)),
                      ("198.51.100.4", datetime(2026, 11, 11, 3, 6)),
                  ])]
        events.append(service.Event("stale-high", "198.51.100.2", datetime(2026, 11, 11, 2, 50),
                                    "008", "patora", "alerts", "5710", 12, "sshd failed", [], "sshd failed"))
        await service.persist_observations(events)
        async with self.sessions() as db:
            with patch.object(candidate_router, "utc_now", return_value=datetime(2026, 11, 11, 3, 5)):
                response = await candidate_router.daily(
                    day=date(2026, 11, 11), status=None, agent_id=None, min_level=None,
                    recent_minutes=10, page=1, page_size=100, db=db)
                high_level = await candidate_router.daily(
                    day=date(2026, 11, 11), status=None, agent_id=None, min_level=10,
                    recent_minutes=10, page=1, page_size=100, db=db)
                other_agent = await candidate_router.daily(
                    day=date(2026, 11, 11), status=None, agent_id="008", min_level=None,
                    recent_minutes=10, page=1, page_size=100, db=db)
        self.assertEqual([item["ip"] for item in response.data], ["198.51.100.1", "198.51.100.2"])
        self.assertEqual(response.data[0]["day"], "2026-11-11")
        self.assertEqual(response.data[1]["day"], "2026-11-10")
        self.assertEqual(high_level.data, [])
        self.assertEqual(other_agent.data, [])

    async def test_archive_scroll_uses_timestamp_and_reads_all_pages(self):
        requests = []
        def handler(request):
            requests.append((request.method, str(request.url.path), request.content))
            if request.url.path.endswith('/_search'):
                body = json.loads(request.content)
                self.assertIn('timestamp', body['query']['range'])
                return httpx.Response(200, json={'_scroll_id':'abc', 'hits': {'total': {'value': 2},
                    'hits': [{'_source': {'id':'one', 'timestamp':'2026-11-11T03:01:00Z', 'data': {'srcip':'198.51.100.7'}}}]}})
            if request.method == 'DELETE':
                return httpx.Response(200, json={'succeeded':True})
            return httpx.Response(200, json={'_scroll_id':'def', 'hits': {'total': {'value': 2},
                'hits': [{'_source': {'id':'two', 'timestamp':'2026-11-11T03:02:00Z', 'data': {'srcip':'198.51.100.8'}}}]}})
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url='https://indexer.test') as client:
            output = []
            await service._fetch_scroll_interval(client, 'archives', 'wazuh-archives-*', 'timestamp',
                                                  datetime(2026, 11, 11, 3), datetime(2026, 11, 11, 4), output)
        self.assertEqual([event.ip for event in output], ['198.51.100.7', '198.51.100.8'])
        self.assertEqual([item[0] for item in requests], ['POST', 'POST', 'DELETE'])

    async def test_persists_yes_and_technical_no_without_duplicate_scan(self):
        events = [service.Event(str(i), "8.8.8.8", datetime(2026, 11, 11, 3, i + 1),
                                "001", "agent", "alerts", "5710", 12,
                                "sshd Failed password", [], f"sshd[{100+i}] Failed password") for i in range(5)]
        with patch.object(service, "fetch_events", new=AsyncMock(return_value=(events, [], []))), \
             patch.object(service, "ask_ai", new=AsyncMock(return_value=(None, None, "Groq sin cuota"))):
            first = await service.scan(date(2026, 11, 11))
            second = await service.scan(date(2026, 11, 11))
        self.assertEqual(first["positive_evaluations"], 1)
        self.assertEqual(first["negative_evaluations"], 1)
        self.assertEqual(second["evaluations"], 0)
        async with self.sessions() as db:
            config = await db.get(CandidateConfig, 1)
            config.prompt_version += 1
            await db.commit()
        answer = {"decision": "SI", "motivo": "Abuso confirmado", "evidencia_favor": ["fallos"], "evidencia_contra": []}
        with patch.object(service, "fetch_events", new=AsyncMock(return_value=(events, [], []))), \
             patch.object(service, "ask_ai", new=AsyncMock(return_value=(answer, "openai/gpt-oss-120b", None))):
            third = await service.scan(date(2026, 11, 11))
        self.assertEqual(third["positive_evaluations"], 1)
        async with self.sessions() as db:
            self.assertEqual(await db.scalar(select(func.count()).select_from(BlockCandidate)), 1)
            candidate = await db.scalar(select(BlockCandidate))
            self.assertEqual(candidate.decision_source, "automatic+ai")
            rows = (await db.scalars(select(CandidateEvaluation).order_by(CandidateEvaluation.id))).all()
            self.assertEqual([row.decision for row in rows], [True, False, True])
            self.assertEqual(rows[1].decision_source, "fallback")
            self.assertEqual(rows[1].technical_reason, "Groq sin cuota")
            self.assertTrue(rows[1].prompt_snapshot)
            self.assertIn("8.8.8.8", rows[1].payload_json)
            self.assertEqual(candidate.status, "cumple_criterio")

    async def test_first_alert_creates_visible_below_threshold_ip(self):
        event = service.Event("one", "8.8.8.8", datetime(2026, 11, 11, 3, 1),
                              "001", "agent", "alerts", "5710", 5,
                              "sshd: Attempt to login using a non-existent user", [],
                              "sshd[101]: Failed password from 8.8.8.8")
        with patch.object(service, "fetch_events", new=AsyncMock(return_value=([event], [], []))):
            result = await service.scan(date(2026, 11, 11))
        self.assertEqual(result["positive_evaluations"], 0)
        async with self.sessions() as db:
            candidate = await db.scalar(select(BlockCandidate))
            self.assertEqual(candidate.ip, "8.8.8.8")
            self.assertEqual(candidate.status, "bajo_umbral")
            self.assertEqual(candidate.observed_count, 1)

    async def test_alert_without_source_ip_is_audited_without_candidate(self):
        missing = service.MissingOrigin("no-ip", datetime(2026, 11, 11, 3, 1), "001", 5, "auth failed")
        await service.persist_missing_origins([missing, missing])
        await service.persist_missing_origins([missing])
        async with self.sessions() as db:
            self.assertEqual(await db.scalar(select(func.count()).select_from(CandidateMissingOrigin)), 1)
            self.assertEqual(await db.scalar(select(func.count()).select_from(BlockCandidate)), 0)

    async def test_five_uncorrelated_alerts_require_review(self):
        events = [service.Event(str(i), "8.8.8.8", datetime(2026, 11, 11, 3, i + 1),
                                "001", "agent", "alerts", "5710", 5,
                                "sshd: authentication failed", [], "Failed password from 8.8.8.8")
                  for i in range(5)]
        with patch.object(service, "fetch_events", new=AsyncMock(return_value=(events, [], []))):
            answer = await service.scan(date(2026, 11, 11))
        self.assertEqual(answer["positive_evaluations"], 0)
        async with self.sessions() as db:
            candidate = await db.scalar(select(BlockCandidate))
            self.assertEqual(candidate.status, "pendiente_revision")
            self.assertIsNone(candidate.attempt_count)
