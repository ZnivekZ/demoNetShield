"""Focused tests for the isolated candidate decision pipeline."""

import os
import asyncio
import unittest
from datetime import date, datetime, timedelta
from unittest.mock import AsyncMock, patch
import json

import httpx

os.environ.setdefault("JWT_SECRET_KEY", "test-secret-for-candidates-32-chars-long")

from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from database import Base
from models.block_candidate import (BlockCandidate, CandidateConfig, CandidateEvaluation,
                                    CandidateMissingOrigin, CandidateObservation, CandidateRule, CandidateScanLease)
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

    async def test_overlap_duplicates_do_not_trigger_persist_in_incremental_mode(self):
        t0 = datetime(2026, 12, 16, 13, 0)
        events = [
            service.Event("e1", "8.8.8.8", t0, "001", "srv1", "alerts", "5710", 5,
                          "sshd Failed password", [], "sshd[101]: Failed password from 8.8.8.8"),
            service.Event("e2", "1.1.1.1", t0, "001", "srv1", "alerts", "1001", 3,
                          "generic info", [], "generic log from 1.1.1.1"),
        ]
        stats1: dict[str, int] = {}
        affected1 = await service.persist_observations(events, incremental=True, stats=stats1)
        self.assertEqual(len(affected1), 2)
        self.assertEqual(stats1["new_observations"], 2)
        self.assertEqual(stats1["persist_ips"], 2)

        stats2: dict[str, int] = {}
        affected2 = await service.persist_observations(events, incremental=True, stats=stats2)
        self.assertEqual(affected2, set())
        self.assertEqual(stats2["new_observations"], 0)
        self.assertEqual(stats2["persist_ips"], 0)

        # Rollback mode (incremental=False) preserves legacy behavior
        stats3: dict[str, int] = {}
        affected3 = await service.persist_observations(events, incremental=False, stats=stats3)
        self.assertEqual(len(affected3), 2)
        self.assertEqual(stats3["new_observations"], 0)
        self.assertEqual(stats3["persist_ips"], 2)

    async def test_window_expiration_updates_status_without_new_alerts(self):
        t0 = datetime(2026, 12, 16, 13, 5)  # 10:05 ART
        attacker_events = [
            service.Event(f"ssh-{i}", "8.8.8.8", t0 - timedelta(minutes=4 - i),
                          "001", "srv1", "alerts", "5710", 5,
                          "sshd Failed password", [], f"sshd[{200+i}] Failed password from 8.8.8.8")
            for i in range(5)
        ]
        old_idle = service.Event("idle-1", "9.9.9.9", t0 - timedelta(hours=2),
                                 "001", "srv1", "alerts", "1001", 3,
                                 "generic info", [], "benign log from 9.9.9.9")

        await service.seed()
        async with self.sessions() as db:
            cfg = await db.get(CandidateConfig, 1)
            cfg.cursor_at = t0 - timedelta(minutes=5)
            await db.commit()

        # Pass 1: first run -> full refresh
        with patch.object(service, "utc_now", return_value=t0), \
             patch.object(service, "fetch_events", new=AsyncMock(return_value=(attacker_events + [old_idle], [], []))):
            r1 = await service.scan(date(2026, 12, 16), scheduled=True)
        self.assertEqual(r1["refresh_mode"], "full")
        self.assertEqual(r1["refresh_reason"], "first_run")
        self.assertEqual(r1["refresh_ips"], 2)
        for metric in ("fetch_ms", "persist_ms", "evaluate_ms", "ai_ms", "refresh_ms", "total_ms",
                       "new_observations", "persist_ips", "refresh_ips", "refresh_rows_loaded"):
            self.assertIn(metric, r1)
        async with self.sessions() as db:
            att = await db.scalar(select(BlockCandidate).where(BlockCandidate.ip == "8.8.8.8"))
            self.assertEqual(att.status, "cumple_criterio")

        # Pass 2: 20 minutes later, no new alerts -> incremental still refreshes attacker whose window expired
        t1 = t0 + timedelta(minutes=20)
        with patch.object(service, "utc_now", return_value=t1), \
             patch.object(service, "fetch_events", new=AsyncMock(return_value=([], [], []))):
            r2 = await service.scan(date(2026, 12, 16), scheduled=True)
        self.assertEqual(r2["refresh_mode"], "incremental")
        self.assertEqual(r2["refresh_ips"], 1)  # only 8.8.8.8; 9.9.9.9 was already out of window
        async with self.sessions() as db:
            att = await db.scalar(select(BlockCandidate).where(BlockCandidate.ip == "8.8.8.8"))
            self.assertEqual(att.status, "bajo_umbral")

        # Pass 3: another 15 minutes later, no new alerts -> neither IP is in window anymore
        t2 = t1 + timedelta(minutes=15)
        with patch.object(service, "utc_now", return_value=t2), \
             patch.object(service, "fetch_events", new=AsyncMock(return_value=([], [], []))):
            r3 = await service.scan(date(2026, 12, 16), scheduled=True)
        self.assertEqual(r3["refresh_mode"], "incremental")
        self.assertEqual(r3["refresh_ips"], 0)
        self.assertEqual(r3["refresh_rows_loaded"], 0)

    async def test_config_or_rule_change_triggers_full_refresh(self):
        t0 = datetime(2026, 12, 16, 13, 0)
        ev = service.Event("a1", "8.8.4.4", t0 - timedelta(hours=1), "001", "srv1", "alerts",
                           "5710", 5, "sshd Failed password", [], "sshd[301] Failed password from 8.8.4.4")
        with patch.object(service, "utc_now", return_value=t0), \
             patch.object(service, "fetch_events", new=AsyncMock(return_value=([ev], [], []))):
            await service.scan(date(2026, 12, 16), scheduled=True)

        # Steady-state incremental skips the old IP
        t1 = t0 + timedelta(minutes=2)
        with patch.object(service, "utc_now", return_value=t1), \
             patch.object(service, "fetch_events", new=AsyncMock(return_value=([], [], []))):
            r_inc = await service.scan(date(2026, 12, 16), scheduled=True)
        self.assertEqual(r_inc["refresh_mode"], "incremental")
        self.assertEqual(r_inc["refresh_ips"], 0)

        # Exclude IP in config -> must trigger full refresh and mark it excluida
        async with self.sessions() as db:
            cfg = await db.get(CandidateConfig, 1)
            cfg.excluded_ips_json = json.dumps(["8.8.4.4/32"])
            await db.commit()
        t2 = t1 + timedelta(minutes=2)
        with patch.object(service, "utc_now", return_value=t2), \
             patch.object(service, "fetch_events", new=AsyncMock(return_value=([], [], []))):
            r_cfg = await service.scan(date(2026, 12, 16), scheduled=True)
        self.assertEqual(r_cfg["refresh_mode"], "full")
        self.assertEqual(r_cfg["refresh_reason"], "config_changed")
        self.assertEqual(r_cfg["refresh_ips"], 1)
        async with self.sessions() as db:
            cand = await db.scalar(select(BlockCandidate).where(BlockCandidate.ip == "8.8.4.4"))
            self.assertEqual(cand.status, "excluida")

        # Rule version bump -> also triggers full refresh
        async with self.sessions() as db:
            rule = await db.scalar(select(CandidateRule).order_by(CandidateRule.id))
            rule.version += 1
            await db.commit()
        t3 = t2 + timedelta(minutes=2)
        with patch.object(service, "utc_now", return_value=t3), \
             patch.object(service, "fetch_events", new=AsyncMock(return_value=([], [], []))):
            r_rule = await service.scan(date(2026, 12, 16), scheduled=True)
        self.assertEqual(r_rule["refresh_mode"], "full")
        self.assertEqual(r_rule["refresh_reason"], "config_changed")

    async def test_incremental_and_full_refresh_produce_identical_states_over_timeline(self):
        # Build a multi-pass timeline with varied IPs, overlaps, window expiration, rule edits, and day rollover
        base = datetime(2026, 12, 16, 13, 0)  # 10:00 ART
        e_att = [
            service.Event(f"att-{i}", "45.33.32.10", base + timedelta(minutes=i),
                          "001", "srv1", "alerts", "5710", 5,
                          "sshd Failed password", [], f"sshd[{500+i}] Failed password from 45.33.32.10")
            for i in range(5)
        ]
        e_low = [
            service.Event("low-1", "45.33.32.20", base + timedelta(minutes=1),
                          "001", "srv1", "alerts", "5710", 5,
                          "sshd Failed password", [], "sshd[601] Failed password from 45.33.32.20"),
            service.Event("low-2", "45.33.32.20", base + timedelta(minutes=3),
                          "001", "srv1", "alerts", "5710", 5,
                          "sshd Failed password", [], "sshd[602] Failed password from 45.33.32.20"),
        ]
        e_priv = [
            service.Event("priv-1", "10.0.0.5", base + timedelta(minutes=2),
                          "002", "lan", "alerts", "5710", 5,
                          "sshd Failed password", [], "sshd[701] Failed password from 10.0.0.5")
        ]
        e_norule = [
            service.Event("nr-1", "45.33.32.50", base + timedelta(minutes=1),
                          "003", "app", "alerts", "1002", 3,
                          "misc notice", [], "hello from 45.33.32.50")
        ]
        e_uncorr = [
            service.Event(f"unc-{i}", "45.33.32.30", base + timedelta(minutes=6, seconds=i * 10),
                          "001", "srv1", "alerts", "5710", 5,
                          "sshd authentication failed", [], "Failed password from 45.33.32.30")
            for i in range(5)
        ]
        # Next ART day event (2026-12-17 00:05 ART = 03:05 UTC)
        next_day_t = datetime(2026, 12, 17, 3, 5)
        e_next_day = [
            service.Event("nd-1", "45.33.32.10", next_day_t - timedelta(minutes=1),
                          "001", "srv1", "alerts", "5710", 5,
                          "sshd Failed password", [], "sshd[801] Failed password from 45.33.32.10")
        ]

        steps = [
            (base + timedelta(minutes=5), e_att[:3] + e_low + e_priv + e_norule, None),
            # Overlap of e_att[:3] + 2 new events that cross threshold + uncorrelated IP
            (base + timedelta(minutes=7), e_att + e_uncorr, None),
            # Pure overlap, no new events
            (base + timedelta(minutes=8), e_att + e_uncorr, None),
            # Window expires for all active IPs with no new events
            (base + timedelta(minutes=25), [], None),
            # Quiet pass after expiration
            (base + timedelta(minutes=40), [], None),
            # Config change excludes 45.33.32.20
            (base + timedelta(minutes=42), [], "exclude"),
            # Day rollover
            (next_day_t, e_next_day, None),
        ]

        async def run_scenario(incremental_flag: bool):
            eng = create_async_engine("sqlite+aiosqlite:///:memory:")
            async with eng.begin() as conn:
                await conn.run_sync(Base.metadata.create_all)
            factory = async_sessionmaker(eng, expire_on_commit=False)
            snapshots = []
            results = []
            prev_factory = service.async_session_factory
            service.async_session_factory = factory
            try:
                await service.seed()
                async with factory() as db:
                    cfg = await db.get(CandidateConfig, 1)
                    cfg.cursor_at = base
                    await db.commit()
                for step_now, step_events, action in steps:
                    if action == "exclude":
                        async with factory() as db:
                            cfg = await db.get(CandidateConfig, 1)
                            cfg.excluded_ips_json = json.dumps(["45.33.32.20/32"])
                            await db.commit()
                    with patch.object(service, "_incremental_refresh_enabled", return_value=incremental_flag), \
                         patch.object(service, "utc_now", return_value=step_now), \
                         patch.object(service, "fetch_events", new=AsyncMock(return_value=(step_events, [], []))):
                        res = await service.scan(service.art_today(step_now), scheduled=True)
                    results.append(res)
                    async with factory() as db:
                        rows = (await db.scalars(
                            select(BlockCandidate).order_by(BlockCandidate.day, BlockCandidate.ip)
                        )).all()
                        snapshots.append([
                            (r.day, r.ip, r.status, r.status_reason, r.attempt_count, r.threshold_count,
                             r.observed_count, r.max_level, r.first_seen, r.last_seen, r.decision_source)
                            for r in rows
                        ])
            finally:
                service.async_session_factory = prev_factory
                await eng.dispose()
            return snapshots, results

        inc_snaps, inc_res = await run_scenario(True)
        full_snaps, full_res = await run_scenario(False)

        for idx, (inc_snap, full_snap) in enumerate(zip(inc_snaps, full_snaps)):
            self.assertEqual(inc_snap, full_snap, f"Mismatch at timeline step {idx}")

        # Verify all status branches actually exercised across timeline
        step1_by_ip = {(d, ip): st for d, ip, st, *_ in inc_snaps[1]}
        step3_by_ip = {(d, ip): st for d, ip, st, *_ in inc_snaps[3]}
        step5_by_ip = {(d, ip): st for d, ip, st, *_ in inc_snaps[5]}
        self.assertEqual(step1_by_ip[("2026-12-16", "45.33.32.10")], "cumple_criterio")
        self.assertEqual(step1_by_ip[("2026-12-16", "45.33.32.20")], "bajo_umbral")
        self.assertEqual(step1_by_ip[("2026-12-16", "45.33.32.30")], "pendiente_revision")
        self.assertEqual(step1_by_ip[("2026-12-16", "45.33.32.50")], "sin_regla")
        self.assertEqual(step1_by_ip[("2026-12-16", "10.0.0.5")], "excluida")
        self.assertEqual(step3_by_ip[("2026-12-16", "45.33.32.10")], "bajo_umbral")
        self.assertEqual(step5_by_ip[("2026-12-16", "45.33.32.20")], "excluida")

        # Verify incremental actually did less work on steady-state and quiet steps
        self.assertEqual(inc_res[2]["persist_ips"], 0)
        self.assertGreater(full_res[2]["persist_ips"], 0)
        self.assertEqual(inc_res[4]["refresh_ips"], 0)
        self.assertEqual(full_res[4]["refresh_ips"], 5)
        self.assertEqual(inc_res[5]["refresh_reason"], "config_changed")
        self.assertEqual(inc_res[6]["refresh_reason"], "day_changed")

    async def test_scheduler_chains_immediately_when_behind_and_pauses_on_error(self):
        await service.seed()
        now = datetime(2026, 12, 16, 15, 0)
        async with self.sessions() as db:
            cfg = await db.get(CandidateConfig, 1)
            cfg.enabled = True
            cfg.poll_seconds = 60
            cfg.cursor_at = now - timedelta(hours=2)
            cfg.last_run_at = now - timedelta(seconds=5)  # ran 5s ago, still 2h behind
            cfg.last_reconcile_at = now
            await db.commit()

        # First catch-up step: advances cursor by 1h -> still ~1h behind -> delay 0.0
        with patch.object(service, "utc_now", return_value=now), \
             patch.object(service, "fetch_events", new=AsyncMock(return_value=([], [], []))):
            delay1 = await service.scheduler_step()
        self.assertEqual(delay1, 0.0)

        # Second catch-up step: reaches now -> backlog <= 60 -> delay 15.0
        with patch.object(service, "utc_now", return_value=now), \
             patch.object(service, "fetch_events", new=AsyncMock(return_value=([], [], []))):
            delay2 = await service.scheduler_step()
        self.assertEqual(delay2, 15.0)

        # Check live_backlog_seconds in config_dict
        async with self.sessions() as db:
            cfg = await db.get(CandidateConfig, 1)
            cfg.cursor_at = now - timedelta(minutes=4)
            cfg.last_run_at = now - timedelta(seconds=10)
            cfg.last_error = "Indexer timeout"
            await db.commit()
            with patch.object(service, "utc_now", return_value=now):
                data = service.config_dict(cfg)
            self.assertEqual(data["live_backlog_seconds"], 240)

        # With last_error set and last_run_at recent, scheduler must NOT spin immediately
        with patch.object(service, "utc_now", return_value=now), \
             patch.object(service, "scan", new=AsyncMock()) as mocked_scan:
            delay3 = await service.scheduler_step()
        self.assertEqual(delay3, 15.0)
        mocked_scan.assert_not_awaited()

    async def test_private_ips_skip_observation_reads_and_window_limits_rows_loaded(self):
        t0 = datetime(2026, 12, 16, 14, 0)  # 11:00 ART
        await service.seed()
        async with self.sessions() as db:
            cfg = await db.get(CandidateConfig, 1)
            cfg.cursor_at = t0 - timedelta(minutes=5)
            await db.commit()

        # 10 alerts for a private IP + 10 old alerts (3h ago) and 2 recent alerts for a public IP
        priv_events = [
            service.Event(f"p-{i}", "10.2.0.5", t0 - timedelta(minutes=i), "001", "lan", "alerts",
                          "5710", 5, "sshd Failed password", [], f"sshd[{100+i}] Failed password from 10.2.0.5")
            for i in range(10)
        ]
        pub_old = [
            service.Event(f"old-{i}", "45.33.32.77", t0 - timedelta(hours=3, minutes=i), "001", "srv", "alerts",
                          "5710", 5, "sshd Failed password", [], f"sshd[{200+i}] Failed password from 45.33.32.77")
            for i in range(10)
        ]
        pub_recent = [
            service.Event("rec-1", "45.33.32.77", t0 - timedelta(minutes=2), "001", "srv", "alerts",
                          "5710", 5, "sshd Failed password", [], "sshd[301] Failed password from 45.33.32.77"),
            service.Event("rec-2", "45.33.32.77", t0 - timedelta(minutes=1), "001", "srv", "alerts",
                          "5710", 5, "sshd Failed password", [], "sshd[302] Failed password from 45.33.32.77"),
        ]
        with patch.object(service, "utc_now", return_value=t0), \
             patch.object(service, "fetch_events", new=AsyncMock(return_value=(priv_events + pub_old + pub_recent, [], []))):
            r1 = await service.scan(date(2026, 12, 16), scheduled=True)
        # Fresh IPs on first pass read 0 rows from DB (private skipped early, fresh public evaluated in memory)
        self.assertEqual(r1["refresh_rows_loaded"], 0)
        async with self.sessions() as db:
            priv = await db.scalar(select(BlockCandidate).where(BlockCandidate.ip == "10.2.0.5"))
            pub = await db.scalar(select(BlockCandidate).where(BlockCandidate.ip == "45.33.32.77"))
            self.assertEqual(priv.status, "excluida")
            self.assertEqual(priv.observed_count, 10)
            self.assertEqual(pub.status, "bajo_umbral")
            self.assertEqual(pub.observed_count, 12)
            self.assertEqual(pub.attempt_count, 2)

        # Next pass 1 min later with 1 new recent alert for public IP and 1 for private IP:
        # must load ONLY the 3 rows inside the 10-min window for 45.33.32.77 (not all 13) and 0 for 10.2.0.5!
        t1 = t0 + timedelta(minutes=1)
        next_events = [
            service.Event("p-new", "10.2.0.5", t1 - timedelta(seconds=10), "001", "lan", "alerts",
                          "5710", 5, "sshd Failed password", [], "sshd[999] Failed password from 10.2.0.5"),
            service.Event("rec-3", "45.33.32.77", t1 - timedelta(seconds=5), "001", "srv", "alerts",
                          "5710", 5, "sshd Failed password", [], "sshd[303] Failed password from 45.33.32.77"),
        ]
        with patch.object(service, "utc_now", return_value=t1), \
             patch.object(service, "fetch_events", new=AsyncMock(return_value=(next_events, [], []))):
            r2 = await service.scan(date(2026, 12, 16), scheduled=True)
        self.assertEqual(r2["refresh_mode"], "incremental")
        self.assertEqual(r2["refresh_rows_loaded"], 3)
        async with self.sessions() as db:
            pub = await db.scalar(select(BlockCandidate).where(BlockCandidate.ip == "45.33.32.77"))
            self.assertEqual(pub.observed_count, 13)
            self.assertEqual(pub.attempt_count, 3)

    async def test_restart_resumes_incremental_and_unexclude_backlog_legacy_match_full(self):
        t0 = datetime(2026, 12, 16, 14, 0)
        e_init = [
            service.Event("e-1", "45.33.32.88", t0 - timedelta(hours=2), "001", "srv", "alerts",
                          "1001", 3, "benign", [], "benign log from 45.33.32.88"),
            service.Event("e-2", "45.33.32.89", t0 - timedelta(hours=1), "001", "srv", "alerts",
                          "5710", 5, "sshd Failed password", [], "sshd[11] Failed password from 45.33.32.89"),
        ]
        # Backlog alert arriving 40 min old (outside 10-min window) for an IP previously sin_regla
        e_backlog = [
            service.Event("e-back", "45.33.32.88", t0 - timedelta(minutes=30), "001", "srv", "alerts",
                          "5710", 5, "sshd Failed password", [], "sshd[12] Failed password from 45.33.32.88"),
        ]

        async def run_edge_scenario(incremental_flag: bool):
            eng = create_async_engine("sqlite+aiosqlite:///:memory:")
            async with eng.begin() as conn:
                await conn.run_sync(Base.metadata.create_all)
            factory = async_sessionmaker(eng, expire_on_commit=False)
            prev_factory = service.async_session_factory
            service.async_session_factory = factory
            try:
                await service.seed()
                async with factory() as db:
                    cfg = await db.get(CandidateConfig, 1)
                    cfg.cursor_at = t0 - timedelta(minutes=5)
                    cfg.excluded_ips_json = json.dumps(["45.33.32.89/32"])
                    # Also seed a legacy_coverage row with 0 observations
                    db.add(BlockCandidate(
                        day="2026-12-16", ip="45.33.32.99", first_seen=t0 - timedelta(hours=3),
                        last_seen=t0 - timedelta(hours=3), decided_at=t0 - timedelta(hours=3),
                        decision_source="automatic", legacy_coverage=True, observed_count=0,
                    ))
                    await db.commit()

                with patch.object(service, "_incremental_refresh_enabled", return_value=incremental_flag), \
                     patch.object(service, "utc_now", return_value=t0), \
                     patch.object(service, "fetch_events", new=AsyncMock(return_value=(e_init, [], []))):
                    r1 = await service.scan(date(2026, 12, 16), scheduled=True)

                # Simulate backend process restart (new boot ID) + backlog alert outside 10-min window
                t1 = t0 + timedelta(minutes=2)
                with patch.object(service, "_PROCESS_BOOT_ID", "new-boot-after-restart"), \
                     patch.object(service, "_incremental_refresh_enabled", return_value=incremental_flag), \
                     patch.object(service, "utc_now", return_value=t1), \
                     patch.object(service, "fetch_events", new=AsyncMock(return_value=(e_backlog, [], []))):
                    r2 = await service.scan(date(2026, 12, 16), scheduled=True)

                # Un-exclude 45.33.32.89 -> config_changed must re-read full history and set bajo_umbral
                async with factory() as db:
                    cfg = await db.get(CandidateConfig, 1)
                    cfg.excluded_ips_json = "[]"
                    await db.commit()
                t2 = t1 + timedelta(minutes=2)
                with patch.object(service, "_incremental_refresh_enabled", return_value=incremental_flag), \
                     patch.object(service, "utc_now", return_value=t2), \
                     patch.object(service, "fetch_events", new=AsyncMock(return_value=([], [], []))):
                    r3 = await service.scan(date(2026, 12, 16), scheduled=True)

                async with factory() as db:
                    rows = (await db.scalars(
                        select(BlockCandidate).order_by(BlockCandidate.day, BlockCandidate.ip)
                    )).all()
                    snap = [
                        (r.day, r.ip, r.status, r.status_reason, r.observed_count, r.max_level, r.first_seen, r.last_seen)
                        for r in rows
                    ]
                return (r1, r2, r3), snap
            finally:
                service.async_session_factory = prev_factory
                await eng.dispose()

        (_, inc_r2, inc_r3), inc_snap = await run_edge_scenario(True)
        (_, _, _), full_snap = await run_edge_scenario(False)
        self.assertEqual(inc_snap, full_snap)
        # Process restart stayed incremental (no 5-min cold_start full)
        self.assertEqual(inc_r2["refresh_mode"], "incremental")
        self.assertEqual(inc_r3["refresh_reason"], "config_changed")
        by_ip = {ip: status for _, ip, status, *_ in inc_snap}
        self.assertEqual(by_ip["45.33.32.88"], "bajo_umbral")
        self.assertEqual(by_ip["45.33.32.89"], "bajo_umbral")
        self.assertEqual(by_ip["45.33.32.99"], "sin_evaluar")

    async def test_composite_index_used_by_sqlite_query_planner(self):
        async with self.engine.connect() as conn:
            plan_window = (await conn.execute(text(
                "EXPLAIN QUERY PLAN SELECT * FROM candidate_observations "
                "WHERE day = '2026-12-16' AND ip = '45.33.0.1' "
                "AND at >= '2026-12-16 13:55:00' AND at <= '2026-12-16 14:05:00' ORDER BY at"
            ))).fetchall()
            plan_full = (await conn.execute(text(
                "EXPLAIN QUERY PLAN SELECT * FROM candidate_observations "
                "WHERE day = '2026-12-16' AND ip = '45.33.0.1' ORDER BY at"
            ))).fetchall()
        self.assertTrue(any("ix_candidate_observations_day_ip_at" in str(r) for r in plan_window), plan_window)
        self.assertTrue(any("ix_candidate_observations_day_ip_at" in str(r) for r in plan_full), plan_full)
        self.assertFalse(any("TEMP B-TREE" in str(r) for r in plan_window), plan_window)

    async def test_reconcile_recent_day_processes_in_one_hour_slices_and_lease_is_3_min(self):
        await service.seed()
        now = datetime(2026, 12, 16, 15, 0)
        # Check lease TTL is 3 minutes
        with patch.object(service, "utc_now", return_value=now):
            async with self.sessions() as db:
                lease = await db.get(CandidateScanLease, 1)
                lease.expires_at = now - timedelta(seconds=1)
                await db.commit()
            owner = await service.acquire_scan_lease()
            async with self.sessions() as db:
                lease = await db.get(CandidateScanLease, 1)
                self.assertEqual(lease.expires_at, now + timedelta(minutes=3))
            await service.release_scan_lease(owner)

        calls: list[tuple[datetime, datetime]] = []

        async def fake_fetch(start: datetime, end: datetime, _include_archives: bool):
            calls.append((start, end))
            # Emit 1 late alert on the 2nd slice
            if len(calls) == 2:
                ev = service.Event("late-1", "45.33.32.42", end - timedelta(minutes=5), "001", "srv",
                                   "alerts", "5710", 5, "sshd Failed password", [],
                                   "sshd[404] Failed password from 45.33.32.42")
                return [ev], [], []
            return [], [], []

        with patch.object(service, "utc_now", return_value=now), \
             patch.object(service, "fetch_events", side_effect=fake_fetch):
            res = await service.reconcile_recent_day(date(2026, 12, 16), hours=24)

        self.assertEqual(res["slices"], 24)
        self.assertEqual(len(calls), 24)
        self.assertEqual(res["new_observations"], 1)
        async with self.sessions() as db:
            cand = await db.scalar(select(BlockCandidate).where(BlockCandidate.ip == "45.33.32.42"))
            self.assertIsNotNone(cand)
            self.assertEqual(cand.status, "bajo_umbral")
