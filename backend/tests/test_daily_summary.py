"""Offline checks of daily priority selection, evidence boundaries and saved summaries."""
import json
import os
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

os.environ.setdefault("JWT_SECRET_KEY", "0123456789abcdef0123456789abcdef")

from database import Base
from models.agent_category_override import AgentCategoryOverride
from models.ai_diagnosis import AiDiagnosisRun, FindingEvent, FindingVerification, SecurityFinding
from models.daily_digest import DailyDigest
from services.daily_summary import build_summary
from services.digest_service import DigestService, _get_period_boundaries
from services.wazuh_indexer import WazuhIndexerClient

NOW = datetime(2026, 12, 31, 13, tzinfo=timezone.utc)
YESTERDAY = NOW - timedelta(days=1)
CVE = "CVE-2026-1234"


def agent(aid="001", status="active", when=NOW, level="high"):
    return dict(agent_id=aid, agent_name="Pruebas-" + aid, status=status, last_keep_alive=when.isoformat(),
                current_cves_available=True, current_cve_details=[
                    dict(cve_id=CVE, package="libdemo", severity=level,
                         detected_at=(when - timedelta(days=10)).isoformat())])


def summary(agents, prior=(), matches=(), cases=None, alerts=()):
    delta = dict(period_start=YESTERDAY.isoformat(), current_cves_available=True)
    previous = dict(generated_at=YESTERDAY.isoformat(), agents_by_category={"server": prior},
                    cisa_kev_status="verified") if prior else None
    return build_summary(delta, {"server": agents}, previous, matches, cases or {}, alerts, NOW)


class SummaryRules(unittest.TestCase):
    def test_rank_kev_severity_confirmed_exposure_age_and_cap(self):
        host = agent()
        host["current_cve_details"] = [
            dict(cve_id=f"CVE-2026-100{i}", package="demo", severity=level,
                 detected_at=(NOW - timedelta(days=i)).isoformat())
            for i, level in enumerate(["low", "high", "high", "high", "medium", "medium", "critical"])]
        cases = {("001", "cve", ("CVE-2026-1001", "demo")): {"exposed": True}}
        result = summary([host], matches=[{"cve_id": "CVE-2026-1000"}], cases=cases)
        self.assertEqual([r["cve_id"][-1] for r in result["actions"]], list("06132"))
        self.assertEqual(sum(group["count"] for group in result["groups"].values()), 7)

    def test_lost_contact_missing_roster_or_absence_never_count_as_improvements(self):
        old = agent(when=YESTERDAY, level="critical")
        for hosts in [[], [agent(status="disconnected")], [agent(when=YESTERDAY)],
                      [agent() | {"current_cve_details": []}]]:
            result = summary(hosts, [old])
            self.assertEqual(result["groups"]["improved"]["count"], 0)
            self.assertEqual(result["groups"]["verified"]["count"], 0)

    def test_contact_recovery_and_severity_are_observed_changes_only(self):
        result = summary([agent(), agent("002"), agent("003", level="critical")],
                         [agent(when=YESTERDAY, level="critical"), agent("002", "disconnected", YESTERDAY),
                          agent("003", when=YESTERDAY)])
        groups = result["groups"]
        self.assertEqual(groups["improved"]["count"], 2)
        self.assertEqual(groups["worse"]["count"], 1)
        self.assertFalse(groups["verified"]["count"])

    def test_distinct_rules_and_package_versions_do_not_duplicate_cases(self):
        host = agent()
        host["current_cve_details"].append(host["current_cve_details"][0] | {"version": "2"})
        host["alert_details"] = [dict(rule_id="7", today_count=4, yesterday_count=0)]
        alert = dict(agent={"id": "001"}, rule=dict(level=12, id="7", description="Evento"))
        result = summary([host], alerts=[alert, alert])
        self.assertEqual(len(result["actions"]), 2)
        self.assertEqual(result["groups"]["new"]["items"][0]["origin"], "period")

    def test_verified_case_contradicted_by_inventory_is_highlighted(self):
        case = dict(finding_id=10, run_id=2, status="corrected", checked_at=NOW.isoformat())
        result = summary([agent()], cases={("001", "cve", (CVE, "libdemo")): case})
        self.assertEqual(result["groups"]["worse"]["items"][0]["finding_id"], 10)
        self.assertEqual(result["groups"]["verified"]["count"], 0)

    def test_newly_reported_again_is_not_an_improvement(self):
        case = dict(finding_id=7, run_id=3, reappeared=True, last_seen=NOW.isoformat())
        result = summary([agent()], [agent(when=YESTERDAY, level="critical")],
                         cases={("001", "cve", (CVE, "libdemo")): case})
        self.assertEqual(result["groups"]["worse"]["count"], 1)
        self.assertEqual(result["groups"]["improved"]["count"], 0)

    def test_recovery_verified_once_not_counted_twice(self):
        case = dict(finding_id=8, run_id=4, status="corrected", title="Sin contacto", checked_at=NOW.isoformat())
        result = summary([agent()], [agent(status="disconnected", when=YESTERDAY)],
                         cases={("001", "coverage", "contact"): case})
        self.assertEqual(result["groups"]["verified"]["count"], 1)
        self.assertEqual(result["groups"]["improved"]["count"], 0)

    def test_cutoff_is_eight_in_argentina(self):
        for hour, expected_day in [(10, 30), (11, 31)]:
            with patch("services.digest_service.datetime") as clock:
                clock.now.side_effect = lambda tz: NOW.replace(hour=hour).astimezone(tz)
                start, end, before, previous_end = _get_period_boundaries()
            self.assertEqual((end.day, end.hour), (expected_day, 11))
            self.assertEqual(end - start, timedelta(hours=24))
            self.assertEqual(previous_end, start)
            self.assertEqual(start - before, timedelta(hours=24))


class DigestWindow(unittest.IsolatedAsyncioTestCase):
    async def test_half_open_period_exact_total_and_sample(self):
        index = WazuhIndexerClient()
        raw = {"hits": {"total": {"value": 800, "relation": "eq"}, "hits": [{"_source": {}}]},
               "aggregations": {"critical": {"doc_count": 50}}}
        with patch.object(index, "_search_raw", new=AsyncMock(return_value=raw)) as search:
            window = await index.get_digest_window("from", "to")
            self.assertEqual(search.call_args.kwargs["query"]["range"]["@timestamp"], {"gte": "from", "lt": "to"})
            self.assertEqual((window["total"], window["critical"], window["truncated"]), (800, 50, True))
            for invalid in [{}, raw | {"timed_out": True}, raw | {"_shards": {"failed": 1}}]:
                search.return_value = invalid
                with self.assertRaises(RuntimeError):
                    await index.get_digest_window("from", "to")


class DailyPersistence(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        self.addAsyncCleanup(engine.dispose)
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all, tables=[m.__table__ for m in (
                AiDiagnosisRun, SecurityFinding, FindingEvent, FindingVerification, DailyDigest, AgentCategoryOverride)])
        self.db = await self.enterAsyncContext(async_sessionmaker(engine, expire_on_commit=False)())
        self.svc = DigestService()
        self.svc._settings = SimpleNamespace(groq_api_key="offline")
        now = datetime.now(timezone.utc)
        self.since = now - timedelta(hours=2)
        self.entry = dict(agent_id="001", cve_id=CVE, severity="critical", package_name="libdemo",
                          package_version="1", detected_at=self.since.isoformat())
        self.inventory = dict(current=[self.entry], today=[], yesterday=[], checked_at=now.isoformat())
        self.roster = dict(agents=[dict(id="001", name="privado", status="active", last_keep_alive=now.isoformat())],
                           scan_status=[dict(agent_id="001", last_syscheck=now.isoformat(), last_rootcheck=now.isoformat())])
        self.alerts = AsyncMock(return_value=dict(today=[], yesterday=[], total=1000, prior_total=700,
                                                  critical=20, prior_critical=10, sampled=True))
        self.enterContext(patch.multiple(self.svc, _is_mock=lambda: False, _fetch_alerts_both_periods=self.alerts,
                          _fetch_cves_both_periods=AsyncMock(return_value=self.inventory),
                          _fetch_agents_and_scans=AsyncMock(return_value=self.roster),
                          _fetch_transient_incidents=AsyncMock(return_value=[]),
                          _check_detector_health=AsyncMock(return_value={"healthy": True})))
        self.enterContext(patch("services.digest_service.get_usage_contexts", AsyncMock(return_value={})))
        wazuh = SimpleNamespace(get_agent_ports_snapshot=AsyncMock(return_value={"ports": []}))
        self.enterContext(patch("services.wazuh_service.get_wazuh_service", return_value=wazuh))
        kev = SimpleNamespace(refresh=AsyncMock(), is_loaded=lambda: True, catalog_size=lambda: 1,
                              last_updated=lambda: now.isoformat(), match_confirmed_vulnerabilities=lambda _: [])
        self.enterContext(patch("services.cisa_kev_service.get_cisa_kev_service", return_value=kev))
        self.ai = self.enterContext(patch("services.groq_service.GroqService.analyze_digest",
                                          AsyncMock(return_value=("Informe breve", "demo", False))))

    async def add_finding(self):
        run = AiDiagnosisRun(status="completed")
        self.db.add(run)
        await self.db.flush()
        stamp = self.since.replace(tzinfo=None)
        case = SecurityFinding(agent_id="001", kind="cve", component=json.dumps([CVE, "libdemo"]),
                               first_seen=stamp, last_seen=stamp, last_run_id=run.id, priority="high")
        self.db.add(case)
        await self.db.flush()
        self.db.add(FindingEvent(finding_id=case.id, run_id=run.id, event="first",
                                 details={"title": CVE, "steps": ["Revisar el aviso."]}))
        await self.db.commit()
        return case

    async def test_regeneration_reads_cases_without_writing_them(self):
        case = await self.add_finding()
        first = await self.svc.generate(db=self.db)
        second = await self.svc.generate(db=self.db, force=True)
        self.assertEqual(first["id"], second["id"])
        self.assertEqual(second["delta"]["alerts_today"], 1000)
        self.assertEqual(second["delta"]["critical_today"], 20)
        self.assertEqual(first["delta"]["summary"]["actions"][0]["finding_id"], case.id)
        self.assertTrue(second["delta"]["alerts_sampled"])
        for model in (DailyDigest, SecurityFinding, FindingEvent):
            self.assertEqual(await self.db.scalar(select(func.count()).select_from(model)), 1)
        self.ai.assert_not_awaited()

    async def test_stored_summary_is_frozen_and_verification_is_scoped(self):
        case = await self.add_finding()
        first = await self.svc.generate(db=self.db)
        self.inventory["current"] = []
        self.db.add(FindingVerification(finding_id=case.id, run_id=case.last_run_id, status="corrected", evidence={}))
        await self.db.commit()
        saved = await self.svc.get_by_date_from_db(first["date"], self.db)
        self.assertEqual(saved["delta"]["summary"], first["delta"]["summary"])
        after = await self.svc.generate(db=self.db, force=True)
        self.assertEqual(after["delta"]["summary"]["groups"]["verified"]["count"], 1)
        self.assertFalse(after["delta"]["summary"]["actions"])
        case.intervention_at = datetime.now(timezone.utc).replace(tzinfo=None)
        await self.db.commit()
        again = await self.svc.generate(db=self.db, force=True)
        self.assertFalse(again["delta"]["summary"]["groups"]["verified"]["count"])

    async def test_explicit_ai_only_and_failure_preserves_summary(self):
        await self.svc.generate(db=self.db, method="scheduled", include_ai=True)
        self.ai.assert_not_awaited()
        result = await self.svc.generate(db=self.db, force=True, include_ai=True)
        self.assertEqual(result["ai_summary"], "Informe breve")
        self.assertNotIn("privado", json.dumps(self.ai.await_args.args[0]))
        self.ai.side_effect = TimeoutError()
        failed = await self.svc.generate(db=self.db, force=True, include_ai=True)
        self.assertIsNone(failed["ai_summary"])
        self.assertTrue(failed["delta"]["summary"]["actions"])

    async def test_unavailable_alerts_not_presented_as_clean(self):
        self.alerts.side_effect = TimeoutError()
        self.svc._fetch_agents_and_scans.side_effect = TimeoutError()
        result = await self.svc.generate(db=self.db)
        self.assertFalse(result["delta"]["alerts_available"])
        self.assertFalse(result["delta"]["agents_available"])
        self.assertTrue(result["delta"]["summary"]["warnings"])
        self.assertTrue(any(a["cve_id"] == CVE for a in result["delta"]["summary"]["actions"]))
        self.assertFalse(result["delta"]["summary"]["groups"]["improved"]["count"])
        self.assertTrue((await self.svc.get_history_from_db(db=self.db))[0]["incomplete"])
