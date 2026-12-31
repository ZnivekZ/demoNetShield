"""Offline report scope, review, snapshot and scheduler regressions."""

import json
import os
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

from fastapi import HTTPException
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

os.environ.setdefault("JWT_SECRET_KEY", "0123456789abcdef0123456789abcdef")

from database import Base
from models.ai_diagnosis import AiDiagnosisRun, FindingEvent, SecurityFinding, FindingVerification
from models.daily_digest import DailyDigest
from models.prepared_report import PreparedReport
from models.saved_report import ReportSchedule
from schemas.reports import ReportPrepareRequest
from services.report_generation import REPORT_TEMPLATES, SOURCE_BY_ID, prepare_report, generate_report, select_rows
from services.report_scheduler import ReportScheduler
from services.report_scope import remember_investigation

NOW = datetime(2026, 12, 31, 11, tzinfo=timezone.utc)
CVE = "CVE-2026-1234"
DATES = dict(from_date="2026-12-25", to_date="2026-12-31")


class ReportCenterTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        self.addAsyncCleanup(engine.dispose)
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all, tables=[m.__table__ for m in (
                AiDiagnosisRun, SecurityFinding, FindingEvent, FindingVerification,
                DailyDigest, ReportSchedule, PreparedReport)])
        self.factory = async_sessionmaker(engine, expire_on_commit=False)
        self.db = await self.enterAsyncContext(self.factory())
        self.enterContext(patch("services.report_generation.get_settings",
                                return_value=SimpleNamespace(groq_api_key="mock")))
        self.enterContext(patch("services.report_generation.model_rate_wait", AsyncMock(return_value=0)))
        self.enterContext(patch("services.report_generation.record_usage", AsyncMock()))
        self.client = self.enterContext(patch("openai.AsyncOpenAI"))
        self.client.return_value.close = AsyncMock()
        self.complete = AsyncMock()
        self.client.return_value.chat.completions.create = self.complete
        self.models = self.enterContext(patch("services.ai_diagnosis_service._available_models", AsyncMock()))

    async def prepare(self, source, scope, dates=None):
        return await prepare_report(ReportPrepareRequest(prompt="Analizá el caso", data_sources=[source],
                                    scope=scope, date_range=dates), self.db)

    async def generate(self, preview, title):
        record = await self.db.get(PreparedReport, preview["preparation_id"])
        eid = preview["sources"][0]["rows"][0]["id"]
        result = dict(title=title, summary="Estado de los equipos en el período consultado.",
                      findings=[dict(text="Revisión de la evidencia disponible.", evidence_id=eid)],
                      recommendations=[dict(text="Comprobar las fuentes.", evidence_id=eid, priority="Alta")],
                      limitations=["Las conclusiones se limitan a la selección revisada."])
        self.complete.return_value = SimpleNamespace(usage=None, choices=[
            SimpleNamespace(message=SimpleNamespace(content=json.dumps(result)))])
        draft = await generate_report(record)
        self.assertEqual(self.complete.call_args.kwargs, preview["request"])
        return draft

    async def seed_days(self):
        for n in (0, 1, 2):
            end = NOW - timedelta(days=n)
            delta = dict(period_start=(end - timedelta(hours=24 if n != 2 else 12)).isoformat(),
                         period_end=end.isoformat(), alerts_available=True, alerts_today=100, critical_today=1,
                         alerts_sampled=True, summary=dict(actions=[dict(reason="Equipo sin contacto")]))
            self.db.add(DailyDigest(date=end.date().isoformat(), generated_at=end, risk_level="green",
                                    risk_score=10, delta_json=json.dumps(delta)))
        await self.db.flush()

    async def test_five_presets_generate_only_reviewed_evidence(self):
        await self.seed_days()
        self.assertEqual([t["id"] for t in REPORT_TEMPLATES], ["executive", "security", "patches", "agent", "trend"])

        async def collect(source, request):
            return dict(**SOURCE_BY_ID[source], status="ok", observed_at=NOW.isoformat(), truncated=False,
                        rows=[dict(id=source + ":0", data={"agent_id": "099"})])

        with patch("services.report_generation._fetch_source", collect):
            for template in REPORT_TEMPLATES:
                tid = template["id"]
                scope = {"kind": "agent", "agent_id": "099"} if tid == "agent" else (
                    {"kind": "trend"} if tid == "trend" else None)
                request = ReportPrepareRequest(**template, scope=scope, date_range=None if tid == "patches" else DATES)
                self.assertNotIn("glpi_tickets", request.data_sources)
                preview = await prepare_report(request, self.db)
                self.client.assert_not_called()
                draft = await self.generate(preview, template["name"])
                self.client.reset_mock()
                self.assertIn("Alcance y fuentes", draft["html_content"])
                self.assertIn("2026-12-31", draft["html_content"])
                self.assertIn(preview["sources"][0]["label"], draft["html_content"])
                if tid == "agent":
                    self.assertIn("Equipo 099", draft["html_content"])
        self.models.assert_not_awaited()

    async def test_trend_missing_and_short_windows_have_no_totals(self):
        await self.seed_days()
        preview = await self.prepare("trend", {"kind": "trend"}, DATES)
        rows = [r["data"] for r in preview["sources"][0]["rows"]]
        self.assertEqual(len(rows), 7)
        self.assertEqual([r.get("alerts") for r in rows], [None] * 5 + [100, 100])
        self.assertIn("sin ventana", rows[-3]["coverage"])
        draft = await self.generate(preview, "Evolución")
        self.assertIn("Sin cobertura comparable el 2026-12-25", draft["html_content"])
        monthly = await self.prepare("trend", {"kind": "trend"}, dict(DATES, from_date="2026-12-02"))
        self.assertEqual(len(monthly["sources"][0]["rows"]), 30)
        with self.assertRaises(HTTPException):
            await self.prepare("trend", {"kind": "trend"}, dict(DATES, from_date="2026-12-01"))

    async def test_changed_selection_or_missing_coverage_stops_generation(self):
        await self.seed_days()
        preview = await self.prepare("trend", {"kind": "trend"}, DATES)
        record = await self.db.get(PreparedReport, preview["preparation_id"])
        await select_rows(record, {"trend": [0]}, self.db)
        with self.assertRaises(HTTPException) as err:
            await generate_report(record, {"trend": list(range(7))})
        self.assertEqual(err.exception.status_code, 409)
        with self.assertRaises(HTTPException) as err:
            await generate_report(record, {"trend": [0]})
        self.assertEqual(err.exception.status_code, 422)
        self.client.assert_not_called()

    async def test_digest_must_match_original_generation(self):
        await self.seed_days()
        dates = dict(DATES, from_date="2026-12-31")
        preview = await self.prepare("digest", dict(kind="digest", at=NOW.isoformat()), dates)
        self.assertIn("Equipo sin contacto", preview["request"]["messages"][1]["content"])
        with self.assertRaises(HTTPException) as err:
            await self.prepare("digest", dict(kind="digest", at=(NOW + timedelta(minutes=1)).isoformat()), dates)
        self.assertEqual(err.exception.status_code, 409)

    async def test_finding_is_bound_to_run_and_agent(self):
        self.db.add(AiDiagnosisRun(id=3))
        self.db.add(SecurityFinding(id=98, agent_id="033", kind="cve", component="[]", last_run_id=3,
                                    first_seen=NOW, last_seen=NOW, priority="high"))
        self.db.add(FindingEvent(finding_id=98, run_id=3, event="first", details={"title": CVE}, created_at=NOW))
        self.db.add(FindingVerification(finding_id=98, run_id=3, status="persists", evidence={}))
        await self.db.flush()
        scope = dict(kind="finding", finding_id=98, agent_id="033", run_id=3)
        preview = await self.prepare("finding", scope)
        self.assertIn("persists", preview["request"]["messages"][1]["content"])
        for wrong in [dict(agent_id="002"), dict(run_id=2), dict(finding_id=1)]:
            with self.assertRaises(HTTPException):
                await self.prepare("finding", {**scope, **wrong})
        with self.assertRaises(HTTPException):
            await self.prepare("wazuh_agents", scope)

    async def test_investigation_filters_before_cap_and_rejects_missing_snapshot(self):
        agents = [dict(agent_id=str(i), name=f"Equipo {i}", os="Debian", status="potential", evidence=[])
                  for i in range(100)]
        remember_investigation(dict(cve_id=CVE, checked_at=NOW.isoformat(), agents=agents))
        scope = dict(kind="investigation", cve_id=CVE, at=NOW.isoformat())
        all_rows = await self.prepare("investigation", scope)
        self.assertTrue(all_rows["sources"][0]["truncated"])
        selected = await self.prepare("investigation", dict(scope, status="potential", search="Equipo 99"))
        rows = selected["sources"][0]["rows"]
        self.assertEqual([r["data"].get("agent_id") for r in rows], [None, "99"])
        with self.assertRaises(HTTPException):
            await self.prepare("investigation", dict(scope, cve_id="CVE-2025-1111"))
        with self.assertRaises(HTTPException):
            await select_rows(await self.db.get(PreparedReport, selected["preparation_id"]), {}, self.db)

    async def test_inventory_filters_at_index_before_top_forty(self):
        index = MagicMock()
        index.get_current_vulnerability_findings = AsyncMock(return_value=[
            dict(agent_id="001", cve_id=f"CVE-2026-{9000+i}") for i in range(80)] +
            [dict(agent_id="099", cve_id=CVE, package_name="demo")])
        with patch("services.wazuh_indexer.get_indexer_client", return_value=index), \
             patch("services.cisa_kev_service.get_cisa_kev_service") as kev:
            kev.return_value.is_loaded.return_value = False
            preview = await self.prepare("wazuh_cves", dict(kind="inventory", agent_id="099",
                                         cve_id=CVE, at=NOW.isoformat()))
        index.get_current_vulnerability_findings.assert_awaited_once_with(agent_id="099", cve_id=CVE)
        self.assertEqual([row["data"]["cve_id"] for row in preview["sources"][0]["rows"]], [CVE])

    async def test_agent_and_dates_filter_before_alert_limit(self):
        wz = MagicMock()
        wz.get_alerts_page = AsyncMock(return_value=dict(total=80, items=[dict(agent_id="099"), dict(agent_id="001")]))
        wz.get_agent_detail = AsyncMock(return_value={"id": "099"})
        scope = dict(kind="agent", agent_id="099")
        with patch("services.wazuh_indexer.get_indexer_client"), \
             patch("services.wazuh_service.get_wazuh_service", return_value=wz):
            preview = await self.prepare("wazuh_alerts", scope, DATES)
            await self.prepare("wazuh_agents", scope)
        wz.get_agent_detail.assert_awaited_once_with("099")
        args = wz.get_alerts_page.call_args.kwargs
        self.assertEqual(args["agent_id"], "099")
        self.assertTrue(args["to_date"].startswith("2026-12-31"))
        self.assertTrue(preview["sources"][0]["truncated"])
        self.assertNotIn("001", str(preview["sources"][0]["rows"]))

    async def test_scheduler_never_contacts_groq_even_when_configured(self):
        self.db.add(ReportSchedule(id=1, name="Semanal", prompt="Resumen de seguridad",
                                   data_sources='["wazuh_agents"]'))
        await self.db.commit()
        source = dict(id="wazuh_agents", label="Agentes", historical=False, observed_at=NOW.isoformat(),
                      truncated=False, status="ok", rows=[])
        with patch("database.async_session_factory", self.factory), \
             patch("services.report_generation._fetch_source", AsyncMock(return_value=source)):
            pending = await ReportScheduler().execute_schedule(1)
        record = await self.db.get(PreparedReport, pending["preparation_id"])
        self.assertEqual(json.loads(record.request_json)["schedule_id"], 1)
        self.models.assert_not_awaited()
        self.client.assert_not_called()
