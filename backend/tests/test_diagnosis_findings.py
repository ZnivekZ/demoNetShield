"""Offline diagnosis workflows. All inventories, providers and Groq are simulated."""
import json
import os
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

from pydantic import ValidationError
from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

os.environ.setdefault("JWT_SECRET_KEY", "0123456789abcdef0123456789abcdef")

import database
import models.fibot  # register tables used by the startup migration
from models.ai_diagnosis import SecurityFinding
from routers.ai_diagnosis import DiagnosisRequest, FollowUp
from services import ai_diagnosis_service as diagnosis
from services import finding_service as findings
from services.remediation_sources import correction_for_package
from services.wazuh_indexer import WazuhIndexerClient
from services.wazuh_service import WazuhService


CVE = "CVE-2026-1234"
RULE = dict(name="demo", platform="debian", release="12", source="Debian", start="0", fixed="3.0")
SOURCE = {"cve_id": CVE, "sources": [{"kind": "Debian", "url": "https://osv.dev/vulnerability/DEBIAN-" + CVE}],
          "rules": [RULE]}


class DiagnosisRules(unittest.TestCase):
    def test_scoped_sources_and_no_model_actions(self):
        cases = [{"ref": "0", "cve_id": CVE, "urls": ["https://a"]},
                 {"ref": "1", "cve_id": None, "urls": ["https://b"]}]
        def parse(impact, url):
            content = json.dumps({"actions": [{"title": "Cambiar equipo"}],
                                  "insights": [{"ref": "0", "impact": impact, "source_url": url}]})
            result = diagnosis._safe_ai_json(content, {"https://a", "https://b"}, cases)
            self.assertEqual(result["actions"], [])
            return result["insights"]

        self.assertFalse(parse("Otro caso", "https://b"))
        self.assertFalse(parse("CVE-2026-9999", "https://a"))
        self.assertFalse(parse("sudo apt install demo", None))
        self.assertEqual(parse("Impacto posible", "https://a")[0]["ref"], "0")

    def test_vendor_must_match_package_and_architecture(self):
        host = dict(os_platform="debian", os_version="12.4", os_arch="x86_64")
        entry = dict(package="demo", format="deb", version="1.0", arch="amd64", cve_id=CVE)
        self.assertEqual(correction_for_package(host, [entry], SOURCE)["fixed"], "3.0")
        for change in [dict(arch="arm64"), dict(version="3.1"), dict(format=None), dict(package="other")]:
            self.assertIsNone(correction_for_package(host, [entry | change], SOURCE))
        conflict = SOURCE | {"rules": [RULE, RULE | {"fixed": "4.0"}]}
        self.assertIsNone(correction_for_package(host, [entry], conflict))
        self.assertIsNone(correction_for_package(host, [entry], SOURCE | {"sources": []}))
        self.assertIsNone(correction_for_package(host | {"os_version": "11"}, [entry], SOURCE))

    def test_invalid_scope_or_manual_resolution_rejected(self):
        for params in [{"agent_id": ""}, {"agent_id": "all"}, {"agent": "001"}]:
            with self.assertRaises(ValidationError):
                DiagnosisRequest(**params)
        with self.assertRaises(ValidationError):
            FollowUp(follow_up="fixed")


class ScopeTests(unittest.IsolatedAsyncioTestCase):
    async def test_filter_applied_in_indexer(self):
        index = WazuhIndexerClient()
        response = Mock(json=lambda: {"hits": {"total": {"value": 0}, "hits": []}})
        client = SimpleNamespace(post=AsyncMock(return_value=response))
        with patch.object(index, "is_configured", return_value=True), \
                patch.object(index, "_get_client", return_value=client), \
                patch.object(index, "_breaker", Mock(is_open=lambda: False)):
            await index.get_current_vulnerability_findings(agent_id="001")
        query = client.post.call_args.kwargs["json"]["query"]
        self.assertEqual(query, {"bool": {"filter": [{"term": {"agent.id": "001"}}]}})

    async def test_unique_ip_requires_complete_exact_match(self):
        service = WazuhService()
        agent = {"id": "001", "ip": "192.168.1.9"}
        base = {"affected_items": [agent], "total_affected_items": 1}
        for change in [{}, {"total_affected_items": 2}, {"total_failed_items": 1},
                       {"affected_items": [agent | {"id": "002"}]}]:
            request = AsyncMock(return_value={"data": base | change})
            with patch.object(service, "_api_request", request):
                self.assertEqual(await service.has_unique_agent_ip("001", agent["ip"]), not change)
            self.assertEqual(request.call_args.kwargs["params"], {"q": "ip=192.168.1.9", "limit": 2})


class DiagnosisWorkflow(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        self.addAsyncCleanup(engine.dispose)
        self.engine = engine
        self.factory = async_sessionmaker(engine, expire_on_commit=False)
        async with engine.begin() as conn:
            await conn.run_sync(database.Base.metadata.create_all)
        now = datetime.now(timezone.utc).isoformat()
        self.host = dict(id="001", name="Pruebas", status="active", ip="192.168.1.9", last_keep_alive=now,
                         os_name="Debian", os_platform="debian", os_version="12", os_arch="amd64")
        self.wazuh = SimpleNamespace(
            get_agent_detail=AsyncMock(return_value=self.host),
            get_agents=AsyncMock(return_value=[self.host, self.host | {"id": "002", "name": "Otro"}]),
            has_unique_agent_ip=AsyncMock(return_value=False),
            get_agent_ports_snapshot=AsyncMock(return_value={"scanned_at": now, "ports": []}),
            get_syscheck_last_scan=AsyncMock(return_value=None), get_rootcheck_last_scan=AsyncMock(return_value=None))
        self.vuln = dict(agent_id="001", cve_id=CVE, package_name="demo", package_version="1.0",
                         package_arch="amd64", package_format="deb", severity="critical")
        self.inventory = AsyncMock(return_value=[self.vuln, self.vuln | {"agent_id": "002"}])
        self.alerts = AsyncMock(return_value={"max_level": 0, "observed_count": 0, "top_rules": [], "highlights": []})
        index = SimpleNamespace(get_current_vulnerability_findings=self.inventory, get_agent_alert_summary=self.alerts)
        router = SimpleNamespace(get_connections=AsyncMock(return_value=[]), get_nat_rules=AsyncMock(return_value=[
            {"chain": "dstnat", "to_addresses": self.host["ip"], "protocol": "tcp", "dst_port": "443"}]))
        self.usage = AsyncMock(return_value={})
        self.sources = AsyncMock(return_value=SOURCE)
        self.enterContext(patch.multiple(
            diagnosis, async_session_factory=self.factory, get_wazuh_service=lambda: self.wazuh,
            get_indexer_client=lambda: index, get_mikrotik_service=lambda: router,
            get_cisa_kev_service=lambda: SimpleNamespace(is_loaded=lambda: False),
            get_usage_contexts=self.usage, diagnosis_context=self.sources,
            _available_models=AsyncMock(return_value=()), _analyze=AsyncMock(side_effect=RuntimeError("offline"))))

    async def execute_run(self, target="001"):
        service = diagnosis.AiDiagnosisService()
        run_id = await service.start(target)
        await service._task
        run = await diagnosis.get_run(run_id)
        self.assertEqual(run["status"], "completed", run["error"])
        async with self.factory() as db:
            rows = await findings.list_findings(db, run_id, "001")
        return run, {row["kind"]: row for row in rows}

    async def test_one_agent_without_groq(self):
        run, rows = await self.execute_run()
        self.wazuh.get_agents.assert_not_awaited()
        self.wazuh.get_agent_detail.assert_awaited_once_with("001")
        self.inventory.assert_awaited_once_with(agent_id="001")
        self.usage.assert_awaited_once_with(self.wazuh, [self.vuln])
        self.wazuh.get_agent_ports_snapshot.assert_awaited_once_with("001")
        self.assertEqual(run["target_agent_id"], "001")
        self.assertEqual(run["processed_agents"], 1)
        self.assertIsNone(run["reports"][0]["ai"])
        self.assertIsNone(run["reports"][0]["snapshot"]["router"])
        detail = rows["cve"]["details"]
        self.assertTrue(all(detail[k] for k in ("observed_at", "evidence", "explanation", "steps", "checks", "links")))
        self.assertIn("3.0", detail["steps"][1])
        self.assertEqual((await diagnosis.get_run_history())[0]["target_agent_id"], "001")

    async def test_case_history_and_loss_of_telemetry(self):
        first, rows = await self.execute_run()
        case_id = rows["cve"]["id"]
        async with self.factory.begin() as db:
            case = await db.get(SecurityFinding, case_id)
            for invalid in [datetime.now(), datetime.now(timezone.utc) + timedelta(days=1)]:
                with self.assertRaises(ValueError):
                    await findings.update_follow_up(db, case, "awaiting_check", invalid)
            await findings.update_follow_up(db, case, "awaiting_check", datetime.now(timezone.utc))
        self.vuln["package_version"] = "2.0"
        _, rows = await self.execute_run()
        self.assertEqual(rows["cve"]["id"], case_id)
        self.assertEqual(rows["cve"]["follow_up"], "awaiting_check")
        self.assertTrue(rows["cve"]["intervention_at"])
        self.inventory.side_effect = RuntimeError("offline")
        _, rows = await self.execute_run()
        self.assertEqual(rows["cve"]["event"], "unknown")
        self.inventory.side_effect = None
        self.inventory.return_value = []
        _, rows = await self.execute_run()
        self.assertEqual(rows["cve"]["event"], "not_reported")
        self.assertEqual(rows["cve"]["follow_up"], "awaiting_check")
        self.inventory.return_value = [self.vuln]
        _, rows = await self.execute_run()
        self.assertEqual(rows["cve"]["reappearances"], 1)
        self.assertEqual(rows["cve"]["follow_up"], "pending")
        async with self.factory() as db:
            history = await findings.history(db, case_id)
            original = await findings.list_findings(db, first["id"], "001")
        self.assertEqual(original[0]["details"]["versions"], ["1.0"])
        self.assertEqual(history[3]["versions"], ["2.0"])
        self.assertEqual([h["event"] for h in history],
                         ["reappeared", "not_reported", "unknown", "observed", "follow_up", "first"])

    async def test_fleet_separates_agents_and_ignores_ambiguous_ip(self):
        run, rows = await self.execute_run(None)
        self.assertEqual(run["processed_agents"], 2)
        self.assertNotIn("nat", rows)
        async with self.factory() as db:
            other = await findings.list_findings(db, run["id"], "002")
        self.assertNotEqual(rows["cve"]["id"], other[0]["id"])
        self.sources.assert_awaited_once_with(CVE)

    async def test_ai_can_only_cite_a_checked_source_for_its_own_case(self):
        link = SOURCE["sources"][0] | {"checked_at": datetime.now(timezone.utc).isoformat()}
        self.sources.return_value = SOURCE | {"sources": [link]}
        async def analyze(payload, models):
            content = json.dumps({"assessment": "sudo apt install demo", "insights": [
                {"ref": "0", "impact": "Posible impacto local", "source_url": link["url"]}]})
            return diagnosis._safe_ai_json(content, set(), payload["findings"]), "test", None, 3
        with patch.object(diagnosis, "_analyze", analyze):
            first, rows = await self.execute_run()
            self.assertEqual(rows["cve"]["details"]["citation"], link["url"])
            self.assertEqual(first["reports"][0]["ai"]["assessment"], "")
            self.sources.side_effect = TimeoutError()
            _, rows = await self.execute_run()
            self.assertNotIn("citation", rows["cve"]["details"])

    async def test_missing_sources_and_stale_contact(self):
        self.sources.side_effect = RuntimeError("offline")
        self.wazuh.has_unique_agent_ip.return_value = True
        _, rows = await self.execute_run()
        self.assertIn("nat", rows)
        self.assertIn("manualmente", rows["cve"]["details"]["steps"][1])
        self.host["last_keep_alive"] = "2020-01-01T00:00:00Z"
        self.inventory.return_value = []
        self.alerts.return_value = {"max_level": 12, "observed_count": 3, "top_rules": [{"rule_id": "1", "level": 12}]}
        run, rows = await self.execute_run()
        self.assertIsNone(run["reports"][0]["snapshot"]["router"])
        self.assertEqual(rows["nat"]["event"], "unknown")
        self.assertEqual(rows["cve"]["event"], "unknown")
        self.assertEqual(rows["alert"]["details"]["priority"], "high")

    async def test_legacy_run_survives_repeated_migration(self):
        async with self.engine.begin() as conn:
            await conn.execute(text("ALTER TABLE ai_diagnosis_runs DROP COLUMN target_agent_id"))
            await conn.execute(text("INSERT INTO ai_diagnosis_runs "
                                    "(status, started_at, total_agents, processed_agents, snapshot_json, reports_json) "
                                    "VALUES ('completed', CURRENT_TIMESTAMP, 1, 1, '{}', '[{\"agent_id\":\"001\"}]')"))
        with patch.object(database, "engine", self.engine):
            await database.init_db()
            await database.init_db()
        run = await diagnosis.get_run()
        self.assertIsNone(run["target_agent_id"])
        self.assertEqual(run["reports"], [{"agent_id": "001"}])
