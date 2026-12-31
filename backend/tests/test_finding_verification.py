"""Offline verification checks with synthetic snapshots and a temporary database."""
import json
import os
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

os.environ.setdefault("JWT_SECRET_KEY", "0123456789abcdef0123456789abcdef")

from database import Base
from models.ai_diagnosis import AiDiagnosisRun, FindingEvent, FindingVerification, SecurityFinding
from routers.ai_diagnosis import verify as verify_endpoint, VerificationRequest
from services import finding_service as findings
from services import verification_service as service
from services.package_inventory import PackageInventory
from services.wazuh_service import WazuhService

CVE = "CVE-2026-1234"


class VerificationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        self.addAsyncCleanup(engine.dispose)
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all, tables=[
                m.__table__ for m in (AiDiagnosisRun, SecurityFinding, FindingEvent, FindingVerification)])
        self.db = await self.enterAsyncContext(async_sessionmaker(engine, expire_on_commit=False)())
        now = datetime.now(timezone.utc)
        self.stamp = (now - timedelta(minutes=3)).isoformat()
        self.original = now - timedelta(days=2)
        self.host = dict(id="001", status="active", last_keep_alive=now.isoformat(), ip="192.168.1.7",
                         os_name="Debian", os_platform="debian", os_version="12", os_arch="x86_64")
        self.package = dict(name="demo", version="3.1", format="deb", architecture="amd64")
        self.inventory = dict(packages=[self.package], packages_expected=1, packages_status="current",
                              packages_scanned_at=self.stamp)
        self.ports = dict(ports=[], truncated=False, scanned_at=self.stamp)
        self.wazuh = SimpleNamespace(get_agent_detail=AsyncMock(return_value=self.host),
                                     get_agent_packages=AsyncMock(return_value=self.inventory),
                                     get_agent_ports_snapshot=AsyncMock(return_value=self.ports),
                                     get_agent_cve_usage_context=AsyncMock(),
                                     has_unique_agent_ip=AsyncMock(return_value=True))
        self.index = SimpleNamespace(get_current_vulnerability_findings=AsyncMock(return_value=[]),
                                     get_agent_alert_summary=AsyncMock())
        self.router = SimpleNamespace(get_nat_rules=AsyncMock(return_value=[]),
                                      get_firewall_rules=AsyncMock(return_value=[]))
        self.source = {"cve_id": CVE, "sources": [{"kind": "Debian", "url": "https://osv.dev/vulnerability/DEBIAN-" + CVE}],
                       "rules": [dict(name="demo", platform="debian", release="12", source="Debian",
                                      start="0", fixed="3.0")]}
        self.enterContext(patch.multiple(service, get_wazuh_service=lambda: self.wazuh,
                                         get_indexer_client=lambda: self.index, get_mikrotik_service=lambda: self.router,
                                         diagnosis_context=AsyncMock(return_value=self.source)))
        self.port = dict(local_ip="192.168.1.7", local_port=443, protocol="tcp", scan_time=self.original.isoformat())
        self.snapshot = {**self.host, "agent_id": "001", "observed_at": self.original.isoformat(),
                         "ports": [self.port], "cves": [dict(cve_id=CVE, package="demo", version="1.0",
                                                            format="deb", arch="amd64")]}
        self.run = AiDiagnosisRun(status="completed", snapshot_json=json.dumps([self.snapshot]))
        self.db.add(self.run)
        await self.db.flush()

    async def add_case(self, kind="cve", component=None):
        component = [CVE, "demo"] if component is None else component
        self.run.snapshot_json = json.dumps([self.snapshot])
        await findings.record_findings(self.db, self.run.id, self.snapshot, [
            dict(kind=kind, component=json.dumps(component), priority="review", evidence=["Original"])])
        await self.db.commit()
        rows = await findings.list_findings(self.db, self.run.id, "001")
        self.case = await self.db.get(SecurityFinding, rows[0]["id"])
        return self.case

    async def check(self, expected, restart="unknown"):
        result = (await verify_endpoint(self.case.id, VerificationRequest(restart=restart), self.db)).data
        await self.db.commit()
        self.assertEqual(result["status"], expected, result)
        self.assertTrue(result["before"] and result["rule"])
        if expected != "corrected":
            self.assertTrue(result["pending"])
        return result

    async def test_upgrade_restart_and_history_invalidation(self):
        await self.add_case()
        await self.check("partial")
        result = await self.check("corrected", "confirmed")
        self.wazuh.get_agent_packages.assert_awaited_with("001", refresh=True)
        self.index.get_current_vulnerability_findings.assert_awaited_with(cve_id=CVE, agent_id="001")
        self.assertEqual(result["scanned_at"], self.stamp)
        self.assertEqual((await findings.list_findings(self.db, self.run.id, "001"))[0]["verification_status"], "corrected")
        self.assertEqual(self.case.follow_up, "pending")
        await findings.update_follow_up(self.db, self.case, "awaiting_check", datetime.now(timezone.utc) - timedelta(minutes=1))
        self.assertIsNone((await findings.list_findings(self.db, self.run.id, "001"))[0]["verification_status"])
        self.assertFalse((await service.verification_history(self.db, self.case))[0]["current"])
        await self.check("waiting", "confirmed")

    async def test_old_inventory_never_closes_or_duplicates(self):
        await self.add_case()
        self.inventory["packages_scanned_at"] = self.original.isoformat()
        first = await self.check("waiting", "confirmed")
        second = await self.check("waiting", "confirmed")
        self.assertTrue(second["reused"])
        self.assertEqual(first["id"], second["id"])
        self.index.get_current_vulnerability_findings.assert_not_awaited()

    async def test_disappearance_alone_or_incomplete_inventory_is_not_a_fix(self):
        await self.add_case()
        self.package["version"] = "1.0"
        await self.check("insufficient", "not_required")
        self.package["version"] = "3.1"
        self.inventory["packages_status"] = "partial"
        await self.check("insufficient", "not_required")
        self.inventory["packages_status"] = "current"
        self.inventory["packages_expected"] = 2
        await self.check("insufficient", "not_required")

    async def test_offline_agent_and_missing_index(self):
        await self.add_case()
        self.host["status"] = "disconnected"
        await self.check("insufficient", "confirmed")
        self.wazuh.get_agent_packages.assert_not_awaited()
        self.host["status"] = "active"
        self.index.get_current_vulnerability_findings.side_effect = TimeoutError()
        await self.check("insufficient", "confirmed")
        self.assertEqual(self.case.observation, "observed")

    async def test_reused_agent_id_cannot_close_an_old_case(self):
        await self.add_case()
        self.host["date_add"] = self.stamp
        await self.check("insufficient", "confirmed")
        self.wazuh.get_agent_packages.assert_not_awaited()

    async def test_active_detection_matches_current_version_or_conflicts(self):
        await self.add_case()
        self.index.get_current_vulnerability_findings.return_value = [
            dict(agent_id="001", cve_id=CVE, package_name="demo", package_version="1.0")]
        await self.check("insufficient")
        self.package["version"] = "1.0"
        await self.check("persists")

    async def test_removal_then_reappearance(self):
        await self.add_case()
        self.package["name"] = "other"
        await self.check("corrected", "not_required")
        second = AiDiagnosisRun(status="completed")
        self.db.add(second)
        await self.db.flush()
        self.snapshot["observed_at"] = datetime.now(timezone.utc).isoformat()
        await findings.record_findings(self.db, second.id, self.snapshot, [
            dict(kind="cve", component=self.case.component, priority="high", evidence=["Reapareció"])])
        await self.db.commit()
        row = (await findings.list_findings(self.db, second.id, "001"))[0]
        self.assertEqual(row["event"], "reappeared")
        self.assertEqual(row["reappearances"], 1)
        self.assertIsNone(row["verification_status"])

    async def test_kernel_still_running_and_new_boot(self):
        original = "linux-image-6.1.0-1-amd64"
        self.snapshot["cves"][0]["package"] = original
        await self.add_case("cve", [CVE, original])
        self.package["name"] = "linux-image-6.1.0-2-amd64"
        runtime = dict(kernel_release="6.1.0-1-amd64", os_scanned_at=self.stamp)
        self.wazuh.get_agent_cve_usage_context.return_value = runtime
        await self.check("partial", "confirmed")
        runtime["kernel_release"] = "6.1.0-2-amd64"
        runtime["os_scanned_at"] = self.original.isoformat()
        await self.check("waiting")
        runtime["os_scanned_at"] = self.stamp
        await self.check("corrected")
        runtime["kernel_release"] = "6.1.0-3-amd64"
        await self.check("insufficient")

    async def test_track_port_and_check_protocol_interface_and_wildcard(self):
        tracked = await findings.track_port(self.db, self.run.id, "001", 0)
        self.assertEqual(tracked, await findings.track_port(self.db, self.run.id, "001", 0))
        with self.assertRaises(ValueError):
            await findings.track_port(self.db, self.run.id, "002", 0)
        self.case = await self.db.get(SecurityFinding, tracked["id"])
        self.ports["ports"] = [self.port | {"local_ip": "0.0.0.0", "scan_time": self.stamp}]
        await self.check("persists")
        self.ports["ports"][0]["protocol"] = "udp"
        self.ports["truncated"] = True
        await self.check("insufficient")
        self.ports["truncated"] = False
        await self.check("corrected")

    async def test_contact_recovery(self):
        await self.add_case("coverage", "contact")
        self.host["status"] = "disconnected"
        await self.check("persists")
        self.host["status"] = "active"
        await self.check("corrected")

    async def test_newer_contact_required_after_intervention(self):
        await self.add_case()
        self.case.intervention_at = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(minutes=1)
        await self.db.commit()
        self.host["last_keep_alive"] = self.stamp
        await self.check("waiting", "confirmed")
        self.wazuh.get_agent_packages.assert_not_awaited()

    async def test_conflicting_provider_rules_and_wrong_arch(self):
        await self.add_case()
        self.source["rules"][0]["arch"] = "amd64"
        self.package["architecture"] = "all"
        await self.check("insufficient", "confirmed")
        self.package["architecture"] = "amd64"
        self.source["rules"].append(self.source["rules"][0] | {"fixed": "4.0"})
        await self.check("insufficient", "confirmed")

    async def test_coverage_is_independent_from_vulnerability_resolution(self):
        await self.add_case("coverage", "cves")
        self.index.get_current_vulnerability_findings.return_value = [{"agent_id": "001", "cve_id": CVE}]
        result = await self.check("corrected")
        self.assertIn("disponibilidad", result["summary"])
        self.wazuh.get_agent_packages.assert_not_awaited()

    async def test_ports_coverage_rejects_previous_and_partial_scans(self):
        await self.add_case("coverage", "ports")
        self.ports["scanned_at"] = self.original.isoformat()
        await self.check("waiting")
        self.ports["scanned_at"] = self.stamp
        self.ports["truncated"] = True
        await self.check("insufficient")
        self.ports["truncated"] = False
        await self.check("corrected")

    async def test_nat_unique_ip_and_rules_never_prove_reachability(self):
        await self.add_case("nat", ["tcp", "443", "", ""])
        self.wazuh.has_unique_agent_ip.return_value = False
        await self.check("insufficient")
        self.router.get_nat_rules.assert_not_awaited()
        self.wazuh.has_unique_agent_ip.return_value = True
        self.router.get_nat_rules.return_value = [dict(chain="dstnat", protocol="tcp", dst_port="443",
                                                       to_addresses=self.host["ip"])]
        await self.check("persists")
        self.router.get_nat_rules.return_value = []
        await self.check("insufficient")
        self.router.get_firewall_rules.assert_awaited()

    async def test_alert_drop_does_not_close_case(self):
        await self.add_case("alert", "42")
        summary = dict(observed_count=7, max_level=10, truncated=False)
        self.index.get_agent_alert_summary.return_value = summary
        await self.check("persists")
        self.assertEqual(self.index.get_agent_alert_summary.call_args.kwargs["rule_id"], "42")
        summary["max_level"] = 0
        await self.check("insufficient")
        self.case.intervention_at = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(minutes=10)
        await self.db.commit()
        self.index.get_agent_alert_summary.reset_mock()
        await self.check("insufficient")
        self.index.get_agent_alert_summary.assert_not_awaited()


class SnapshotTests(unittest.IsolatedAsyncioTestCase):
    async def test_refresh_bypasses_short_cache(self):
        item = {"name": "demo", "version": "1", "scan_time": datetime.now(timezone.utc).isoformat()}
        request = AsyncMock(return_value={"data": {"affected_items": [item], "total_affected_items": 1}})
        cache = PackageInventory(request, 3600)
        await cache.get("001")
        item["version"] = "2"
        self.assertEqual((await cache.get("001"))["packages"][0]["version"], "1")
        self.assertEqual((await cache.get("001", refresh=True))["packages"][0]["version"], "2")

    async def test_incomplete_ports_and_scan_without_listeners(self):
        stamp = datetime.now(timezone.utc).isoformat()
        data = {"affected_items": [{"protocol": "tcp", "state": "established", "scan_time": stamp}], "total_affected_items": 2}
        wazuh = WazuhService()
        with patch.object(wazuh, "_api_request", AsyncMock(return_value={"data": data})):
            self.assertTrue((await wazuh.get_agent_ports_snapshot("001"))["truncated"])
            data["total_affected_items"] = 1
            result = await wazuh.get_agent_ports_snapshot("001")
            self.assertEqual(result, {"ports": [], "scanned_at": stamp, "truncated": False})
