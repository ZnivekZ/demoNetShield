"""Public feeds and equipment are simulated. No Groq client is used."""

import os
import unittest
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import httpx

os.environ.setdefault("JWT_SECRET_KEY", "0123456789abcdef0123456789abcdef")

from routers.wazuh import investigate_cve
from services import cve_catalogs as catalogs
from services.cve_investigation import _before, assess_agent, investigate

ID = "CVE-2025-12345"
STAMP = datetime.now(timezone.utc).isoformat()
HOST = dict(id="001", name="demo", os_name="Ubuntu", os_version="22.04.5",
            os_arch="x86_64", status="active", last_keep_alive=STAMP)
PKG = dict(name="sample", version="1:2.0-1ubuntu1.9", architecture="amd64", format="deb")
SCAN = dict(packages_status="current", packages_scanned_at=STAMP, packages=[PKG])
HIT = dict(agent_id="001", agent_name="demo", cve_id=ID, status="active",
           package_name="sample", package_version=PKG["version"])
FIX = "1:2.0-1ubuntu1.10"
OSV = {"id": "UBUNTU-" + ID, "affected": [{
    "package": {"name": "src-sample", "ecosystem": "Ubuntu:22.04:LTS"},
    "ecosystem_specific": {"binaries": [{"binary_name": "sample", "binary_version": FIX}]},
    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": FIX}]}],
}]}
CTI = {"cveMetadata": {"cveId": ID}, "containers": {"adp": [{"affected": [{
    "vendor": "canonical", "platforms": ["jammy"], "product": "sample",
    "versions": [{"status": "affected", "version": "0", "lessThan": FIX, "versionType": "custom"}],
}]}]}}
RULES = list(catalogs._cti_rules(CTI["containers"])) + list(catalogs._osv_rules(OSV, "Ubuntu"))


def assess(agent=HOST, snapshot=SCAN, findings=None, rules=RULES):
    return assess_agent(agent, snapshot, findings or [], rules, index_available=True, contact_max_age=1800)


class ComparisonTests(unittest.TestCase):
    def test_native_version_order_and_invalid_inputs(self):
        self.assertTrue(_before("1:2.0-1ubuntu1.9", FIX))
        self.assertTrue(_before("2.0~rc1", "2.0"))
        self.assertFalse(_before("1:1.0", "9.0"))
        self.assertIsNone(_before("-invalid", FIX))

    def test_versioned_binary_and_distribution(self):
        self.assertEqual(assess()["status"], "potential")
        self.assertEqual(assess()["coverage"], "rule")
        fixed = dict(SCAN, packages=[dict(PKG, version=FIX)])
        self.assertEqual(assess(snapshot=fixed)["status"], "unaffected")
        self.assertEqual(assess(snapshot=fixed, findings=[HIT])["status"], "detected")
        self.assertTrue(assess(snapshot=fixed, findings=[HIT])["warnings"])
        self.assertEqual(assess(agent=dict(HOST, os_version="24.04"))["status"], "unknown")
        self.assertEqual(assess(agent=dict(HOST, os_name="Windows"))["status"], "unknown")
        self.assertEqual(assess(snapshot=dict(SCAN, packages=[]))["status"], "unknown")

    def test_disagreement_and_gaps_never_clear_a_host(self):
        for agent, scan in [
            (dict(HOST, status="disconnected"), SCAN),
            (dict(HOST, os_arch="arm64"), SCAN),
            (HOST, dict(SCAN, packages=[dict(PKG, format="rpm")])),
            (HOST, dict(SCAN, packages_status="partial")),
            (HOST, dict(SCAN, packages_status="stale")),
            (HOST, dict(SCAN, packages=[dict(PKG, version="")])),
        ]:
            self.assertEqual(assess(agent, scan)["status"], "unknown")
            self.assertEqual(assess(agent, scan, [HIT])["status"], "detected")
        self.assertEqual(assess(rules=[RULES[0], dict(RULES[1], fixed=PKG["version"])])["status"], "unknown")

    def test_debian_backport_is_scoped_to_release_and_architecture(self):
        rule = dict(RULES[-1], platform="debian", release="12", fixed="2.0-1~deb12u1", arch="amd64")
        host = dict(HOST, os_name="Debian GNU/Linux", os_version="12.4")
        scan = dict(SCAN, packages=[dict(PKG, version="2.0-1~deb12u1")])
        self.assertEqual(assess(host, scan, rules=[rule])["status"], "unaffected")
        self.assertEqual(assess(host, scan, rules=[dict(rule, arch="arm64")])["status"], "unknown")


class InvestigationTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        catalogs._cache.clear()
        self.addCleanup(catalogs._cache.clear)
        self.wazuh = SimpleNamespace(get_agents=AsyncMock(return_value=[HOST]),
                                     get_agent_packages=AsyncMock(return_value=SCAN))
        self.indexer = SimpleNamespace(get_current_vulnerability_findings=AsyncMock(return_value=[]))
        self.kev = SimpleNamespace(is_loaded=lambda: True, refresh=AsyncMock(),
                                   last_updated=lambda: STAMP, entries_by_cve=lambda: {})
        self.enterContext(patch.object(catalogs, "get_cisa_kev_service", return_value=self.kev))

    async def test_invalid_id_never_contacts_sources(self):
        with patch.object(catalogs, "_document", new_callable=AsyncMock) as fetch:
            for value in ("sample", ID + "?x", "CVE-2025-12", ID + "/other"):
                self.assertFalse((await investigate_cve(value, service=self.wazuh)).success)
            fetch.assert_not_awaited()
            self.wazuh.get_agents.assert_not_awaited()

    async def test_unknown_and_public_outage_without_local_detections(self):
        for status, effect in [("missing", None), ("unavailable", httpx.ReadTimeout("offline"))]:
            catalogs._cache.clear()
            with patch.object(catalogs, "_document", AsyncMock(return_value=None, side_effect=effect)):
                result = await investigate(ID, self.wazuh, self.indexer)
            self.assertEqual(result["sources"][0]["status"], status)
            self.assertEqual(result["counts"]["unknown"], 1)
            self.assertEqual(result["counts"]["detected"], 0)

    async def test_public_cve_without_local_match_and_partial_source_failure(self):
        calls = []
        async def get(client, url, **kwargs):
            calls.append((url, kwargs))
            if "nist.gov" in url:
                raise httpx.ReadTimeout("NVD offline")
            body = CTI if "wazuh.com" in url else OSV if "UBUNTU" in url else None
            return httpx.Response(200 if body else 404, json=body, request=httpx.Request("GET", url))

        with patch.object(httpx.AsyncClient, "get", get):
            result = await investigate(ID.lower(), self.wazuh, self.indexer)
        self.assertEqual(result["counts"]["potential"], 1)
        self.assertEqual(result["counts"]["detected"], 0)
        self.assertEqual(result["sources"][0]["status"], "unavailable")
        self.assertEqual(result["sources"][1]["status"], "found")
        self.assertEqual(result["agents"][0]["evidence"][0]["fixed"], FIX)
        self.assertNotIn("demo", str(calls))
        self.assertNotIn(PKG["version"], str(calls))
        self.indexer.get_current_vulnerability_findings.assert_awaited_once_with(cve_id=ID)

    async def test_index_unavailable_and_active_findings_survive_lost_roster(self):
        with patch.object(catalogs, "_document", AsyncMock(return_value=None)):
            self.indexer.get_current_vulnerability_findings.side_effect = TimeoutError()
            result = await investigate(ID, self.wazuh, self.indexer)
            self.assertFalse(result["index_available"])
            self.assertTrue(result["warnings"])
            self.indexer.get_current_vulnerability_findings.side_effect = None
            self.indexer.get_current_vulnerability_findings.return_value = [
                HIT, dict(HIT, agent_id="002", status="Solved"), dict(HIT, agent_id="003", cve_id=ID+"9")]
            self.wazuh.get_agents.side_effect = TimeoutError()
            result = await investigate(ID, self.wazuh, self.indexer)
            self.assertFalse(result["agents_available"])
            self.assertEqual(len(result["agents"]), 1)
            self.assertEqual(result["counts"]["detected"], 1)

    async def test_mismatched_response_and_kev_unavailable(self):
        self.kev.is_loaded = lambda: False
        self.kev.initialize = AsyncMock()
        response = httpx.Response(200, json={"cveMetadata": {"cveId": ID+"1"}, "id": "other"},
                                  request=httpx.Request("GET", "https://example.org"))
        with patch.object(httpx.AsyncClient, "get", AsyncMock(return_value=response)):
            result = await catalogs.get_catalogs(ID)
        self.assertTrue(all(s["status"] == "unavailable" for s in result["sources"]))
        self.assertFalse(result["rules"])

