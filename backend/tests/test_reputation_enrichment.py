"""Provider isolation, input validation and opt-in actions for Reputación."""

import asyncio
import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import httpx

from services import reputation_enrichment as enrichment


class ReputationEnrichmentTests(unittest.TestCase):
    def setUp(self):
        enrichment._CACHE.clear()
        self.settings = SimpleNamespace(
            ipqualityscore_api_key="", otx_api_key="", threatfox_auth_key="",
            safebrowsing_api_key="test-key", phishtank_app_key="",
            urlhaus_auth_key="", urlscan_api_key="", disify_api_key="",
            gravatar_api_key="", globalping_api_token="",
        )

    def _with_transport(self, handler, action):
        original_client = httpx.AsyncClient
        transport = httpx.MockTransport(handler)

        def client_factory(*args, **kwargs):
            return original_client(*args, transport=transport, **kwargs)

        with patch.object(enrichment, "get_settings", return_value=self.settings), \
             patch.object(enrichment.httpx, "AsyncClient", side_effect=client_factory):
            return asyncio.run(action())

    def test_rejects_private_web_targets_and_invalid_mail(self):
        for target in ("http://127.0.0.1/", "http://user:pass@example.org/",
                       "http://example.org:8080/", "http://bad..example.org/"):
            with self.subTest(target=target), self.assertRaises(ValueError):
                enrichment.normalize_web(target)
        for target in ("a@@example.org", "bad address@example.org", "localhost"):
            with self.subTest(target=target), self.assertRaises(ValueError):
                enrichment.normalize_mail(target)

    def test_web_lookup_keeps_sources_independent_and_does_not_submit_scans(self):
        called = []

        def handler(request):
            called.append((request.method, request.url.host, request.url.path))
            if request.url.host == "safebrowsing.googleapis.com":
                self.assertEqual(request.url.params.get("alt"), "json")
                return httpx.Response(200, json={"threats": [{"threatType": "SOCIAL_ENGINEERING"}]})
            if request.url.host == "checkurl.phishtank.com":
                return httpx.Response(503, json={"error": "temporary"})
            if request.url.host == "dns.google":
                return httpx.Response(200, json={"Status": 0, "Answer": [{"data": "8.8.8.8"}]})
            if request.url.host == "rdap.org":
                return httpx.Response(307, headers={"Location": "https://registry.example/rdap/domain/example.org"})
            if request.url.host == "registry.example":
                return httpx.Response(200, json={"ldhName": "example.org"})
            return httpx.Response(200, json={"results": []})

        first = self._with_transport(handler, lambda: enrichment.web_lookup("example.org/path"))
        second = self._with_transport(handler, lambda: enrichment.web_lookup("example.org/path"))
        self.assertEqual(first, second)
        self.assertEqual(first["target"], "https://example.org/path")
        self.assertEqual(first["sources"]["safebrowsing"]["status"], "ok")
        self.assertEqual(first["sources"]["phishtank"]["status"], "error")
        self.assertEqual(first["sources"]["rdap"]["data"]["ldhName"], "example.org")
        self.assertEqual(first["sources"]["urlhaus"]["status"], "unconfigured")
        self.assertEqual(sum(host == "safebrowsing.googleapis.com" for _, host, _ in called), 1)
        self.assertFalse(any(method == "POST" and host in {"urlscan.io", "observatory-api.mdn.mozilla.net"}
                             for method, host, _ in called))

    def test_mail_lookup_distinguishes_no_breach_and_filters_dns_policies(self):
        def handler(request):
            host = request.url.host
            if host == "dns.google":
                kind = request.url.params.get("type")
                name = request.url.params.get("name")
                if kind == "MX":
                    return httpx.Response(200, json={"Status": 0, "Answer": [{"data": "mail.example.org"}]})
                if name == "example.org":
                    return httpx.Response(200, json={"Status": 0, "Answer": [
                        {"data": '"unrelated TXT"'}, {"data": '"v=spf1 -all"'}]})
                return httpx.Response(200, json={"Status": 0})
            if host == "api.xposedornot.com":
                return httpx.Response(200, json={"Error": "Not found", "email": None})
            if host == "api.gravatar.com":
                return httpx.Response(404, json={"error": "not found"})
            return httpx.Response(200, json={"format": True, "disposable": False, "items": []})

        data = self._with_transport(handler, lambda: enrichment.mail_lookup("alice@example.org"))
        self.assertEqual(data["sources"]["xposedornot"]["status"], "no_data")
        self.assertEqual(data["sources"]["dmarc"]["status"], "no_data")
        self.assertEqual(data["sources"]["spf"]["data"]["Answer"], [{"data": '"v=spf1 -all"'}])
        self.assertEqual(data["sources"]["gravatar"]["status"], "no_data")
        domain = self._with_transport(handler, lambda: enrichment.mail_lookup("example.org"))
        self.assertEqual(domain["mode"], "domain")
        self.assertIn("disify", domain["sources"])
        self.assertNotIn("xposedornot", domain["sources"])

    def test_globalping_blocks_private_ip_and_requires_region(self):
        with self.assertRaises(ValueError):
            asyncio.run(enrichment.globalping_start("10.0.0.1", "ping", ["Argentina"]))
        with self.assertRaises(ValueError):
            asyncio.run(enrichment.globalping_start("8.8.8.8", "ping", []))

        def handler(request):
            self.assertEqual(request.url.host, "api.globalping.io")
            self.assertEqual(request.method, "POST")
            return httpx.Response(200, json={"id": "abc12345", "status": "in-progress"})

        result = self._with_transport(handler, lambda: enrichment.globalping_start("8.8.8.8", "ping", ["Argentina"]))
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["data"]["id"], "abc12345")

    def test_globalping_http_splits_url_into_api_fields(self):
        def handler(request):
            payload = json.loads(request.content)
            self.assertEqual(payload["target"], "example.org")
            self.assertEqual(payload["type"], "http")
            self.assertEqual(payload["measurementOptions"], {
                "protocol": "HTTPS", "request": {"method": "GET", "path": "/path", "query": "a=1"}
            })
            return httpx.Response(202, json={"id": "abc12345", "status": "in-progress"})

        result = self._with_transport(handler, lambda: enrichment.globalping_start(
            "https://example.org/path?a=1", "http", ["Argentina"]))
        self.assertEqual(result["status"], "ok")

    def test_insufficient_ipqualityscore_credits_are_rate_limited(self):
        def handler(request):
            self.assertEqual(request.url.host, "www.ipqualityscore.com")
            return httpx.Response(200, json={
                "success": False, "message": "You have insufficient credits to make this query."
            })

        result = self._with_transport(handler, lambda: self._ipqualityscore_request())
        self.assertEqual(result["status"], "rate_limited")

    async def _ipqualityscore_request(self):
        async with httpx.AsyncClient() as client:
            return await enrichment._request(client, "GET", "https://www.ipqualityscore.com/test")

    def test_phishtank_anonymous_rejection_is_not_called_bad_credentials(self):
        def handler(request):
            self.assertEqual(request.headers["User-Agent"], "phishtank/netshield-facultad")
            return httpx.Response(403)

        async def action():
            async with httpx.AsyncClient() as client:
                return await enrichment._phishtank(client, "https://example.org/", "")

        result = self._with_transport(handler, action)
        self.assertEqual(result["status"], "error")
        self.assertIn("consulta anónima", result["error"])


if __name__ == "__main__":
    unittest.main()
