"""Focused tests for Wazuh proxy aggregation; no network or live Wazuh required."""
import os
import unittest
from unittest.mock import AsyncMock, patch

from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient

os.environ.setdefault("JWT_SECRET_KEY", "local-test-proxies-32-characters-long")

from services import proxy_observability as proxy
from routers import proxies as proxy_router


def source(agent_id="010", location="/data/logs/proxy-host-3_access.log", fields=None):
    return {"id": f"{agent_id}:{location}", "agent_id": agent_id,
            "agent_name": f"npm{agent_id}", "location": location,
            "fields": fields or {"domain": "data.http_host", "status": "data.http_status",
                                 "ip": "data.srcip", "url": "data.url"},
            "status": "receiving"}


def status_buckets(s2=0, s3=0, s4=0, s5=0):
    return {"buckets": {key: {"doc_count": value} for key, value in
                         (("s2", s2), ("s3", s3), ("s4", s4), ("s5", s5))}}


class ProxyRules(unittest.TestCase):
    def test_domain_and_path_normalization(self):
        self.assertEqual(proxy.domain_name("Example.ORG:443."), "example.org")
        self.assertEqual(proxy.path_name("/login?token=private"), "/login")
        self.assertEqual(proxy.path_name("https://example.org/api?q=secret"), "/api")
        self.assertFalse(proxy.is_proxy_access("mail-01", "/var/log/mail.log"))
        self.assertTrue(proxy.is_proxy_access("apache-01", "/var/log/apache2/access.log"))

    def test_numeric_apache_status_uses_ranges(self):
        fields = proxy.detect_fields({"decoder": {"name": "web-accesslog"},
            "data": {"vhost": "example.org", "id": 502, "srcip": "198.51.100.1"}})
        self.assertEqual(fields["status"], "data.id")
        self.assertEqual(fields["status_kind"], "numeric")
        self.assertEqual(proxy.status_aggs(fields["status"], fields["status_kind"])
                         ["filters"]["filters"]["s5"],
                         {"range": {"data.id": {"gte": 500, "lt": 600}}})


class ProxyRouterValidation(unittest.IsolatedAsyncioTestCase):
    async def test_period_query_is_parsed_for_every_proxy_endpoint(self):
        app = FastAPI()
        app.include_router(proxy_router.router)
        cases = (
            ("/api/proxies/overview", "overview"),
            ("/api/proxies/sites/example.org", "site_detail"),
            ("/api/proxies/ips/multi-site", "multi_site_ips"),
        )
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            for path, service_name in cases:
                with self.subTest(path=path), patch.object(
                    proxy_router.proxy, service_name, new=AsyncMock(return_value={})
                ) as service:
                    for minutes in (5, 10, 15, 30, 60, 120, 360, 1440, 10080, 37):
                        response = await client.get(path, params={"minutes": minutes})
                        self.assertEqual(response.status_code, 200, response.text)
                        self.assertEqual(service.await_args.args[1 if service_name == "site_detail" else 0], minutes)
                    self.assertEqual((await client.get(path)).status_code, 200)
                    self.assertEqual(service.await_args.args[1 if service_name == "site_detail" else 0], 5)
                    for hours in (1, 6, 24, 168):
                        self.assertEqual((await client.get(path, params={"hours": hours})).status_code, 200)
                        self.assertEqual(service.await_args.args[1 if service_name == "site_detail" else 0], hours * 60)
                    self.assertEqual((await client.get(path, params={"minutes": 4})).status_code, 422)
                    self.assertEqual((await client.get(path, params={"minutes": 10081})).status_code, 422)
                    self.assertEqual((await client.get(path, params={"minutes": 5, "hours": 1})).status_code, 422)
                    self.assertEqual((await client.get(path, params={"hours": 12})).status_code, 422)


class ProxyQueries(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        proxy._source_cache = None
        proxy._historical_source_cache = None
        proxy._catalog_cache = None
        proxy._overview_cache.clear()
        proxy._ip_cache.clear()

    async def test_discovery_includes_new_source_and_connected_agent_without_logs(self):
        manager = AsyncMock()
        manager.get_agents.return_value = [
            {"id": "010", "name": "npm55", "status": "active", "group": []},
            {"id": "020", "name": "apache-proxy", "status": "active", "group": []},
        ]
        response = {"hits": {"total": {"value": 1}, "hits": []}, "aggregations": {"sources": {
            "buckets": [{"key": {"agent_id": "010", "location": "/data/logs/proxy-host-3_access.log"},
                         "doc_count": 25, "last": {"value_as_string": "2026-12-15T10:00:00Z"},
                         "recent": {"doc_count": 3}, "sample": {"hits": {"hits": [{"_source": {
                             "agent": {"id": "010", "name": "npm55"},
                             "decoder": {"name": "npm-proxy-access"},
                             "data": {"http_host": "example.org", "http_status": "200", "srcip": "198.51.100.1"}
                         }}]}}}], "after_key": None}}}
        with patch.object(proxy, "get_wazuh_service", return_value=manager), \
             patch.object(proxy, "category_overrides", new=AsyncMock(return_value={})), \
             patch.object(proxy, "index_search", new=AsyncMock(return_value=response)):
            result = await proxy.discover_sources()
        self.assertEqual([row["status"] for row in result["sources"]], ["no_access_logs", "receiving"])
        self.assertEqual(result["sources"][1]["fields"]["domain"], "data.http_host")

    async def test_catalog_includes_domains_without_traffic_in_selected_period(self):
        inventory = {"sources": [source("010"), source("020")],
                     "manager_error": None, "archives_error": None}
        response = {"aggregations": {"domains": {"buckets": [
            {"key": {"agent_id": "010", "domain": "old.example.org"},
             "last": {"value_as_string": "2026-10-01T00:00:00Z"}},
            {"key": {"agent_id": "020", "domain": "new.example.org"},
             "last": {"value_as_string": "2026-12-01T00:00:00Z"}},
        ]}}}
        with patch.object(proxy, "discover_sources", new=AsyncMock(return_value=inventory)) as discovery, \
             patch.object(proxy, "index_search", new=AsyncMock(return_value=response)) as search:
            result = await proxy.site_catalog()
        discovery.assert_awaited_once_with(all_history=True)
        self.assertEqual([item["domains"][0]["domain"] for item in result["proxies"]],
                         ["old.example.org", "new.example.org"])
        self.assertFalse(any("range" in clause for clause in
                             search.await_args.args[1]["query"]["bool"]["filter"]))

    async def test_historical_source_discovery_has_no_time_filter(self):
        manager = AsyncMock()
        manager.get_agents.return_value = []
        response = {"aggregations": {"sources": {"buckets": []}}}
        with patch.object(proxy, "get_wazuh_service", return_value=manager), \
             patch.object(proxy, "category_overrides", new=AsyncMock(return_value={})), \
             patch.object(proxy, "index_search", new=AsyncMock(return_value=response)) as search:
            await proxy.discover_sources(all_history=True)
        self.assertEqual(search.await_args.args[1]["query"]["bool"]["filter"],
                         [{"wildcard": {"location": "*access*"}}])

    async def test_overview_percentage_uses_all_access_records_including_unparsed(self):
        ready = source()
        unparsed = source("020", "/var/log/apache2/access.log", fields={})
        inventory = {"sources": [ready, unparsed], "manager_error": None}

        async def search(index, body):
            if index == proxy.ALERTS:
                return {"aggregations": {"domains": {"buckets": [{"key": "example.org",
                    "security": {"doc_count": 1}, "warning": {"doc_count": 0},
                    "error": {"doc_count": 0}}], "sum_other_doc_count": 0}}}
            if "timeline" in body["aggs"] and body.get("track_total_hits"):
                self.assertEqual(len(body["query"]["bool"]["filter"][1]["bool"]["should"]), 2)
                return {"hits": {"total": {"value": 12}},
                        "aggregations": {"agents": {"buckets": [
                            {"key": "010", "doc_count": 6}, {"key": "020", "doc_count": 6}]},
                            "timeline": {"buckets": [{"key_as_string": "2026-12-15T10:00:00Z", "doc_count": 12}]}}}
            if "timeline" in body["aggs"]:
                return {"aggregations": {"timeline": {"buckets": [{"key_as_string": "2026-12-15T10:00:00Z",
                    "doc_count": 6, "statuses": status_buckets(s2=4, s4=2)}]}}}
            return {"aggregations": {"sites": {"buckets": [{"key": {"agent_id": "010", "domain": "example.org"},
                "doc_count": 6, "statuses": status_buckets(s2=4, s4=2),
                "last": {"value_as_string": "2026-12-15T10:00:00Z"}}], "after_key": None}}}

        with patch.object(proxy, "discover_sources", new=AsyncMock(return_value=inventory)), \
             patch.object(proxy, "index_search", side_effect=search):
            result = await proxy.overview(5)
        self.assertEqual(result["total_requests"], 12)
        self.assertEqual(result["unidentified_requests"], 6)
        self.assertEqual(result["sites"][0]["percent"], 50)
        self.assertEqual(result["proxies"][0]["sites_count"], 1)
        self.assertEqual(result["proxies"][0]["sites"][0]["percent"], 100)
        self.assertEqual(result["proxies"][1]["sites_count"], 0)
        self.assertEqual(result["proxies"][1]["requests"], 6)
        self.assertEqual(result["sites"][0]["alerts_security"], 1)
        self.assertEqual(result["timeline"][0]["s4"], 2)

    async def test_overview_keeps_unique_global_sites_and_separate_proxy_sites(self):
        inventory = {"sources": [source("010"), source("020")], "manager_error": None}
        buckets = [
            ("010", "one.org", 7), ("010", "two.org", 3), ("020", "one.org", 5),
        ]

        async def search(index, body):
            if index == proxy.ALERTS:
                return {"aggregations": {"domains": {"buckets": []}}}
            if body.get("track_total_hits"):
                return {"hits": {"total": {"value": 15}}, "aggregations": {
                    "agents": {"buckets": [{"key": "010", "doc_count": 10},
                                            {"key": "020", "doc_count": 5}]},
                    "timeline": {"buckets": []}}}
            if "timeline" in body["aggs"]:
                return {"aggregations": {"timeline": {"buckets": []}}}
            return {"aggregations": {"sites": {"buckets": [
                {"key": {"agent_id": agent, "domain": domain}, "doc_count": count,
                 "statuses": status_buckets(s2=count), "last": {"value_as_string": None}}
                for agent, domain, count in buckets]}}}

        with patch.object(proxy, "discover_sources", new=AsyncMock(return_value=inventory)), \
             patch.object(proxy, "index_search", side_effect=search):
            result = await proxy.overview(10)
        self.assertEqual([(site["domain"], site["requests"], site["percent"])
                          for site in result["sites"]], [("one.org", 12, 80), ("two.org", 3, 20)])
        self.assertEqual([(item["agent_id"], item["sites_count"], item["requests"])
                          for item in result["proxies"]], [("010", 2, 10), ("020", 1, 5)])
        self.assertEqual([(site["domain"], site["percent"]) for site in result["proxies"][0]["sites"]],
                         [("one.org", 70), ("two.org", 30)])

    async def test_multi_site_ip_counts_distinct_domains_and_4xx_domains(self):
        inventory = {"sources": [source("010"), source("020")], "manager_error": None}
        response = {"aggregations": {"pairs": {"buckets": [
            {"key": {"agent_id": "010", "ip": "198.51.100.1", "domain": "one.org"}, "doc_count": 10,
             "statuses": status_buckets(s2=8, s4=2)},
            {"key": {"agent_id": "020", "ip": "198.51.100.1", "domain": "two.org"}, "doc_count": 3,
             "statuses": status_buckets(s2=1, s4=2)},
            {"key": {"agent_id": "010", "ip": "198.51.100.2", "domain": "one.org"}, "doc_count": 8,
             "statuses": status_buckets(s2=8)},
        ], "after_key": None}}}
        with patch.object(proxy, "discover_sources", new=AsyncMock(return_value=inventory)), \
             patch.object(proxy, "index_search", new=AsyncMock(return_value=response)):
            result = await proxy.multi_site_ips(24)
        self.assertEqual(result["total"], 1)
        self.assertEqual(result["items"][0]["domain_count"], 2)
        self.assertEqual(result["items"][0]["failed_domain_count"], 2)
        self.assertEqual(result["items"][0]["requests"], 13)
        self.assertEqual([item["agent_id"] for item in result["items"][0]["proxies"]], ["010", "020"])
        self.assertEqual(result["items"][0]["domains"][1]["proxies"][0]["agent_name"], "npm020")

    async def test_site_detail_strips_query_strings_and_attributes_recent_alert(self):
        ready = source()
        summary = {"sites": [{"domain": "example.org", "raw_hosts": ["example.org"]}],
                   "sources": [ready]}

        async def search(index, body):
            if index == proxy.ALERTS:
                return {"hits": {"total": {"value": 1}, "hits": [{"_source": {
                    "timestamp": "2026-12-15T10:00:00Z", "agent": {"id": "010"},
                    "rule": {"id": "31301", "description": "Nginx error"},
                    "full_log": "error, server: example.org, request: GET /"
                }}]}}
            return {"aggregations": {
                "codes": {"buckets": [{"key": "404", "doc_count": 1}]},
                "routes": {"buckets": [{"key": "/login?token=secret", "doc_count": 1}], "sum_other_doc_count": 0},
                "clients": {"buckets": [{"key": "198.51.100.1", "doc_count": 1}]},
                "sources": {"buckets": [{"key": ["010", ready["location"]], "doc_count": 1}]},
                "recent": {"hits": {"hits": [{"_source": {
                    "timestamp": "2026-12-15T10:00:00Z", "agent": {"id": "010"},
                    "data": {"srcip": "198.51.100.1", "http_status": "404",
                             "url": "/login?token=secret"}
                }}]}}}}

        with patch.object(proxy, "overview", new=AsyncMock(return_value=summary)), \
             patch.object(proxy, "index_search", side_effect=search):
            result = await proxy.site_detail("example.org", 24)
        self.assertEqual(result["routes"][0]["path"], "/login")
        self.assertNotIn("secret", repr(result))
        self.assertEqual(result["alerts_recent"][0]["rule_id"], "31301")
