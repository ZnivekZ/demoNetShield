"""Focused tests for read-only mail server observability; no live Wazuh required."""
import asyncio
from datetime import datetime, timezone
import os
import unittest
from unittest.mock import AsyncMock, patch

from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient

os.environ.setdefault("JWT_SECRET_KEY", "local-test-mail-32-characters-long!!")

from routers import mail as mail_router
from services import mail_observability as mail


def _geo_raw(
    *,
    ar_ips: int = 58,
    foreign_ips: int = 632,
    missing_ips: int = 4,
    top_countries: list | None = None,
):
    if top_countries is None:
        top_countries = [
            {"key": "Brazil", "doc_count": 320, "ips": {"value": 180}},
            {"key": "Argentina", "doc_count": 90, "ips": {"value": ar_ips}},
        ]
    return {
        "hits": {"total": {"value": 1206}, "hits": []},
        "aggregations": {
            "geo_home": {"doc_count": 90, "ips": {"value": ar_ips}},
            "geo_foreign": {"doc_count": 1110, "ips": {"value": foreign_ips}},
            "geo_missing": {"doc_count": 6, "ips": {"value": missing_ips}},
            "top_countries": {"buckets": top_countries},
            "ip_country_map": {
                "by_ip": {
                    "buckets": [
                        {
                            "key": "41.139.37.221",
                            "doc_count": 85,
                            "pais": {"buckets": [{"key": "South Africa", "doc_count": 85}]},
                        }
                    ]
                }
            },
        },
    }


def _overview_raw():
    return {
        "hits": {"total": {"value": 1209}, "hits": []},
        "aggregations": {
            "correlation": {
                "doc_count": 3,
                "by_rule": {"buckets": [{"key": "9751", "doc_count": 3}]},
            },
            "local_failures": {
                "doc_count": 42,
                "timeline": {
                    "buckets": [
                        {"key": 1700000000000, "key_as_string": "2026-12-16T12:00:00.000-03:00", "doc_count": 5},
                        {"key": 1700001800000, "key_as_string": "2026-12-16T12:30:00.000-03:00", "doc_count": 7},
                    ]
                },
                "top_mails": {
                    "buckets": [
                        {"key": "<webuser@fi.mdp.edu.ar>", "doc_count": 42, "last": {"value_as_string": "2026-12-16T12:40:00-03:00"}}
                    ]
                },
            },
            "auth_failures": {
                "doc_count": 1206,
                "timeline": {
                    "buckets": [
                        {"key": 1700000000000, "key_as_string": "2026-12-16T12:00:00.000-03:00", "doc_count": 18},
                        {"key": 1700001800000, "key_as_string": "2026-12-16T12:30:00.000-03:00", "doc_count": 266},
                    ]
                },
                "by_rule": {"buckets": [{"key": "9705", "doc_count": 1202}, {"key": "9707", "doc_count": 4}]},
                "top_mails": {
                    "buckets": [
                        {
                            "key": "<ingenier@fi.mdp.edu.ar>",
                            "doc_count": 264,
                            "ips_distintas": {"value": 9},
                            "last": {"value_as_string": "2026-12-16T12:45:00-03:00"},
                        },
                        {
                            "key": "<bdelpino@fi.mdp.edu.ar>",
                            "doc_count": 208,
                            "ips_distintas": {"value": 200},
                            "last": {"value_as_string": "2026-12-16T12:48:00-03:00"},
                        },
                        {
                            "key": "<bdelpino>",
                            "doc_count": 31,
                            "ips_distintas": {"value": 29},
                            "last": {"value_as_string": "2026-12-16T12:20:00-03:00"},
                        },
                    ]
                },
                "top_ips": {
                    "buckets": [
                        {
                            "key": "41.139.37.221",
                            "doc_count": 85,
                            "cuentas_distintas": {"value": 2},
                            "cuentas": {
                                "buckets": [
                                    {"key": "<ingenier@fi.mdp.edu.ar>", "doc_count": 80},
                                    {"key": "<crbernal>", "doc_count": 5},
                                ]
                            },
                            "pais": {"buckets": [{"key": "South Africa", "doc_count": 85}]},
                            "last": {"value_as_string": "2026-12-16T12:49:00-03:00"},
                        }
                    ]
                },
                "mails_unicos": {"value": 48},
                "ips_unicas": {"value": 694},
                "por_agente": {"buckets": [{"key": "loki", "doc_count": 1206}]},
            },
        },
    }


class MailHelpersTests(unittest.TestCase):
    def test_clean_srcuser_strips_brackets_without_normalizing_domain(self):
        self.assertEqual(mail.clean_srcuser("<bdelpino@fi.mdp.edu.ar>"), "bdelpino@fi.mdp.edu.ar")
        self.assertEqual(mail.clean_srcuser("<bdelpino>"), "bdelpino")
        self.assertNotEqual(
            mail.clean_srcuser("<bdelpino>"),
            mail.clean_srcuser("<bdelpino@fi.mdp.edu.ar>"),
        )
        self.assertEqual(mail.clean_srcuser("  <crbernal> "), "crbernal")
        self.assertEqual(mail.clean_srcuser(None), "")

    def test_log_extraction_helpers(self):
        line = (
            "2026-12-16T12:59:28-03:00 patora dovecot: imap-login: Disconnected: "
            "Connection closed (auth failed, 1 attempts in 5 secs): user=<crbernal>, "
            "method=PLAIN, rip=41.139.37.221, lip=200.0.183.34, session=<abc>"
        )
        self.assertEqual(mail.extract_rip(line), "41.139.37.221")
        self.assertEqual(mail.extract_user_from_log(line), "crbernal")
        self.assertEqual(mail.extract_protocol(line), "imap-login")
        self.assertEqual(mail.extract_rip("sin ip valida rip=notanip"), "")

    def test_pattern_classification(self):
        self.assertEqual(mail.classify_pattern(264, 9)["pattern"], "brute_force")
        self.assertEqual(mail.classify_pattern(208, 200)["pattern"], "distributed")
        self.assertEqual(mail.classify_pattern(25, 5)["pattern"], "mixed")
        self.assertEqual(mail.classify_pattern(4, 2)["pattern"], "low_volume")

    def test_interval_for_minutes(self):
        self.assertEqual(mail.interval_for_minutes(5), "1m")
        self.assertEqual(mail.interval_for_minutes(30), "1m")
        self.assertEqual(mail.interval_for_minutes(60), "5m")
        self.assertEqual(mail.interval_for_minutes(180), "15m")
        self.assertEqual(mail.interval_for_minutes(1440), "30m")
        self.assertEqual(mail.interval_for_minutes(10080), "6h")

    def test_alerts_index_targets_only_daily_indices_for_window(self):
        anchor = datetime(2026, 12, 17, 11, 10, tzinfo=timezone.utc)
        self.assertEqual(
            mail.alerts_index_for_minutes(5, anchor=anchor),
            "wazuh-alerts-4.x-2026.12.17",
        )
        self.assertEqual(
            mail.alerts_index_for_minutes(1440, anchor=anchor),
            "wazuh-alerts-4.x-2026.12.16,wazuh-alerts-4.x-2026.12.17",
        )

    def test_format_429_circuit_breaker_error(self):
        msg = mail._format_indexer_http_error(
            429,
            '{"error":{"root_cause":[{"type":"circuit_breaking_exception"}]}}',
        )
        self.assertIn("memoria JVM", msg)
        self.assertIn("429", msg)


class MailServiceTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        mail.clear_cache()

    async def test_overview_uses_wazuh_geolocation_and_keeps_variants_separate(self):
        with patch.object(
            mail, "_search_alerts", new=AsyncMock(side_effect=[_overview_raw(), _geo_raw()])
        ):
            data = await mail.overview(minutes=1440, include_local=False)

        self.assertEqual(data["total_failures"], 1206)
        self.assertEqual(data["unique_accounts"], 48)
        self.assertEqual(data["unique_ips"], 694)
        self.assertEqual(data["peak_bucket"], 266)
        self.assertEqual(data["local_failures_total"], 42)
        self.assertEqual(data["rule_counts"]["9751"], 3)
        self.assertEqual(data["rule_counts"]["100101"], 0)
        self.assertFalse(data["compromise_summary"]["checked"])

        # Variants remain un-normalized (separate rows)
        account_names = [row["account"] for row in data["accounts"]]
        self.assertEqual(
            account_names,
            ["ingenier@fi.mdp.edu.ar", "bdelpino@fi.mdp.edu.ar", "bdelpino"],
        )
        self.assertEqual(data["accounts"][0]["pattern"], "brute_force")
        self.assertEqual(data["accounts"][1]["pattern"], "distributed")
        self.assertEqual(data["top_ips"][0]["country"], "South Africa")

        # Wazuh GeoLocation card values
        geo = data["geo_origin"]
        self.assertEqual(geo["source"], "wazuh_geolocation")
        self.assertTrue(geo["available"])
        self.assertEqual(geo["foreign_ips"], 632)
        self.assertEqual(geo["home_ips"], 58)
        self.assertAlmostEqual(geo["foreign_percent"], 91.1, places=1)

    async def test_overview_geo_degrades_gracefully_when_wazuh_and_local_geoip_missing(self):
        empty_geo = _geo_raw(ar_ips=0, foreign_ips=0, missing_ips=694, top_countries=[])
        with patch.object(
            mail, "_search_alerts", new=AsyncMock(side_effect=[_overview_raw(), empty_geo])
        ), patch.object(mail, "_geoip_db_loaded", return_value=False):
            data = await mail.overview(minutes=1440, include_local=False)

        geo = data["geo_origin"]
        self.assertEqual(geo["source"], "unavailable")
        self.assertFalse(geo["available"])
        self.assertIsNone(geo["foreign_ips"])
        self.assertIsNone(geo["foreign_percent"])
        self.assertEqual(geo["total_unique_ips"], 694)
        self.assertTrue(geo["note"])

    async def test_overview_geo_falls_back_to_local_geoip_when_wazuh_missing(self):
        raw_ov = _overview_raw()
        raw_ov["aggregations"]["auth_failures"]["ips_unicas"]["value"] = 2
        empty_geo = _geo_raw(ar_ips=0, foreign_ips=0, missing_ips=2, top_countries=[])
        fallback_ips = {
            "hits": {"total": {"value": 2}, "hits": []},
            "aggregations": {
                "ips": {
                    "buckets": [
                        {"key": "41.139.37.221", "doc_count": 10},
                        {"key": "200.0.183.10", "doc_count": 5},
                    ]
                }
            },
        }
        fake_lookup = lambda ip: ("ZA", "South Africa") if ip.startswith("41.") else ("AR", "Argentina")
        with patch.object(
            mail, "_search_alerts", new=AsyncMock(side_effect=[raw_ov, empty_geo, fallback_ips])
        ), patch.object(mail, "_geoip_db_loaded", return_value=True), \
             patch.object(mail, "_lookup_local_country", side_effect=fake_lookup):
            data = await mail.overview(minutes=1440, include_local=False)

        geo = data["geo_origin"]
        self.assertEqual(geo["source"], "netshield_geoip")
        self.assertTrue(geo["available"])
        self.assertEqual(geo["foreign_ips"], 1)
        self.assertEqual(geo["home_ips"], 1)
        self.assertAlmostEqual(geo["foreign_percent"], 50.0, places=1)

    async def test_overview_survives_geolocation_field_error_and_tries_keyword(self):
        with patch.object(
            mail,
            "_search_alerts",
            new=AsyncMock(
                side_effect=[
                    _overview_raw(),
                    RuntimeError("HTTP 400: Fielddata is disabled on text fields"),
                    _geo_raw(),
                ]
            ),
        ):
            data = await mail.overview(minutes=5, include_local=False)

        self.assertEqual(data["total_failures"], 1206)
        self.assertTrue(data["geo_origin"]["available"])
        self.assertEqual(data["geo_origin"]["foreign_ips"], 632)

    async def test_compromises_falls_back_to_rip_from_full_log_when_9701_lacks_srcip(self):
        attackers_raw = {
            "hits": {"total": {"value": 50}, "hits": []},
            "aggregations": {
                "ips_unicas": {"value": 1},
                "top_ips": {
                    "buckets": [
                        {"key": "185.220.101.4", "doc_count": 42, "last": {"value_as_string": "2026-12-16T18:00:00-03:00"}}
                    ]
                },
            },
        }
        probe_raw = {
            "hits": {"total": {"value": 10}, "hits": []},
            "aggregations": {
                "with_srcip": {"doc_count": 0},
                "with_geo": {"doc_count": 0},
            },
        }
        recent_9701_raw = {
            "hits": {
                "total": {"value": 1},
                "hits": [
                    {
                        "_source": {
                            "timestamp": "2026-12-16T18:12:00-03:00",
                            "data": {"srcuser": "<ingenier@fi.mdp.edu.ar>"},
                            "full_log": "2026-12-16T18:12:00-03:00 patora dovecot: imap-login: Login: user=<ingenier@fi.mdp.edu.ar>, method=PLAIN, rip=185.220.101.4, lip=200.0.183.34",
                        }
                    }
                ],
            }
        }
        with patch.object(mail, "_search_alerts", new=AsyncMock(side_effect=[attackers_raw, probe_raw, recent_9701_raw])), \
             patch.object(mail, "_geoip_db_loaded", return_value=False):
            result = await mail.compromises(days=7, include_local=False)

        self.assertTrue(result["used_rip_fallback"])
        self.assertEqual(len(result["possible_compromises"]), 1)
        hit = result["possible_compromises"][0]
        self.assertEqual(hit["ip"], "185.220.101.4")
        self.assertEqual(hit["account"], "ingenier@fi.mdp.edu.ar")
        self.assertEqual(hit["prior_failures"], 42)
        self.assertTrue(hit["extracted_from_log"])
        self.assertEqual(result["foreign_geo_source"], "unavailable")
        self.assertGreaterEqual(len(result["diagnostics"]), 2)

    async def test_coverage_includes_9706_heartbeat_and_other_rules_radar(self):
        sources_raw = {
            "hits": {"total": {"value": 500}, "hits": []},
            "aggregations": {
                "sources": {
                    "buckets": [
                        {
                            "key": {"agent_id": "012", "location": "/var/log/wazuh-patora/mail-000000000014.log"},
                            "doc_count": 500,
                            "last": {"value_as_string": "2026-12-16T12:52:07-03:00"},
                            "recent_15m": {"doc_count": 25},
                            "sample": {
                                "hits": {
                                    "hits": [
                                        {
                                            "_source": {
                                                "agent": {"id": "012", "name": "loki"},
                                                "location": "/var/log/wazuh-patora/mail-000000000014.log",
                                                "rule": {"id": "9706", "description": "Dovecot Session Disconnected."},
                                            }
                                        }
                                    ]
                                }
                            },
                        }
                    ]
                }
            },
        }
        rules_raw = {
            "hits": {"total": {"value": 1500}, "hits": []},
            "aggregations": {
                "all_rules": {
                    "buckets": [
                        {
                            "key": "9705",
                            "doc_count": 1206,
                            "last": {"value_as_string": "2026-12-16T12:50:00-03:00"},
                            "sample": {"hits": {"hits": [{"_source": {"rule": {"level": 5, "description": "Dovecot Invalid User Login Attempt", "groups": ["dovecot"]}}}]}},
                        },
                        {
                            "key": "3357",
                            "doc_count": 14,
                            "last": {"value_as_string": "2026-12-16T12:40:00-03:00"},
                            "sample": {"hits": {"hits": [{"_source": {"rule": {"level": 5, "description": "Postfix: SASL authentication failed", "groups": ["postfix"]}, "decoder": {"name": "postfix"}}}]}},
                        },
                    ]
                }
            },
        }
        with patch.object(mail, "_search_alerts", new=AsyncMock(side_effect=[sources_raw, rules_raw])):
            data = await mail.coverage(minutes=1440)

        self.assertEqual(len(data["sources"]), 1)
        self.assertEqual(data["sources"][0]["status"], "receiving")
        self.assertEqual(data["sources"][0]["last_rule_id"], "9706")
        self.assertEqual(len(data["other_rules"]), 1)
        self.assertEqual(data["other_rules"][0]["rule_id"], "3357")
        dovecot_ids = [r["rule_id"] for r in data["dovecot_rules"]]
        self.assertIn("100101", dovecot_ids)

    async def test_account_detail_does_not_merge_domain_and_checks_9701_fallback(self):
        detail_raw = {
            "hits": {
                "total": {"value": 31},
                "hits": [
                    {
                        "_source": {
                            "timestamp": "2026-12-16T12:59:28-03:00",
                            "agent": {"name": "loki"},
                            "data": {"srcuser": "<bdelpino>", "srcip": "41.139.37.221"},
                            "GeoLocation": {"country_name": "South Africa"},
                            "rule": {"id": "9705", "description": "Dovecot Invalid User Login Attempt"},
                            "full_log": "2026-12-16T12:59:28-03:00 patora dovecot: imap-login: Disconnected (auth failed): user=<bdelpino>, rip=41.139.37.221",
                        }
                    }
                ],
            },
            "aggregations": {
                "timeline": {"buckets": [{"key_as_string": "2026-12-16T12:30:00-03:00", "doc_count": 31}]},
                "ips_distintas": {"value": 29},
                "top_ips": {
                    "buckets": [
                        {
                            "key": "41.139.37.221",
                            "doc_count": 2,
                            "pais": {"buckets": [{"key": "South Africa", "doc_count": 2}]},
                            "last": {"value_as_string": "2026-12-16T12:59:28-03:00"},
                        }
                    ]
                },
                "first": {"value_as_string": "2026-12-16T08:00:00-03:00"},
                "last": {"value_as_string": "2026-12-16T12:59:28-03:00"},
            },
        }
        comp_9701_raw = {
            "hits": {
                "total": {"value": 1},
                "hits": [
                    {
                        "_source": {
                            "timestamp": "2026-12-16T13:05:00-03:00",
                            "data": {"srcuser": "<bdelpino>"},
                            "full_log": "2026-12-16T13:05:00-03:00 patora dovecot: imap-login: Login: user=<bdelpino>, rip=41.139.37.221",
                        }
                    }
                ],
            }
        }
        mock_search = AsyncMock(side_effect=[detail_raw, comp_9701_raw])
        with patch.object(mail, "_search_alerts", new=mock_search):
            data = await mail.account_detail("bdelpino", minutes=1440, include_local=False)

        self.assertTrue(data["found"])
        self.assertEqual(data["pattern"], "distributed")
        self.assertEqual(data["protocols"], ["imap-login"])
        self.assertEqual(len(data["compromises_7d"]), 1)
        self.assertEqual(data["compromises_7d"][0]["ip"], "41.139.37.221")
        # Verify the OpenSearch query only asked for exact variant (no @fi.mdp.edu.ar added)
        first_query_filters = mock_search.await_args_list[0].args[0]["query"]["bool"]["filter"]
        user_filter = next(f for f in first_query_filters if "terms" in f and "data.srcuser" in f["terms"])
        self.assertEqual(set(user_filter["terms"]["data.srcuser"]), {"bdelpino", "<bdelpino>"})

    async def test_overview_reuses_cached_compromises_without_deadlock(self):
        attackers_raw = {
            "hits": {"total": {"value": 0}, "hits": []},
            "aggregations": {"ips_unicas": {"value": 0}, "top_ips": {"buckets": []}},
        }
        probe_raw = {
            "hits": {"total": {"value": 0}, "hits": []},
            "aggregations": {"with_srcip": {"doc_count": 0}, "with_geo": {"doc_count": 0}},
        }
        with patch.object(
            mail,
            "_search_alerts",
            new=AsyncMock(side_effect=[attackers_raw, probe_raw, _overview_raw(), _geo_raw()]),
        ):
            await asyncio.wait_for(mail.compromises(days=7, include_local=False), timeout=2.0)
            data = await asyncio.wait_for(
                mail.overview(minutes=5, include_local=False),
                timeout=2.0,
            )
        self.assertEqual(data["total_failures"], 1206)
        self.assertTrue(data["compromise_summary"]["checked"])
        self.assertEqual(data["compromise_summary"]["possible_compromises"], 0)
        self.assertIsNone(data["compromise_summary"]["error"])

    async def test_smtp_postfix_handles_empty_and_populated_alerts(self):
        empty_raw = {"hits": {"total": {"value": 0}, "hits": []}, "aggregations": {}}
        with patch.object(mail, "_search_alerts", new=AsyncMock(return_value=empty_raw)):
            data = await mail.smtp_postfix(minutes=1440)
        self.assertEqual(data["total"], 0)
        self.assertEqual(data["rules"], [])
        self.assertEqual(data["recent"], [])


class MailRouterValidationTests(unittest.IsolatedAsyncioTestCase):
    async def test_endpoints_accept_valid_params_and_reject_invalid_inputs(self):
        app = FastAPI()
        app.include_router(mail_router.router)

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            with patch.object(mail_router.mail, "overview", new=AsyncMock(return_value={"ok": True})), \
                 patch.object(mail_router.mail, "account_detail", new=AsyncMock(return_value={"found": True})), \
                 patch.object(mail_router.mail, "events", new=AsyncMock(return_value={"items": [], "total": 0})), \
                 patch.object(mail_router.mail, "compromises", new=AsyncMock(return_value={"possible_compromises": []})), \
                 patch.object(mail_router.mail, "smtp_postfix", new=AsyncMock(return_value={"total": 0})), \
                 patch.object(mail_router.mail, "coverage", new=AsyncMock(return_value={"sources": []})):
                for url in (
                    "/api/mail/overview?minutes=1440&include_local=false",
                    "/api/mail/accounts/ingenier@fi.mdp.edu.ar?minutes=1440",
                    "/api/mail/events?minutes=60&ip=41.139.37.221&rule_id=9705",
                    "/api/mail/compromises?days=7",
                    "/api/mail/smtp?minutes=1440",
                    "/api/mail/coverage?minutes=1440",
                ):
                    res = await client.get(url)
                    self.assertEqual(res.status_code, 200, url)
                    self.assertTrue(res.json()["success"])

                # Invalid inputs -> 422
                self.assertEqual((await client.get("/api/mail/overview?minutes=2")).status_code, 422)
                self.assertEqual((await client.get("/api/mail/overview?minutes=20000")).status_code, 422)
                self.assertEqual((await client.get("/api/mail/events?ip=not-an-ip")).status_code, 422)
                self.assertEqual((await client.get("/api/mail/events?rule_id=abc")).status_code, 422)
                self.assertEqual((await client.get("/api/mail/compromises?days=99")).status_code, 422)


if __name__ == "__main__":
    unittest.main()
