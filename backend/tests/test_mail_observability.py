"""Focused tests for read-only mail observability, traffic, and Apache correlation."""
import asyncio
from datetime import datetime, timezone
import os
import unittest
from unittest.mock import AsyncMock, patch

from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient

os.environ.setdefault("JWT_SECRET_KEY", "local-test-mail-32-characters-long!!")

from routers import mail as mail_router
from services import mail_apache_correlation as apache_corr
from services import mail_observability as mail
from services import mail_traffic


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
        "hits": {"total": {"value": 1229}, "hits": []},
        "aggregations": {
            "all_agents": {
                "buckets": [
                    {"key": "patora", "doc_count": 1200},
                    {"key": "mail2", "doc_count": 29},
                ]
            },
            "correlation": {
                "doc_count": 3,
                "by_rule": {
                    "buckets": [
                        {
                            "key": "9751",
                            "doc_count": 3,
                            "ips_distintas": {"value": 2},
                            "last": {"value_as_string": "2026-12-17T12:30:00-03:00"},
                            "sample": {
                                "hits": {
                                    "hits": [
                                        {
                                            "_source": {
                                                "rule": {
                                                    "description": "Dovecot brute force (multiple auth failures).",
                                                    "level": 10,
                                                    "groups": ["dovecot", "authentication_failures"],
                                                },
                                                "decoder": {"name": "dovecot"},
                                            }
                                        }
                                    ]
                                }
                            },
                        }
                    ]
                },
            },
            "local_failures": {
                "doc_count": 42,
                "timeline": {
                    "buckets": [
                        {"key": 1700000000000, "key_as_string": "2026-12-17T12:00:00.000-03:00", "doc_count": 5},
                        {"key": 1700001800000, "key_as_string": "2026-12-17T12:30:00.000-03:00", "doc_count": 7},
                    ]
                },
                "top_mails": {
                    "buckets": [
                        {"key": "<webuser@fi.mdp.edu.ar>", "doc_count": 42, "last": {"value_as_string": "2026-12-17T12:40:00-03:00"}}
                    ]
                },
            },
            "auth_failures": {
                "doc_count": 1226,
                "without_user": {"doc_count": 20},
                "timeline": {
                    "buckets": [
                        {"key": 1700000000000, "key_as_string": "2026-12-17T12:00:00.000-03:00", "doc_count": 18},
                        {"key": 1700001800000, "key_as_string": "2026-12-17T12:30:00.000-03:00", "doc_count": 266},
                    ]
                },
                "by_rule": {
                    "buckets": [
                        {
                            "key": "9705",
                            "doc_count": 1202,
                            "ips_distintas": {"value": 680},
                            "last": {"value_as_string": "2026-12-17T12:48:00-03:00"},
                            "sample": {
                                "hits": {
                                    "hits": [
                                        {
                                            "_source": {
                                                "rule": {
                                                    "description": "Dovecot Invalid User Login Attempt.",
                                                    "level": 5,
                                                    "groups": ["dovecot", "authentication_failed"],
                                                },
                                                "decoder": {"name": "dovecot"},
                                            }
                                        }
                                    ]
                                }
                            },
                        },
                        {
                            "key": "3332",
                            "doc_count": 20,
                            "ips_distintas": {"value": 12},
                            "last": {"value_as_string": "2026-12-17T12:47:00-03:00"},
                            "sample": {
                                "hits": {
                                    "hits": [
                                        {
                                            "_source": {
                                                "rule": {
                                                    "description": "Postfix SASL authentication failure.",
                                                    "level": 5,
                                                    "groups": ["postfix", "authentication_failed"],
                                                },
                                                "decoder": {"name": "postfix"},
                                            }
                                        }
                                    ]
                                }
                            },
                        },
                        {
                            "key": "9707",
                            "doc_count": 4,
                            "ips_distintas": {"value": 2},
                            "last": {"value_as_string": "2026-12-17T12:15:00-03:00"},
                            "sample": {"hits": {"hits": []}},
                        },
                    ]
                },
                "top_mails": {
                    "buckets": [
                        {
                            "key": "<ingenier@fi.mdp.edu.ar>",
                            "doc_count": 264,
                            "ips_distintas": {"value": 9},
                            "last": {"value_as_string": "2026-12-17T12:45:00-03:00"},
                        },
                        {
                            "key": "<bdelpino@fi.mdp.edu.ar>",
                            "doc_count": 208,
                            "ips_distintas": {"value": 200},
                            "last": {"value_as_string": "2026-12-17T12:48:00-03:00"},
                        },
                        {
                            "key": "<bdelpino>",
                            "doc_count": 31,
                            "ips_distintas": {"value": 29},
                            "last": {"value_as_string": "2026-12-17T12:20:00-03:00"},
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
                            "last": {"value_as_string": "2026-12-17T12:49:00-03:00"},
                        }
                    ]
                },
                "mails_unicos": {"value": 48},
                "ips_unicas": {"value": 694},
                "por_agente": {"buckets": [{"key": "patora", "doc_count": 1200}, {"key": "mail2", "doc_count": 26}]},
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
        self.assertEqual(mail.infer_mail_service("3332", ["postfix"]), "Postfix")
        self.assertEqual(mail.infer_mail_service("9705", ["dovecot"]), "Dovecot")

    def test_pattern_classification(self):
        self.assertEqual(mail.classify_pattern(264, 9)["pattern"], "brute_force")
        self.assertEqual(mail.classify_pattern(208, 200)["pattern"], "distributed")
        self.assertEqual(mail.classify_pattern(25, 5)["pattern"], "mixed")
        self.assertEqual(mail.classify_pattern(4, 2)["pattern"], "low_volume")

    def test_interval_and_daily_indices(self):
        self.assertEqual(mail.interval_for_minutes(5), "1m")
        self.assertEqual(mail.interval_for_minutes(30), "1m")
        self.assertEqual(mail.interval_for_minutes(60), "5m")
        self.assertEqual(mail.interval_for_minutes(180), "15m")
        self.assertEqual(mail.interval_for_minutes(1440), "30m")
        self.assertEqual(mail.interval_for_minutes(10080), "6h")

        anchor = datetime(2026, 12, 17, 11, 10, tzinfo=timezone.utc)
        self.assertEqual(
            mail.alerts_index_for_minutes(5, anchor=anchor),
            "wazuh-alerts-4.x-2026.12.17",
        )
        self.assertEqual(
            mail.archives_index_for_minutes(1440, anchor=anchor),
            "wazuh-archives-4.x-2026.12.16,wazuh-archives-4.x-2026.12.17",
        )

    def test_format_429_circuit_breaker_error(self):
        msg = mail._format_indexer_http_error(
            429,
            '{"error":{"root_cause":[{"type":"circuit_breaking_exception"}]}}',
        )
        self.assertIn("memoria JVM", msg)
        self.assertIn("429", msg)

    def test_postfix_delivery_and_sender_parsing(self):
        internal = {"fi.mdp.edu.ar"}
        out_line = (
            "Dec 17 12:01:00 patora postfix/smtp[123]: ABC: to=<user@gmail.com>, "
            "relay=gmail-smtp-in.l.google.com, delay=1.2, status=sent (250 OK)"
        )
        in_line = (
            "Dec 17 12:01:02 patora postfix/lmtp[124]: DEF: to=<bdelpino@fi.mdp.edu.ar>, "
            "relay=patora, delay=0.3, status=sent (250 OK)"
        )
        bounced_line = (
            "Dec 17 12:01:05 patora postfix/smtp[125]: GHI: to=<bad@hotmail.com>, "
            "delay=2.5, status=bounced (550 User unknown)"
        )
        parsed_out = mail_traffic.parse_postfix_delivery(out_line, internal)
        parsed_in = mail_traffic.parse_postfix_delivery(in_line, internal)
        parsed_b = mail_traffic.parse_postfix_delivery(bounced_line, internal)

        self.assertEqual(parsed_out["direction"], "sent")
        self.assertEqual(parsed_out["domain"], "gmail.com")
        self.assertFalse(parsed_out["is_internal"])

        self.assertEqual(parsed_in["direction"], "received")
        self.assertTrue(parsed_in["is_internal"])

        self.assertEqual(parsed_b["status"], "bounced")
        self.assertEqual(parsed_b["domain"], "hotmail.com")

        self.assertEqual(
            mail_traffic.parse_postfix_sender("patora postfix/qmgr[1]: from=<docente@fi.mdp.edu.ar>, size=400")["sender"],
            "docente@fi.mdp.edu.ar",
        )
        self.assertEqual(
            mail_traffic.parse_postfix_sender("patora postfix/smtpd[2]: sasl_method=PLAIN, sasl_username=docente")["is_sasl"],
            True,
        )
        self.assertIsNone(mail_traffic.parse_postfix_sender("patora postfix/qmgr[1]: from=<>, size=120"))


class MailServiceTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        mail.clear_cache()

    async def test_overview_includes_rule_3332_rules_breakdown_and_multi_server(self):
        with patch.object(
            mail, "_search_alerts", new=AsyncMock(side_effect=[_overview_raw(), _geo_raw()])
        ):
            data = await mail.overview(minutes=1440, include_local=False, agent="")

        self.assertEqual(data["total_failures"], 1226)
        self.assertEqual(data["failures_without_user"], 20)
        self.assertEqual(data["rule_counts"]["3332"], 20)
        self.assertEqual(data["rule_counts"]["9751"], 3)
        self.assertEqual(data["available_servers"], ["patora", "mail2"])

        by_id = {row["rule_id"]: row for row in data["rules_breakdown"]}
        self.assertIn("3332", by_id)
        self.assertEqual(by_id["3332"]["service"], "Postfix")
        self.assertEqual(by_id["3332"]["description"], "Postfix SASL authentication failure.")
        self.assertEqual(by_id["3332"]["distinct_ips"], 12)
        self.assertEqual(by_id["9705"]["service"], "Dovecot")
        self.assertTrue(by_id["9751"]["is_correlation"])

        # Variants remain un-normalized
        self.assertEqual(
            [row["account"] for row in data["accounts"]],
            ["ingenier@fi.mdp.edu.ar", "bdelpino@fi.mdp.edu.ar", "bdelpino"],
        )

    async def test_overview_geo_degrades_gracefully_and_tries_keyword(self):
        with patch.object(
            mail,
            "_search_alerts",
            new=AsyncMock(
                side_effect=[
                    _overview_raw(),
                    RuntimeError("HTTP 400: Fielddata is disabled"),
                    _geo_raw(),
                ]
            ),
        ):
            data = await mail.overview(minutes=5, include_local=False, agent="patora")

        self.assertEqual(data["selected_agent"], "patora")
        self.assertTrue(data["geo_origin"]["available"])
        self.assertEqual(data["geo_origin"]["foreign_ips"], 632)

    async def test_overview_geo_unavailable_when_no_wazuh_and_no_local_geoip(self):
        empty_geo = _geo_raw(ar_ips=0, foreign_ips=0, missing_ips=694, top_countries=[])
        with patch.object(
            mail, "_search_alerts", new=AsyncMock(side_effect=[_overview_raw(), empty_geo])
        ), patch.object(mail, "_geoip_db_loaded", return_value=False):
            data = await mail.overview(minutes=5, include_local=False)

        self.assertEqual(data["geo_origin"]["source"], "unavailable")
        self.assertFalse(data["geo_origin"]["available"])
        self.assertIsNone(data["geo_origin"]["foreign_percent"])

    async def test_compromises_falls_back_to_rip_from_full_log_when_9701_lacks_srcip(self):
        attackers_raw = {
            "hits": {"total": {"value": 50}, "hits": []},
            "aggregations": {
                "ips_unicas": {"value": 1},
                "top_ips": {
                    "buckets": [
                        {"key": "185.220.101.4", "doc_count": 42, "last": {"value_as_string": "2026-12-17T18:00:00-03:00"}}
                    ]
                },
            },
        }
        probe_raw = {
            "hits": {"total": {"value": 10}, "hits": []},
            "aggregations": {"with_srcip": {"doc_count": 0}, "with_geo": {"doc_count": 0}},
        }
        recent_9701_raw = {
            "hits": {
                "total": {"value": 1},
                "hits": [
                    {
                        "_source": {
                            "timestamp": "2026-12-17T18:12:00-03:00",
                            "data": {"srcuser": "<ingenier@fi.mdp.edu.ar>"},
                            "full_log": "2026-12-17T18:12:00-03:00 patora dovecot: imap-login: Login: user=<ingenier@fi.mdp.edu.ar>, method=PLAIN, rip=185.220.101.4",
                        }
                    }
                ],
            }
        }
        with patch.object(mail, "_search_alerts", new=AsyncMock(side_effect=[attackers_raw, probe_raw, recent_9701_raw])), \
             patch.object(mail, "_geoip_db_loaded", return_value=False):
            result = await mail.compromises(days=7, include_local=False, agent="patora")

        self.assertTrue(result["used_rip_fallback"])
        self.assertEqual(len(result["possible_compromises"]), 1)
        self.assertEqual(result["possible_compromises"][0]["ip"], "185.220.101.4")

    async def test_traffic_parses_sent_received_destinations_users_and_inbound_domains(self):
        deliveries_raw = {
            "hits": {
                "total": {"value": 4},
                "hits": [
                    {"_source": {"timestamp": "2026-12-17T12:01:00-03:00", "full_log": "patora postfix/smtp[1]: to=<a@gmail.com>, delay=1.0, status=sent"}},
                    {"_source": {"timestamp": "2026-12-17T12:01:10-03:00", "full_log": "patora postfix/smtp[1]: to=<b@gmail.com>, delay=1.1, status=sent"}},
                    {"_source": {"timestamp": "2026-12-17T12:01:20-03:00", "full_log": "patora postfix/smtp[1]: to=<c@hotmail.com>, delay=2.0, status=bounced"}},
                    {"_source": {"timestamp": "2026-12-17T12:01:30-03:00", "full_log": "patora postfix/lmtp[2]: to=<bdelpino@fi.mdp.edu.ar>, delay=0.2, status=sent"}},
                ],
            },
            "aggregations": {
                "by_status": {
                    "buckets": {
                        "sent": {"doc_count": 3},
                        "deferred": {"doc_count": 0},
                        "bounced": {"doc_count": 1},
                    }
                }
            },
        }
        senders_raw = {
            "hits": {
                "total": {"value": 3},
                "hits": [
                    {"_source": {"timestamp": "2026-12-17T12:01:00-03:00", "full_log": "patora postfix/qmgr[1]: from=<docente@fi.mdp.edu.ar>, size=500"}},
                    {"_source": {"timestamp": "2026-12-17T12:01:05-03:00", "full_log": "patora postfix/smtpd[2]: sasl_username=docente@fi.mdp.edu.ar"}},
                    {"_source": {"timestamp": "2026-12-17T12:01:25-03:00", "full_log": "patora postfix/qmgr[1]: from=<promo@spammer.xyz>, size=1200"}},
                ],
            }
        }
        with patch.object(
            mail, "_search_archives", new=AsyncMock(side_effect=[deliveries_raw, senders_raw])
        ):
            data = await mail_traffic.traffic(minutes=5, agent="patora")

        self.assertEqual(data["sent_total"], 2)
        self.assertEqual(data["received_total"], 1)
        self.assertEqual(data["bounced_total"], 1)
        self.assertEqual(data["delivery_rate_percent"], 75.0)
        self.assertEqual(data["top_destinations"][0]["domain"], "gmail.com")
        self.assertEqual(data["top_destinations"][0]["sent"], 2)
        self.assertEqual(data["top_senders"][0]["user"], "docente@fi.mdp.edu.ar")
        self.assertEqual(data["top_senders"][0]["count"], 2)
        self.assertEqual(data["top_recipients"][0]["user"], "bdelpino@fi.mdp.edu.ar")
        self.assertEqual(data["top_inbound_sender_domains"][0]["domain"], "spammer.xyz")

    async def test_apache_correlation_covers_all_three_scenarios(self):
        mail_ips_raw = {
            "hits": {"total": {"value": 10}, "hits": []},
            "aggregations": {
                "top_ips": {
                    "buckets": [
                        {
                            "key": "45.55.1.10",
                            "doc_count": 10,
                            "rules": {"buckets": [{"key": "3332", "doc_count": 10}]},
                            "last": {"value_as_string": "2026-12-17T12:00:00-03:00"},
                        }
                    ]
                }
            },
        }
        ap_alerts_raw = {
            "hits": {"total": {"value": 3}, "hits": []},
            "aggregations": {
                "by_ip": {
                    "buckets": [
                        {
                            "key": "45.55.1.10",
                            "doc_count": 3,
                            "last": {"value_as_string": "2026-12-17T12:00:05-03:00"},
                            "urls": {"buckets": [{"key": "/wp-login.php", "doc_count": 3}]},
                            "sample": {
                                "hits": {
                                    "hits": [
                                        {
                                            "_source": {
                                                "GeoLocation": {"country_name": "United States"},
                                                "data": {"http_host": "webmail.fi.mdp.edu.ar"},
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
        ap_arch_ip_raw = {"hits": {"total": {"value": 0}, "hits": []}, "aggregations": {"by_ip": {"buckets": []}}}
        ap_posts_raw = {
            "hits": {
                "total": {"value": 2},
                "hits": [
                    {
                        "_source": {
                            "timestamp": "2026-12-17T12:05:00-03:00",
                            "agent": {"name": "apache-01"},
                            "location": "/var/log/apache2/access.log",
                            "GeoLocation": {"country_name": "Brazil"},
                            "data": {
                                "srcip": "177.20.1.9",
                                "http_method": "POST",
                                "http_host": "webmail.fi.mdp.edu.ar",
                                "url": "/roundcube/?_task=login",
                                "http_status": "200",
                            },
                        }
                    },
                    {
                        "_source": {
                            "timestamp": "2026-12-17T12:10:00-03:00",
                            "agent": {"name": "apache-01"},
                            "location": "/var/log/apache2/access.log",
                            "data": {
                                "srcip": "91.10.2.3",
                                "http_method": "POST",
                                "http_host": "sitio.fi.mdp.edu.ar",
                                "url": "/contacto.php",
                                "http_status": "200",
                            },
                        }
                    },
                ],
            }
        }
        rc_direct_raw = {"hits": {"total": {"value": 0}, "hits": []}}
        local_mail_raw = {
            "hits": {
                "total": {"value": 1},
                "hits": [
                    {
                        "_source": {
                            "timestamp": "2026-12-17T12:05:02-03:00",
                            "data": {"srcuser": "<victima@fi.mdp.edu.ar>", "srcip": "127.0.0.1"},
                            "rule": {"id": "9705"},
                            "full_log": "patora dovecot: auth failed user=<victima@fi.mdp.edu.ar>, rip=127.0.0.1",
                        }
                    }
                ],
            }
        }
        outbound_burst_raw = {
            "hits": {
                "total": {"value": 1},
                "hits": [
                    {
                        "_source": {
                            "timestamp": "2026-12-17T12:10:15-03:00",
                            "full_log": "patora postfix/qmgr[1]: from=<www-data@fi.mdp.edu.ar>, size=400",
                        }
                    }
                ],
            }
        }
        with patch.object(
            mail, "_search_alerts", new=AsyncMock(side_effect=[mail_ips_raw, ap_alerts_raw, local_mail_raw])
        ), patch.object(
            mail, "_search_archives", new=AsyncMock(side_effect=[ap_arch_ip_raw, ap_posts_raw, rc_direct_raw, outbound_burst_raw])
        ):
            res = await apache_corr.apache_correlation(minutes=15, agent="patora")

        # Scenario 3
        self.assertEqual(len(res["same_ip_matches"]), 1)
        self.assertEqual(res["same_ip_matches"][0]["ip"], "45.55.1.10")
        # Scenario 1 (Roundcube 127.0.0.1 -> real IP via Apache +/-5s)
        self.assertEqual(len(res["roundcube_matches"]), 1)
        self.assertEqual(res["roundcube_matches"][0]["real_ip"], "177.20.1.9")
        self.assertEqual(res["roundcube_matches"][0]["delta_seconds"], 2.0)
        # Scenario 2 (www-data SMTP -> Apache POST /contacto.php)
        self.assertEqual(len(res["smtp_apache_bursts"]), 1)
        self.assertEqual(res["smtp_apache_bursts"][0]["candidate_path"], "/contacto.php")


class MailRouterValidationTests(unittest.IsolatedAsyncioTestCase):
    async def test_all_eight_endpoints_and_agent_validation(self):
        app = FastAPI()
        app.include_router(mail_router.router)

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            with patch.object(mail_router.mail, "overview", new=AsyncMock(return_value={"ok": True})), \
                 patch.object(mail_router.mail, "account_detail", new=AsyncMock(return_value={"found": True})), \
                 patch.object(mail_router.mail, "events", new=AsyncMock(return_value={"items": [], "total": 0})), \
                 patch.object(mail_router.mail, "compromises", new=AsyncMock(return_value={"possible_compromises": []})), \
                 patch.object(mail_router.mail, "smtp_postfix", new=AsyncMock(return_value={"total": 0})), \
                 patch.object(mail_router.mail, "coverage", new=AsyncMock(return_value={"sources": []})), \
                 patch.object(mail_router.mail_traffic, "traffic", new=AsyncMock(return_value={"sent_total": 0})), \
                 patch.object(mail_router.apache_corr, "apache_correlation", new=AsyncMock(return_value={"same_ip_matches": []})):
                for url in (
                    "/api/mail/overview?minutes=5&include_local=false&agent=patora",
                    "/api/mail/accounts/ingenier@fi.mdp.edu.ar?minutes=5&agent=patora",
                    "/api/mail/events?minutes=60&ip=41.139.37.221&rule_id=3332&agent=patora",
                    "/api/mail/compromises?days=7&agent=patora",
                    "/api/mail/smtp?minutes=5&agent=patora",
                    "/api/mail/coverage?minutes=5&agent=patora",
                    "/api/mail/traffic?minutes=5&agent=patora",
                    "/api/mail/apache-correlation?minutes=5&agent=patora",
                ):
                    res = await client.get(url)
                    self.assertEqual(res.status_code, 200, url)
                    self.assertTrue(res.json()["success"])

                # Invalid inputs -> 422
                self.assertEqual((await client.get("/api/mail/overview?minutes=2")).status_code, 422)
                self.assertEqual((await client.get("/api/mail/overview?agent=bad$agent")).status_code, 422)
                self.assertEqual((await client.get("/api/mail/events?ip=not-an-ip")).status_code, 422)
                self.assertEqual((await client.get("/api/mail/events?rule_id=abc")).status_code, 422)
                self.assertEqual((await client.get("/api/mail/traffic?minutes=99999")).status_code, 422)


if __name__ == "__main__":
    unittest.main()
