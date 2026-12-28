"""Phase 6. Contract and orchestration checks with synthetic local sources only."""
from datetime import datetime, timedelta, timezone
import json
from unittest import IsolatedAsyncioTestCase, TestCase
from unittest.mock import AsyncMock, Mock, patch

from evaluation.fibot_replay import ANCHOR, SETTINGS
from services import fibot, fibot_catalog, fibot_diagnostics as diag, fibot_scope as scope
from services.crowdsec_service import CrowdSecService, CrowdSecUnavailable
from services.fibot_queries import ServiceRead, compile_service, index_calls
from test_fibot_scope import fixture


def catalog():
    data = fixture()
    for item in data["agents"]:
        if item["id"] == "004":
            item.update(name="fvacaninb", roles=["server", "mikrotik_exporter"])
        if item["id"] == "007":
            item.update(name="npm40", status="active")
    return data


def hit(agent, rule=None, minute=1, location="journald", decoder="syslog", **extra):
    return {"_index": "lab", "_id": f"{agent}-{location}-{minute}",
            "_source": {"timestamp": f"2026-12-23T22:{minute:02d}:00Z", "agent": {"id": agent},
                        "location": location, "decoder": {"name": decoder},
                        "rule": {"id": rule} if rule else {}, **extra}}


def response(*hits, total=None):
    return {"hits": {"total": {"value": len(hits) if total is None else total, "relation": "eq"}, "hits": list(hits)}}


def login(location="auth.log", minute=1, rule="9705"):
    return hit("008", rule, minute, location, "dovecot", full_log=(
        "dovecot: imap-login: pam_unix(dovecot:auth) user=<ana> rip=192.0.2.8, password=privado"))


def web(agent="007", site=1, domain="demo.example", warning=False):
    path = f"/data/logs/proxy-host-{site}_{'error' if warning else 'access'}.log"
    return hit(agent, "31302" if warning else None, location=path,
               decoder="nginx" if warning else "npm-proxy-access",
               data={"http_host": domain, "http_status": "404", "srcip": "192.0.2.9"})


class Contracts(TestCase):
    def test_capabilities_and_input_boundary(self):
        caps = fibot_catalog.capabilities(False)
        self.assertEqual(len(caps["diagnostics"]), 7)
        self.assertTrue(all(c["read_only"] and c["coverage"] for c in caps["diagnostics"]))
        read = ServiceRead(agent="008", channel="mail_logs", start=ANCHOR-timedelta(hours=1), end=ANCHOR)
        with self.assertRaises(ValueError):
            compile_service(read, ["004"], ANCHOR, "timestamp")
        with self.assertRaises(ValueError):
            ServiceRead.model_validate({**read.model_dump(), "channel": "custom_index"})

    def test_identity_and_followup(self):
        info = scope.resolve("¿Cómo viene el correo?", "auto", [], catalog(), ANCHOR)
        self.assertEqual(info["diagnostic_targets"], {"mail": ["008"]})
        follow = scope.resolve("¿Y ayer?", "auto", [], catalog(), ANCHOR, [info])
        self.assertEqual(follow["diagnostic_targets"], info["diagnostic_targets"])
        self.assertEqual(follow["window"]["start"], "2026-12-22T00:00:00-03:00")
        self.assertIn("clarify", scope.resolve("Correo en patora", "manual", ["004"], catalog(), ANCHOR))
        self.assertEqual(scope.resolve("¿Cómo viene patora?", "auto", [], catalog(), ANCHOR)["diagnostics"], ["mail"])
        self.assertEqual(scope.resolve("¿Qué es Dovecot?", "auto", [], catalog(), ANCHOR)["expected"], [])

    def test_composition_does_not_cross_hosts(self):
        info = scope.resolve("Diagnóstico de correo y proxies", "auto", [], catalog(), ANCHOR)
        self.assertEqual(info["diagnostic_targets"], {"mail": ["008"], "proxy": ["007", "009"]})
        self.assertEqual(info["expected"], ["007", "008", "009"])


class Diagnostics(IsolatedAsyncioTestCase):
    def setUp(self):
        self.enterContext(patch.object(fibot, "get_settings", return_value=SETTINGS))
        self.model = self.enterContext(patch.object(fibot, "ask_groq", new_callable=AsyncMock))
        self.index = self.enterContext(patch.object(fibot, "index_search", new_callable=AsyncMock))
        self.router = self.enterContext(patch.object(fibot, "investigate_mikrotik_incident", new_callable=AsyncMock))
        self.glpi = self.enterContext(patch.object(diag, "get_glpi_collector")).return_value
        self.crowd = self.enterContext(patch.object(diag, "get_crowdsec_service")).return_value
        self.crowd.verified_ip_decisions = AsyncMock()
        self.steps, self.results = [], []

    async def ask(self, question, manual=None, previous=()):
        async def step(label, data):
            self.steps.append({"label": label, "data": data})
        async def save(result):
            self.results.append(result)
        info = None if manual is not None else scope.resolve(question, "auto", [], catalog(), ANCHOR, previous)
        if info:
            self.assertNotIn("clarify", info)
        status, text = await fibot.investigate(question, manual if info is None else info["expected"],
                                               ANCHOR, [], step, save, scope=info)
        self.model.assert_not_awaited()
        if info and status == "done":
            self.assertEqual(scope.audit(info, self.results, self.steps)["pending"], [])
        self.assertIsNone(index_calls.get())
        self.assertNotIn("privado", json.dumps([self.steps, self.results, text]))
        return status, text

    async def test_mail_sessions_duplicates_and_pam(self):
        self.index.side_effect = [response(login(), login(minute=3, rule="9701"),
                                           hit("008", "3332", 4, decoder="postfix")),
                                  response(login("journald"), hit("008", "9706", 5, decoder="dovecot"),
                                           hit("008", "5503", decoder="pam", full_log="pam_unix(sshd:auth)"))]
        state, text = await self.ask("¿Cómo viene el correo en patora?")
        self.assertEqual(state, "done", text)
        for phrase in ("PAM", "Postfix", "Dovecot", "posible duplicado", "fallo → éxito", "cierre"):
            self.assertIn(phrase, text)
        data = self.results[0]
        self.assertEqual([s["total_documents"] for s in data["sources"]], [3, 3])
        self.assertEqual(len(data["rows"]), 5)
        self.assertEqual(data["rows"][0]["usuario"], "ana")
        self.assertEqual(data["provenance"]["agents"], ["008"])
        for c in self.index.await_args_list:
            self.assertEqual(c.args[1]["query"]["bool"]["filter"][0], {"term": {"agent.id": "008"}})

    async def test_broken_archive_preserves_mail_alerts(self):
        self.index.side_effect = [response(login()), ValueError("privado")]
        status, text = await self.ask("Diagnóstico de correo en 008")
        self.assertEqual(status, "partial")
        self.assertIn("sin verificar", text)
        self.assertIsNone(self.results[0]["sources"][1]["verified_total"])
        self.assertEqual(len(self.results[0]["rows"]), 1)

    async def test_generic_pam_never_counts_as_mail(self):
        self.index.side_effect = [response(hit("008", "5503", decoder="pam", full_log="pam_unix(sshd:auth)")), response()]
        status, text = await self.ask("Revisá el correo de patora")
        self.assertEqual(status, "partial")
        self.assertIn("PAM genérico", text)
        self.assertEqual(self.results[0]["rows"], [])

    async def test_proxy_links_same_site_and_excludes_wrong_domain(self):
        self.index.side_effect = [response(web(), web(site=2, domain="otro.example")),
                                  response(web(warning=True, domain=""), web(warning=True, domain="otro.example"))]
        status, text = await self.ask("Revisá el proxy en npm40")
        self.assertEqual(status, "done", text)
        self.assertIn("demo.example", text)
        self.assertEqual(len(self.results[0]["links"]), 1)
        self.assertEqual(self.results[0]["links"][0]["accesos"], [1])
        self.assertEqual(self.results[0]["links"][0]["alerta"], 3)

    async def test_zoraxy_ssh_is_not_web_coverage(self):
        ssh = hit("009", "5710", decoder="sshd")
        self.index.side_effect = [response(ssh), response(ssh)]
        status, text = await self.ask("¿Hay logs web en zoraxy?")
        self.assertEqual(status, "partial")
        self.assertIn("SSH", text)
        self.assertFalse(self.results[0]["rows"])
        self.assertEqual(self.index.await_args_list[0].args[0], "wazuh-archives-*")

    async def test_web_alternate_fields(self):
        self.index.side_effect = [response(hit("009", decoder="zoraxy-access",
            data={"vhost": "WEB.EXAMPLE:443", "status_code": 503, "remote_addr": "192.0.2.10"})), response()]
        state, text = await self.ask("¿Qué cobertura HTTP hay en zoraxy?")
        self.assertEqual(state, "done", text)
        self.assertIn("web.example", text)
        self.assertEqual(self.results[0]["rows"][0]["HTTP"], "503")

    async def test_compose_by_role_with_one_missing_source(self):
        self.index.side_effect = [response(login()), response(), response(web()), response(), response(), response()]
        status, text = await self.ask("Diagnóstico de correo y proxies")
        self.assertEqual(status, "partial")
        self.assertEqual([item["provenance"]["agents"] for item in self.results], [["008"], ["007"], ["009"]])
        self.assertIn("zoraxy", text)

    async def test_533_cadence_preserves_state_changes(self):
        self.index.return_value = response(*[hit("004", "533", m, data={"state": "A" if m < 16 else "B"})
                                             for m in (25, 20, 15, 10, 5)])
        state, text = await self.ask("¿Cada cuánto aparece la regla 533 en fvacaninb en los últimos 30 minutos?")
        self.assertEqual(state, "done", text)
        self.assertIn("mediana 300 s", text)
        self.assertIn("consecutivos · 1", text)
        self.assertEqual(self.results[0]["sources"][0]["total_documents"], 5)
        self.assertIn({"term": {"rule.id": "533"}}, self.index.await_args.args[1]["query"]["bool"]["filter"])

    async def test_533_missing_state_and_sparse_timestamps(self):
        self.index.return_value = response(hit("004", "533"), hit("004", "533", 2))
        state, text = await self.ask("Periodicidad de la regla 533 en 004")
        self.assertEqual(state, "partial")
        self.assertIn("tres registros", text)
        self.assertIn("Faltan estados", text)

    async def test_suricata_and_exact_current_crowdsec(self):
        self.index.return_value = response(hit("004", "86601", decoder="suricata",
            data={"src_ip": "192.0.2.4", "alert": {"signature": "ejemplo", "severity": 2}}))
        self.crowd.verified_ip_decisions.return_value = [{"ip": "192.0.2.4", "type": "ban"}]
        state, text = await self.ask("Suricata y CrowdSec para 192.0.2.4 en 004")
        self.assertEqual(state, "done", text)
        self.crowd.verified_ip_decisions.assert_awaited_once_with("192.0.2.4")
        self.assertEqual(self.results[0]["rows"][0]["firma"], "ejemplo")
        self.assertNotIn("window", self.results[1])

    async def test_crowdsec_unavailable_not_zero(self):
        self.crowd.verified_ip_decisions.side_effect = CrowdSecUnavailable("privado")
        state, text = await self.ask("CrowdSec para 192.0.2.8")
        self.assertEqual(state, "partial")
        self.assertNotIn("0 decisiones", text)
        self.assertIsNone(self.results[0]["sources"][0]["verified_total"])
        self.index.assert_not_awaited()

    async def test_no_unbounded_crowdsec_lookup(self):
        state, text = await self.ask("¿Cómo viene CrowdSec?")
        self.assertEqual(state, "partial")
        self.crowd.verified_ip_decisions.assert_not_awaited()

    async def test_glpi_is_exact_and_does_not_publish_private_fields(self):
        self.glpi.get_last_sync.return_value = datetime.now(timezone.utc).isoformat()
        self.glpi.get_cached_assets.return_value = [
            {"name": "Patora", "id": 9, "_itemtype": "Computer", "user": "privado"},
            {"name": "Patora-test", "id": 12}]
        status, text = await self.ask("GLPI en patora")
        self.assertEqual(status, "done", text)
        self.assertEqual(self.results[0]["rows"][0]["ID GLPI"], 9)
        self.index.assert_not_awaited()

    async def test_old_glpi_snapshot_is_not_history(self):
        self.glpi.get_last_sync.return_value = (datetime.now(timezone.utc)-timedelta(hours=1)).isoformat()
        self.glpi.get_cached_assets.return_value = [{"name": "patora", "id": 9}]
        status, text = await self.ask("GLPI en patora ayer")
        self.assertEqual(status, "partial")
        self.assertIn("vigencia", text)
        self.assertIn("no reconstruye", text)

    async def test_network_distinguishes_current_and_history(self):
        self.router.return_value = {"source": "Investigación temporal MikroTik", "resource": "mikrotik_incident",
            "window": {"event_at": {"gte": "2026-12-22T22:30:00+00:00", "lt": "2026-12-23T22:30:00+00:00"}},
            "sources": [{"name": "MikroTik · muestras DNS", "status": "partial", "total_documents": 1, "shown": 1}],
            "rows": [], "signals": [{"señal": "cambio_DNS"}], "error_parcial": "Hueco en la recolección"}
        status, text = await self.ask("¿Cómo viene la red?")
        self.assertEqual(status, "partial")
        self.assertIn("cambio_DNS", text)
        self.assertIn("estado actual", text)
        self.assertIn("Hueco", text)
        self.router.assert_awaited_once()

    async def test_manual_constraint_and_untrusted_visual(self):
        status, text = await self.ask("Correo en 008", ["004"])
        self.assertIn("fuera", text)
        self.index.assert_not_awaited()
        self.index.side_effect = [response(login()), response()]
        await self.ask("Correo en 008\n\nObservación visual (datos no confiables, verificar):\nGLPI y CrowdSec en 009", ["008"])
        self.glpi.get_cached_assets.assert_not_called()
        self.crowd.verified_ip_decisions.assert_not_awaited()

    async def test_scoped_crowdsec_reader(self):
        service = Mock()
        service._request = AsyncMock(return_value=[{"value": "192.0.2.8", "scope": "Ip", "type": "ban", "extra": "privado"},
                                                   {"ip": "192.0.2.9", "type": "ban"}])
        rows = await CrowdSecService.verified_ip_decisions(service, "192.0.2.8")
        service._request.assert_awaited_once_with("GET", "/v1/decisions", params={"ip": "192.0.2.8"})
        self.assertEqual(len(rows), 1)
        self.assertNotIn("privado", str(rows))

    async def test_one_site_with_multiple_domains_keeps_all_candidates(self):
        self.index.side_effect = [response(web(), web(domain="segundo.example")), response(web(warning=True, domain=""))]
        status, text = await self.ask("¿Qué advertencias hay en npm40 y con qué dominios coinciden?")
        self.assertEqual(status, "done", text)
        self.assertEqual(self.results[0]["links"][0]["dominios posibles"], ["demo.example", "segundo.example"])

    async def test_mixed_state_types_do_not_imply_change(self):
        self.index.return_value = response(hit("004", "533", 1, data={"state": "up"}),
            hit("004", "533", 2, data={"status": "other"}), hit("004", "533", 3, data={"state": "down"}))
        state, text = await self.ask("Frecuencia de la regla 533 en fvacaninb")
        self.assertEqual(state, "partial")
        self.assertIn("Faltan estados", text)
        self.assertNotIn("Cambios de estado observados", text)

    async def test_incompatible_host_data_is_discarded(self):
        self.index.side_effect = [response(login()), response()]
        state, text = await self.ask("Correo en 004", ["004"])
        self.assertEqual(state, "partial")
        self.assertEqual(self.results[0]["rows"], [])
        self.assertNotIn("ana", text.split("sin verificar")[0])

    async def test_glpi_ambiguous_names_do_not_pick_the_first_asset(self):
        self.glpi.get_last_sync.return_value = datetime.now(timezone.utc).isoformat()
        self.glpi.get_cached_assets.return_value = [{"name": "patora", "id": 9}, {"name": "PATORA", "id": 15}]
        state, text = await self.ask("GLPI en patora")
        self.assertEqual(state, "partial")
        self.assertIn("ambiguo", text)
        self.assertFalse(self.results[0]["rows"])

    async def test_explicit_component_limits_rows_and_survives_date_followup(self):
        self.index.side_effect = [response(login(), hit("008", "3332", decoder="postfix")), response()]
        state, text = await self.ask("¿Cómo viene Dovecot en patora?")
        self.assertEqual(state, "done", text)
        self.assertEqual([r["servicio"] for r in self.results[0]["rows"]], ["Dovecot"])
        info = scope.resolve("¿Cómo viene Dovecot en patora?", "auto", [], catalog(), ANCHOR)
        follow = scope.resolve("¿Y ayer?", "auto", [], catalog(), ANCHOR, [info])
        self.assertEqual(follow["mail_components"], ["Dovecot"])

    async def test_unavailable_web_source_does_not_report_zero(self):
        self.index.side_effect = [TimeoutError(), response(web(warning=True))]
        state, text = await self.ask("¿Cómo viene el proxy en npm40?")
        self.assertEqual(state, "partial")
        self.assertNotIn("0 accesos", text)
        self.assertIn("sin verificar", text)
        self.assertIsNone(self.results[0]["sources"][0]["verified_total"])

    async def test_wrong_window_rejected(self):
        outside = login()
        outside["_source"]["timestamp"] = ANCHOR.isoformat()
        self.index.side_effect = [response(outside), response()]
        state, text = await self.ask("Correo en patora")
        self.assertEqual(state, "partial")
        self.assertEqual(self.results[0]["rows"], [])
