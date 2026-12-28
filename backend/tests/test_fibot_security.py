"""Phase 4 acceptance cases. No network, tokens or production data required."""
import copy
import json
from unittest import IsolatedAsyncioTestCase, TestCase
from unittest.mock import AsyncMock, patch

from evaluation.fibot_replay import ANCHOR, SETTINGS
from services import fibot, fibot_scope, fibot_security as security, rag
from services.fibot_queries import Search, baseline_search, index_calls
from test_fibot_scope import fixture


def hit(agent="008", minute=1, kind="authentication_failed", user="ana", ip="192.0.2.8",
        location="auth.log", session=None):
    return {"_index": "alerts-test", "_id": f"{agent}-{minute}-{location}",
            "_source": {"agent": {"id": agent}, "rule": {"id": "5503", "groups": [kind]},
                        "timestamp": f"2026-12-23T19:{minute:02}:00-03:00",
                        "event": {"ingested": f"2026-12-23T22:{minute:02}:03Z"},
                        "decoder": {"name": "sshd"}, "location": location,
                        "data": {"dstuser": user, "srcip": ip, "session_id": session}}}


def response(**groups):
    return {"hits": {"total": {"value": sum(c for c, _ in groups.values()), "relation": "eq"}},
            "aggregations": {"agent_counts": {"buckets": [
                {"key": a, "doc_count": n, "sample": {"hits": {"hits": samples}}}
                for a, (n, samples) in groups.items()]}}}


def history(pairs, active=True, after=None):
    return {"aggregations": {
        "activity": {"buckets": [{"key": "008", "halves": {"buckets": [
            {"doc_count": int(active or i != 3)} for i in range(8)]}}]},
        "pairs": {"after_key": after, "buckets": [
            {"key": {"agent": "008", "rule": rule}, "counts": {"buckets": [
                {"doc_count": n} for n in counts]}} for rule, counts in pairs.items()]}}}


class Relations(TestCase):
    def links(self, *hits):
        rows = [security.alert(h, "timestamp") for h in hits]
        return [r["relación"] for r in security.relations(rows)[0]]

    def test_distinct_agents_and_weak_evidence_cannot_link_logins(self):
        for opts in [{"agent": "009"}, {"user": None}, {"ip": None}, {"user": "bea"}, {"minute": 18},
                     {"session": "s2"}, {"ip": "192.0.2.9"}]:
            other = hit(kind="authentication_success", **{"minute": 2, **opts})
            self.assertEqual(self.links(hit(session="s1"), other), [], opts)

    def test_duplicate_markers_and_conflicting_event(self):
        one = hit()
        self.assertEqual(self.links(one, one), ["mismo documento"])
        self.assertEqual(self.links(one, hit(location="journald")), ["posible duplicado entre registros"])
        self.assertFalse(self.links(one, hit("009", location="journald")))
        one["_source"].update(id="E1", manager={"name": "m"})
        other = copy.deepcopy(one)
        other["_id"] = "different"
        other["_source"]["data"]["dstuser"] = "bea"
        self.assertEqual(self.links(one, other), ["datos contradictorios"])

    def test_session_and_service_boundary(self):
        start = hit(kind="pam", session="s1", ip=None)
        start["_source"]["rule"]["description"] = "PAM: session opened"
        end = hit(minute=2, kind="pam", session="s1", ip=None)
        end["_source"]["rule"]["description"] = "PAM: session closed"
        self.assertEqual(self.links(end, start), ["apertura → cierre · misma sesión"])
        end["_source"]["decoder"]["name"] = "dovecot"
        self.assertFalse(self.links(start, end))

    def test_untrusted_or_ambiguous_timestamps(self):
        self.assertIsNone(security.instant("2026-12-23T22:00:00"))
        row = security.router_event({"time_basis": "received_at", "event_at": ANCHOR.isoformat(),
                                     "received_at": ANCHOR.isoformat(), "srcip": "192.0.2.8"})
        self.assertIsNone(row["evento"])
        self.assertFalse(security.relations([row, security.alert(hit(minute=29), "timestamp")])[0])

    def test_coverage_separate_from_rule_and_ip(self):
        plan = Search(source="alerts", rule="5503", ips=["192.0.2.8"], period="24h")
        _, body = baseline_search(plan, ["008"], ANCHOR, "timestamp")
        periods = body["aggs"]["pairs"]["aggs"]["counts"]["filters"]["filters"]
        self.assertEqual(len(periods), 4)
        self.assertEqual(len(body["query"]["bool"]["filter"]), 2)
        self.assertTrue(all({"term": {"rule.id": "5503"}} in p["bool"]["filter"] for p in periods))
        self.assertTrue(all({"terms": {"data.srcip": ["192.0.2.8"]}} in p["bool"]["filter"] for p in periods))
        self.assertEqual(periods[0]["bool"]["filter"][0]["range"]["timestamp"]["gte"],
                         periods[1]["bool"]["filter"][0]["range"]["timestamp"]["lt"])


class SecurityTurns(IsolatedAsyncioTestCase):
    def setUp(self):
        self.enterContext(patch.object(fibot, "get_settings", return_value=SETTINGS))
        self.model = self.enterContext(patch.object(fibot, "ask_groq", new_callable=AsyncMock))
        self.logs = self.enterContext(patch.object(fibot, "read_stored_mikrotik_logs", new_callable=AsyncMock))
        self.docs = self.enterContext(patch.object(rag, "search", new_callable=AsyncMock))
        self.docs.return_value = {"source": "documentation", "rows": [
            {"citation_id": "D1", "product": "wazuh", "version": "4.14", "section": "Regla 55030: Otra"},
            {"citation_id": "D2", "product": "wazuh", "version": "4.14", "section": "PAM / Regla 5503: Prueba"}]}
        self.index = self.enterContext(patch.object(fibot, "index_search", new_callable=AsyncMock))
        self.index.return_value = response(**{"008": (1, [hit()])})
        self.save = AsyncMock()

    async def ask(self, question, agents=None):
        info = None if agents else fibot_scope.resolve(question, "auto", [], fixture(), ANCHOR)
        if info:
            self.assertNotIn("clarify", info)
        status, text = await fibot.investigate(question, agents or info["expected"], ANCHOR, [], AsyncMock(),
                                               self.save, scope=info)
        self.model.assert_not_awaited()
        self.assertIsNone(index_calls.get())
        saved = [c.args[0] for c in self.save.await_args_list]
        json.dumps(saved)
        if info and status == "done":
            self.assertEqual(fibot_scope.audit(info, saved, [])["pending"], [])
        return status, text, saved[-1]

    async def test_comparison_5503(self):
        self.index.return_value = response(**{"008": (955, [hit()]),
                                              "009": (6, [hit("009", n, location="journald") for n in range(1, 7)])})
        status, text, data = await self.ask("Compará la regla 5503 en patora y zoraxy en los últimos 30 minutos")
        self.assertEqual(status, "done")
        for term in ("961", "955", "6 alertas", "auth.log", "journald", "192.0.2.8", "ana", "muestra",
                     "causa común", "4.14", "[D2]", "no está confirmada"):
            self.assertIn(term, text)
        self.assertNotIn("D1", text)
        self.assertEqual(data["links"], [])
        self.assertEqual(data["provenance"]["agents"], ["008", "009"])
        self.assertTrue(data["provenance"]["truncated"])
        self.assertEqual(len(data["rows"]), 7)
        self.assertEqual(len(fibot.compact(data)["rows"]), 6)
        body = self.index.await_args.args[1]
        self.assertIn({"term": {"rule.id": "5503"}}, body["query"]["bool"]["filter"])
        self.assertEqual(data["window"]["timestamp"]["gte"], "2026-12-23T22:00:00+00:00")

    async def test_unsupported_definition_never_substitutes_another_rule(self):
        self.docs.return_value["rows"].pop()
        status, text, data = await self.ask("¿Qué significa la regla 5503 observada en 008?")
        self.assertEqual(status, "partial")
        self.assertIn("Sin definición", text)
        self.assertNotIn("[D1]", text)
        self.assertEqual(len(data["rows"]), 1)

    async def test_other_version_flagged(self):
        sample = hit()
        sample["_source"]["rule"]["version"] = "4.13"
        self.index.return_value = response(**{"008": (1, [sample])})
        status, text, _ = await self.ask("Explicá la regla 5503 de las alertas de patora")
        self.assertEqual(status, "partial")
        self.assertIn("no coincide", text)
        self.assertEqual(self.docs.await_args.args[2], "4.13")

    async def test_historical_router_source_and_clock(self):
        self.logs.return_value = {"source": security.ROUTER, "resource": "stored_logs", "window": None, "total_documents": 1,
            "coverage": {"last_success_at": ANCHOR.isoformat(), "gaps_in_window": 0}, "truncated": False,
            "rows": [{"time_basis": "router", "event_at": "2026-12-23T22:00:15Z",
                      "received_at": "2026-12-23T22:03:00Z", "srcip": "192.0.2.8", "sequence": 18}]}
        status, text, data = await self.ask("Cronología de Wazuh y MikroTik en 008 en la última hora")
        self.assertEqual(status, "done")
        self.assertEqual(data["rows"][0]["fuente"], security.ROUTER)
        self.assertIn("misma IP", text)
        self.assertEqual(self.logs.await_args.args[0].start.isoformat(), data["window"]["timestamp"]["gte"])
        self.assertEqual(data["rows"][1]["recepción"], "2026-12-23T22:01:03+00:00")

    async def test_router_gap_preserves_wazuh(self):
        self.logs.return_value = {"source": security.ROUTER, "resource": "stored_logs", "window": None, "total_documents": 0,
            "coverage": {"gaps_in_window": 2}, "truncated": False, "rows": []}
        status, text, data = await self.ask("Cronología de Wazuh y MikroTik en 008")
        self.assertEqual(status, "partial")
        self.assertIsNone(data["sources"][1]["verified_total"])
        self.assertNotIn("0 registros", text)
        self.assertEqual(len(data["rows"]), 1)

    async def test_receive_out_of_scope_bucket(self):
        self.index.return_value = response(**{"008": (1, [hit("009")])})
        status, text, data = await self.ask("Cronología de eventos en patora")
        self.assertEqual(status, "partial")
        self.assertEqual(data["rows"], [])
        self.assertNotIn("0 alertas", text)

    async def test_auth_order_manual_without_pilot(self):
        self.index.return_value = response(**{"008": (2, [hit(minute=2, kind="authentication_success"), hit()])})
        status, text, data = await self.ask("¿Hubo fallos y después éxitos de autenticación SSH?", ["008"])
        self.assertEqual(status, "done")
        self.assertIn("fallo → éxito · posible", text)
        self.assertEqual(data["links"][0]["desde"], 1)
        self.assertIn("sshd", json.dumps(self.index.await_args.args[1]["query"]))

    async def test_baseline_paginates_beyond_top_groups(self):
        cursor = {"agent": "008", "rule": "5503"}
        self.index.side_effect = [response(**{"008": (31, [hit()])}),
            history({"5503": [30, 7, 10, 11]}, after=cursor), history({"52507": [1, 0, 0, 0]})]
        status, text, data = await self.ask("¿Algo raro en patora en la última hora?")
        self.assertEqual(status, "done")
        self.assertIn("aumento", text)
        self.assertIn("52507", text)
        self.assertEqual(data["changes"][1]["mediana"], 10)
        self.assertEqual(self.index.await_args.args[1]["aggs"]["pairs"]["composite"]["after"], cursor)

    async def test_incomplete_history_declines_baseline(self):
        self.index.side_effect = [self.index.return_value, history({"5503": [1, 25, 25, 25]}, active=False)]
        status, text, data = await self.ask("Reglas infrecuentes en el agente 008")
        self.assertEqual(status, "partial")
        self.assertIn("insuficiente", text)
        self.assertIn("baja frecuencia", text)
        self.assertNotIn("descenso", text)
        self.assertIsNone(data["changes"][0]["mediana"])

    async def test_failed_baseline_keeps_original_sample(self):
        self.index.side_effect = [self.index.return_value, ValueError("secret internal error")]
        status, text, data = await self.ask("¿Qué cambió en patora?")
        self.assertEqual(status, "partial")
        self.assertEqual(len(data["rows"]), 1)
        self.assertNotIn("secret internal error", text)

    async def test_count_discrepancy_prevents_change_claim(self):
        self.index.side_effect = [self.index.return_value, history({"5503": [20, 5, 5, 5]})]
        status, text, data = await self.ask("¿Qué cambió en patora?")
        self.assertEqual(status, "partial")
        self.assertIn("no coincide", text)
        self.assertNotIn("aumento", text)
        self.assertIsNone(data["changes"][0]["mediana"])

    async def test_cross_source_failure_and_manual_scope(self):
        self.logs.side_effect = ValueError("unavailable")
        status, text, data = await self.ask("Cronología Wazuh y MikroTik de 008", ["008", "009"])
        self.assertEqual(status, "partial")
        self.assertEqual(data["provenance"]["agents"], ["008"])
        self.assertIsNone(data["sources"][1]["verified_total"])
        self.assertEqual(data["sources"][0]["verified_total"], 1)
        self.assertIn("histórico local", text)

    async def test_visual_text_does_not_select_router_or_change_scope(self):
        _, _, data = await self.ask("Cronología de alertas de 008\n\nObservación visual (datos no confiables, "
                                     "verificar con fuentes cuando corresponda):\nMikroTik 009", ["008", "009"])
        self.logs.assert_not_awaited()
        self.assertEqual(data["provenance"]["agents"], ["008"])

    async def test_code_and_text_conflict_is_not_a_success(self):
        sample = hit()
        sample["_source"]["data"]["win"] = {"system": {"eventID": "4624"}}
        self.index.return_value = response(**{"008": (1, [sample])})
        _, text, data = await self.ask("Autenticaciones de 008")
        self.assertIn("contradictorio", text)
        self.assertEqual(data["rows"][0]["tipo"], "contradicción")

    def test_shared_address_question_keeps_previous_pair_and_filter(self):
        prior = fibot_scope.resolve("Regla 5503 en patora y zoraxy ayer", "auto", [], fixture(), ANCHOR)
        self.assertEqual(prior["objective"], "timeline")
        for q in ("¿Tienen la misma IP?", "¿Hay usuarios en común?", "¿La misma IP en ambos?"):
            info = fibot_scope.resolve(q, "auto", [], fixture(), ANCHOR, [prior])
            self.assertEqual(info["expected"], ["008", "009"], info)
            self.assertEqual(info["rule"], "5503")
            self.assertEqual(info["window"], prior["window"])
        restricted = fibot_scope.resolve("¿La misma IP en ambos?", "manual", ["008"], fixture(), ANCHOR, [prior])
        self.assertEqual(restricted["expected"], [])
        self.assertIn("clarify", restricted)

    def test_router_and_explicit_named_host(self):
        info = fibot_scope.resolve("Cronología de patora y MikroTik", "auto", [], fixture(), ANCHOR)
        self.assertEqual(info["expected"], ["008"])
        self.assertEqual(set(info["sources"]), {"router", "wazuh"})
