"""Reproducible phase 2 acceptance cases, with no live traffic."""
import json
import os
from datetime import timedelta
from types import SimpleNamespace
from unittest import IsolatedAsyncioTestCase, TestCase
from unittest.mock import AsyncMock, patch

import httpx

os.environ.setdefault("JWT_SECRET_KEY", "offline-fibot-precision-32-chars-test")
from evaluation.fibot_replay import ANCHOR, SETTINGS
from services import fibot, fibot_evidence
from services.fibot_queries import Search, agent_counts, compile_search, result
from test_fibot import answer, call, search_response


class Provenance(TestCase):
    def test_unavailable_breakdown_does_not_imply_zero(self):
        raw = search_response(total=9031)
        agents = ["004", "007", "008", "009"]
        self.assertEqual(agent_counts(raw, agents), dict.fromkeys(agents))
        counts = {"004": 5, "007": 12, "008": 8990, "009": 24}
        raw["aggregations"] = {"agent_counts": {"buckets": [
            {"key": k, "doc_count": v} for k, v in counts.items()]}}
        self.assertEqual(agent_counts(raw, agents), counts)
        self.assertEqual(agent_counts(search_response(total=0), agents), dict.fromkeys(agents, 0))
        raw["hits"]["total"]["relation"] = "gte"
        with self.assertRaises(ValueError):
            result(Search(source="alerts"), raw)

    def test_group_evidence_requires_matching_agent(self):
        query = Search(source="alerts", group="agent")
        _, body = compile_search(query, ["008", "009"], ANCHOR)
        self.assertEqual(body["aggs"]["groups"]["aggs"]["sample"]["top_hits"]["size"], 1)
        raw = search_response(total=1, buckets=[{"key": "009", "doc_count": 1, "sample":
            {"hits": {"hits": [{"_source": {"agent": {"id": "008"}, "location": "/var/log/auth.log"}}]}}}])
        self.assertFalse(result(query, raw)["agent_samples"])

    def test_only_compatible_intervals_are_compared(self):
        def example(days, total, agents):
            start = ANCHOR - timedelta(days=days)
            window = {"timestamp": {"gte": start.isoformat(), "lt": (start + timedelta(hours=1)).isoformat()}}
            return fibot_evidence.describe({"source": "alerts", "total_documents": total, "window": window},
                                           "consultar_wazuh", {"source": "alerts"}, agents, 1)
        a, b = example(2, 8, ["008"]), example(1, 10, ["008"])
        self.assertIn("+2", fibot_evidence.calculated([a, b]))
        self.assertNotIn("Diferencia", fibot_evidence.calculated([a, example(1, 10, ["009"])]))

    def test_unverified_commands_and_cause(self):
        self.assertIn("verificar", fibot_evidence.verify("Revisá el servicio.\n```sh\nsystemctl status ejemplo\n```", []))
        self.assertIn("confirmar", fibot_evidence.verify("El evento provocó la caída.",
                            [{"source": "alerts", "total_documents": 2}]))
        self.assertIsNone(fibot_evidence.verify("El servidor está activo.", []))

    def test_tool_families_keep_fallback(self):
        def offered(prompt):
            request, _, _ = fibot.first_request(prompt, ["004"], ANCHOR, [])
            return {t["function"]["name"] for t in request["tools"]}
        self.assertNotIn("consultar_mikrotik", offered("reglas Wazuh"))
        self.assertIn("consultar_mikrotik", offered("Wazuh y MikroTik"))
        self.assertIn("consultar_wazuh", offered("Wazuh y MikroTik"))
        self.assertGreater(len(offered("¿Qué onda?")), len(offered("reglas Wazuh")))


class Precision(IsolatedAsyncioTestCase):
    def setUp(self):
        self.settings = SimpleNamespace(**vars(SETTINGS))
        self.enterContext(patch.object(fibot, "get_settings", return_value=self.settings))
        self.enterContext(patch.object(fibot.fibot_cloudflare, "configured", return_value=False))
        self.model = self.enterContext(patch.object(fibot, "ask_groq", new_callable=AsyncMock))
        self.index = self.enterContext(patch.object(fibot, "index_search", new_callable=AsyncMock))
        self.step, self.save = AsyncMock(), AsyncMock()

    async def ask(self, question="Revisá las alertas de Wazuh", agents=("004",)):
        return await fibot.investigate(question, list(agents), ANCHOR, [], self.step, self.save)

    async def test_total_is_not_the_sample_size(self):
        self.index.return_value = search_response([{"agent": {"id": "004"}, "rule": {"id": "533"}}] * 5)
        self.model.side_effect = [call({"source": " ALERTS ", "rule": 533}), answer("Hay 4 alertas.")]
        status, text = await self.ask()
        self.assertEqual(status, "done")
        self.assertIn("5 alertas", text)
        self.assertNotIn("4 alertas", text)
        saved = self.save.await_args.args[0]["provenance"]
        self.assertEqual((saved["total"], saved["retrieved_rows"], saved["model_rows"]), (5, 5, 4))
        self.assertEqual(saved["filters"]["rule"], "533")
        self.assertEqual(saved["seconds"], 86400)

    async def test_crossed_hosts_and_percentages(self):
        buckets = [{"key": agent, "doc_count": n, "sample": {"hits": {"hits": [{"_source": {
            "agent": {"id": agent}, "location": origin}}]}}}
            for agent, n, origin in [("008", 955, "/var/log/auth.log"), ("009", 6, "journald")]]
        self.index.return_value = search_response(total=961, buckets=buckets)
        self.model.side_effect = [call({"source": "alerts", "group": "agent", "rule": "5503"}),
                                  answer("El agente 009 generó 955 alertas en auth.log.")]
        _, text = await self.ask(agents=("008", "009"))
        self.assertIn("Agente 008 · 955 (99.38 %)", text)
        self.assertIn("Agente 009 · 6 (0.62 %)", text)
        self.assertIn("agente 009 · journald", text)
        self.assertIn("949", text)
        self.assertNotIn("009 generó 955", text)

    async def test_rule_table_is_not_limited_to_model_sample(self):
        # Synthetic distribution for 008. Only the total, cardinality and two cited rules are fixed.
        for agent, counts in [("007", {"31302": 12}), ("009", {"5710": 17, "5503": 6, "2502": 1}),
                              ("008", {"5503": 955, **{str(n): 730 for n in range(10, 20)},
                                       "20": 734, "52507": 1})]:
            with self.subTest(agent=agent):
                self.index.return_value = search_response(total=sum(counts.values()), buckets=[
                    {"key": key, "doc_count": count} for key, count in counts.items()])
                self.model.side_effect = [call({"source": "alerts", "group": "rule"}), answer("Solo dos reglas.")]
                _, text = await self.ask(agents=(agent,))
                saved = self.save.await_args.args[0]
                self.assertEqual(saved["total_documents"], {"007": 12, "008": 8990, "009": 24}[agent])
                self.assertEqual(len(saved["rows"]), len(counts))
                self.assertEqual(saved["provenance"]["model_rows"], min(len(counts), 12))
                if agent == "008":
                    self.assertIn("Regla 52507 · 1", text)
                    self.assertEqual(self.index.await_args.args[1]["aggs"]["groups"]["terms"]["size"], 50)

    async def test_bad_dates_allow_one_repair(self):
        self.model.side_effect = [call({"source": "alerts", "start": "2026-12-23T00:00:00"}),
                                  call({"source": "alerts", "period": "ayer"}), answer("Sin resultados.")]
        self.index.return_value = search_response()
        state, _ = await self.ask()
        self.assertEqual(state, "done")
        self.index.assert_awaited_once()
        self.assertIn("Parámetros corregidos", [c.args[0] for c in self.step.await_args_list])

    async def test_contradictory_period_never_reaches_index(self):
        bad = call({"source": "alerts", "period": "ayer", "start": (ANCHOR - timedelta(hours=1)).isoformat(),
                    "end": ANCHOR.isoformat()})
        self.model.side_effect = [bad, bad, call({"source": "alerts"})]
        state, _ = await self.ask()
        self.assertEqual(state, "partial")
        self.index.assert_not_awaited()

    async def test_duplicate_after_timeout_does_not_repeat_index_query(self):
        self.index.side_effect = httpx.ReadTimeout("fallo de prueba")
        self.model.side_effect = [call({"source": "alerts"}), call({"source": "ALERTS", "period": "24h"})]
        state, _ = await self.ask()
        self.assertEqual(state, "partial")
        self.index.assert_awaited_once()

    async def test_preserve_data_when_all_providers_fail(self):
        self.index.return_value = search_response(total=5)
        self.model.side_effect = [call({"source": "alerts"}), httpx.ReadTimeout("a"), httpx.ReadTimeout("b")]
        state, text = await self.ask()
        self.assertEqual(state, "partial")
        self.assertIn("5 alertas", text)
        self.index.assert_awaited_once()
        self.save.assert_awaited_once()
        self.assertEqual(self.save.await_args.args[0]["provenance"]["model_rows"], 0)

    async def test_reserve_answer_before_budget_exhaustion(self):
        self.index.return_value = search_response(total=5)
        self.settings.fibot_turn_tokens = 12000
        reply, usage = call({"source": "alerts"})
        self.model.side_effect = [(reply, {**usage, "tokens": 8000}), answer("5 alertas")]
        status, _ = await self.ask()
        self.assertEqual(status, "done")
        final = self.model.await_args.args[0]
        self.assertNotIn("tools", final)
        self.assertEqual(json.loads(final["messages"][-1]["content"])["total_documents"], 5)

    async def test_latest_log_without_agents_explicitly_marks_missing_source(self):
        self.model.return_value = answer("Un enlace cayó.")
        with patch.object(fibot, "read_mikrotik", return_value={
                "rows": [{"message": "link down"}], "total_documents": 1, "resource": "logs",
                "fetched_at": ANCHOR.isoformat(), "truncated": False, "source": "MikroTik"}):
            state, text = await self.ask("Compará el último log de MikroTik con Wazuh", ())
        self.assertEqual(state, "partial")
        self.assertIn("Wazuh sin consultar", text)
        self.index.assert_not_awaited()


class Boundaries(IsolatedAsyncioTestCase):
    async def test_count_requests_without_hitting_real_indexer(self):
        import asyncio
        from services.fibot_metrics import turn_metrics

        steps = []

        async def step(label, data):
            steps.append({"label": label, "data": data})

        transport = httpx.MockTransport(lambda request: httpx.Response(200, json=search_response(total=5)))
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            indexer = SimpleNamespace(is_configured=lambda: True, _get_client=lambda: client,
                                      _get_request_lock=asyncio.Lock)
            with patch("services.fibot_queries.get_indexer_client", return_value=indexer), \
                    patch.object(fibot, "get_settings", return_value=SETTINGS):
                saved = await fibot.execute("consultar_wazuh", {"source": "alerts"}, ["004"], ANCHOR, step, set())
        self.assertEqual(saved["provenance"]["index_requests"], 1)
        self.assertEqual(turn_metrics(ANCHOR.isoformat(), "done", steps)["index_requests"], 1)

    async def test_unavailable_source_never_becomes_zero_in_memory_or_model(self):
        from services.fibot_memory import index_turn
        sources = [{"name": "Histórico", "status": "not_checked", "total_documents": 0},
                   {"name": "Wazuh · alertas", "status": "observed", "total_documents": 914},
                   {"name": "Wazuh · accesos NPM", "status": "observed", "total_documents": 914}]
        saved = fibot_evidence.describe({"source": "Cruce por IP", "resource": "ip_correlation",
                                         "sources": sources, "total_documents": 1828, "rows": []},
                                        "investigar_ip", {}, ["008"], 3)
        turn = SimpleNamespace(id=1, chat_id=1, created=ANCHOR.isoformat(), prompt="¿Y esa IP?",
                               agents=["008"], status="done", results=[saved])
        for data in (fibot.compact(saved), index_turn(turn).facts[0]):
            self.assertNotIn("total_documents", data)
            self.assertIsNone(data["sources"][0]["total_documents"])
            self.assertEqual(data["sources"][1]["total_documents"], 914)
            self.assertEqual(data["sources"][2]["total_documents"], 914)

    async def test_http_transport_failure_does_not_retry_keyword_mapping(self):
        from services.fibot_ip_correlation import IPInvestigation, investigate_ip
        from test_fibot_ip_correlation import IP, history, live, wazuh_raw
        reader = AsyncMock(side_effect=[wazuh_raw("alerts", {}), wazuh_raw("archives", {}),
                                        httpx.ReadTimeout("simulado")])
        data = await investigate_ip(IPInvestigation(ip=IP), ["008"], ANCHOR, settings=SETTINGS,
                                    history_reader=AsyncMock(return_value=history()),
                                    mikrotik_reader=AsyncMock(side_effect=live), wazuh_reader=reader)
        self.assertEqual(reader.await_count, 3)
        self.assertFalse(data["access_summary_complete"])
        self.assertIn("error_parcial", data)
