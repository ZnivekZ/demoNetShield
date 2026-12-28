"""Offline, fixed-window checks for planning, independent reads and checkpoint validation."""
import asyncio
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import json
from unittest import IsolatedAsyncioTestCase, TestCase
from unittest.mock import AsyncMock, patch

from evaluation.fibot_replay import ANCHOR, SETTINGS
from services import fibot, fibot_planner as planner, fibot_scope
from test_fibot_scope import fixture

QUESTION = "Investigá qué pasó con las alertas de Wazuh y los logs de MikroTik en los últimos 30 minutos"


def index_result(index, body):
    group = body["aggs"]["groups"]["terms"]["field"]
    agent = body["query"]["bool"]["filter"][0]["terms"]["agent.id"][0]
    values = {"agent.id": [(agent, 12)], "rule.id": [("5503", 10), ("533", 2)],
              "data.srcip": [("192.0.2.8", 8), ("192.0.2.9", 4)], "data.http_status": [("404", 12)]}
    return {"hits": {"hits": [], "total": {"value": 12, "relation": "eq"}}, "aggregations": {
        "groups": {"buckets": [{"key": k, "doc_count": v} for k, v in values[group]]},
        "agent_counts": {"buckets": [{"key": agent, "doc_count": 12}]}}}


def router_result(q, anchor):
    return {"source": "MikroTik · histórico local", "resource": "stored_logs",
            "window": {"event_at": {"gte": q.start.isoformat(), "lt": q.end.isoformat()}},
            "coverage": {"collector_enabled": True, "last_success_at": anchor.isoformat(),
                         "gaps_in_window": 0, "within_retention": True}, "truncated": False,
            "total_documents": 1, "rows": [{"srcip": "192.0.2.8"}]}


class Plan(TestCase):
    def test_scope_and_independent_filters(self):
        q = "Investigá los accesos HTTP 404, las alertas y MikroTik en 008 ayer"
        info = fibot_scope.resolve(q, "manual", ["008", "009"], fixture(), ANCHOR)
        p = planner.prepare(q, info["expected"], ANCHOR, info)
        self.assertEqual(p["agents"], ["008"])
        self.assertEqual(p["goals"], ["agents", "web", "router"])
        self.assertEqual(planner.operation(p, "web", ANCHOR, "timestamp")[1]["status"], "404")
        self.assertNotIn("status", planner.operation(p, "agents", ANCHOR, "timestamp")[1])
        self.assertEqual(planner.operation(p, "router", ANCHOR, "timestamp")[1]["start"], "2026-12-22T03:00:00Z")
        with self.assertRaises(KeyError):
            planner.operation(p, "preparar_lista", ANCHOR, "timestamp")

    def test_specialized_questions_stay_outside_plan(self):
        for q in ("Investigá el último log del router", "Investigá una caída de internet", "Qué significa la regla 5503",
                  "Investigá autenticación de 008", "¿Qué significa DNS?"):
            self.assertIsNone(planner.prepare(q, ["008"], ANCHOR, None), q)

    def test_previous_plan_requires_scope_version_and_duration(self):
        plan = planner.prepare(QUESTION, ["008"], ANCHOR, None)
        for changed in ({"agents": ["009"]}, {"ip": "192.0.2.8"}, {"rule": "1"}, {"version": 0}, {"goals": ["web"]}):
            self.assertFalse(planner.compatible(plan, {**plan, **changed}))
        self.assertFalse(planner.compatible(plan, planner.prepare(QUESTION.replace("30", "10"), ["008"], ANCHOR, None)))


class Investigation(IsolatedAsyncioTestCase):
    def setUp(self):
        self.enterContext(patch.object(fibot, "get_settings", return_value=SETTINGS))
        self.llm = self.enterContext(patch.object(fibot, "ask_groq", new_callable=AsyncMock))
        self.index = self.enterContext(patch.object(fibot, "index_search", new_callable=AsyncMock, side_effect=index_result))
        self.logs = self.enterContext(patch.object(fibot, "read_stored_mikrotik_logs", new_callable=AsyncMock, side_effect=router_result))
        self.steps, self.results = [], []

    async def step(self, label, data):
        if label == "Plan de investigación":
            self.steps.append(deepcopy(data))

    async def save(self, item):
        self.results.append(deepcopy(item))

    async def ask(self, prompt=QUESTION, context=None):
        result = await fibot.investigate(prompt, ["008"], ANCHOR, [], self.step, self.save, research=context)
        self.llm.assert_not_awaited()
        json.dumps(self.steps)
        return result

    async def test_parallel_sources_and_serial_index(self):
        entered, other = asyncio.Event(), asyncio.Event()
        running = 0

        async def index(*args):
            nonlocal running
            running += 1
            self.assertEqual(running, 1)
            entered.set()
            await asyncio.wait_for(other.wait(), 1)
            running -= 1
            return index_result(*args)

        async def logs(*args):
            other.set()
            await asyncio.wait_for(entered.wait(), 1)
            return router_result(*args)

        self.index.side_effect = index
        self.logs.side_effect = logs
        status, answer = await self.ask()
        self.assertEqual(status, "done", answer)
        self.assertIn("12 alertas", answer)
        self.assertIn("orígenes comunes", answer)
        self.assertIn("sin confirmar", answer)
        self.assertEqual(set(self.steps[-1]["tasks"]), {"agents", "router", "rules", "origins"})
        self.assertEqual(len(self.results), 4)
        self.assertEqual(self.steps[-1]["pending"], [])

    async def test_no_findings_stop_early(self):
        self.index.side_effect = None
        self.index.return_value = {"hits": {"hits": [], "total": 0}, "aggregations": {"groups": {"buckets": []}}}
        status, answer = await self.ask("Dame un panorama de las alertas")
        self.assertEqual(status, "done")
        self.assertIn("sin coincidencias", answer)
        self.assertEqual(self.index.await_count, 1)

    async def test_failure_is_not_a_zero_and_sources_survive(self):
        self.logs.side_effect = ValueError("private failure details")
        status, answer = await self.ask()
        self.assertEqual(status, "partial")
        self.assertNotIn("private", answer)
        self.assertIn("12 alertas", answer)
        self.assertEqual(len(self.steps[-1]["pending"]), 1)
        self.assertEqual(len(self.results), 3)

    async def test_coverage_gap_requires_refresh(self):
        def gap(*args):
            data = router_result(*args)
            data["coverage"]["gaps_in_window"] = 1
            return data
        self.logs.side_effect = gap
        status, text = await self.ask()
        self.assertEqual(status, "partial")
        self.assertIn("cobertura", text)
        self.assertNotIn("orígenes comunes", text)

    async def test_reuse_requires_matching_valid_evidence(self):
        await self.ask()
        plan = self.steps[-1]["spec"]
        fresh = next(r for r in self.results if r["operation"] == "agents")
        args = planner.operation(plan, "agents", ANCHOR, "timestamp")
        def valid(item):
            return planner.usable(plan, "agents", item, *args, "timestamp", datetime.now(timezone.utc))
        self.assertTrue(valid(fresh))
        for change in ({"agents": ["009"]}, {"queried_at": "bad"}, {"status": "partial"},
                       {"queried_at": (datetime.now(timezone.utc)-timedelta(hours=1)).isoformat()}, {"filters": {}}):
            altered = deepcopy(fresh)
            altered["provenance"].update(change)
            self.assertFalse(valid(altered))
        self.assertFalse(valid({**fresh, "window": {}}))

    async def test_timeout_does_not_cancel_independent_results(self):
        async def slow(*args):
            await asyncio.sleep(5)
        self.logs.side_effect = slow
        with patch.object(planner, "READ_SECONDS", .05):
            status, answer = await self.ask()
        self.assertEqual(status, "partial")
        self.assertIn("agotado", answer)
        self.assertEqual(len(self.results), 3)

    async def test_cancel_drains_workers_and_preserves_completed_evidence(self):
        saved, stopped = asyncio.Event(), asyncio.Event()
        async def slow(*args):
            try:
                await asyncio.sleep(5)
            finally:
                stopped.set()
        async def save(item):
            self.results.append(item)
            saved.set()
        self.logs.side_effect, self.save = slow, save
        task = asyncio.create_task(self.ask())
        await asyncio.wait_for(saved.wait(), 1)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        self.assertTrue(stopped.is_set())
        self.assertEqual(self.results[0]["operation"], "agents")

    async def test_novel_wording_can_use_validated_model_proposal(self):
        from test_fibot import call
        calls = [call({"source": "alerts", "group": k})[0]["tool_calls"][0] for k in ("agent", "rule")]
        self.llm.return_value = ({"role": "assistant", "tool_calls": calls}, {"tokens": 240})
        state, answer = await fibot.investigate("¿En qué equipos y reglas se reparte el ruido de Wazuh?",
                                                 ["008"], ANCHOR, [], self.step, self.save)
        self.assertEqual(state, "done", answer)
        self.assertEqual(self.steps[-1]["spec"]["proposal"], ["agents", "rules"])
        self.assertIn("5503", answer)
        self.assertEqual(self.index.await_count, 2)
        self.llm.assert_awaited_once()

    def test_proposal_cannot_add_unrequested_filter_or_source(self):
        from test_fibot import call
        a = call({"source": "alerts", "group": "agent"})[0]["tool_calls"][0]
        for b in (call({"source": "alerts", "group": "rule", "rule": "5503"}),
                  call({"source": "alerts", "group": "rule", "period": "7d"}),
                  call({"source": "archives", "group": "ip"}), call({}, "preparar_lista")):
            self.assertIsNone(planner.proposed_plan("Distribución de las alertas", ["008"], ANCHOR, None,
                               [a, b[0]["tool_calls"][0]], fibot.functions(), "timestamp"))

    async def test_reviewed_path_adds_an_origin_check_without_replaying_previous_values(self):
        prior = AsyncMock(return_value={"procedure": ["rules", "origins", "not_a_tool"], "reviewed": 3})
        status, answer = await self.ask("Investigá las alertas de 008", context=prior)
        self.assertEqual(status, "done")
        self.assertEqual(self.index.await_count, 3)
        self.assertEqual(set(self.steps[-1]["tasks"]), {"agents", "rules", "origins"})
        self.assertIn("reevaluado", answer)

    async def test_three_sources_and_six_operations_keep_separate_counts(self):
        state, answer = await self.ask("Investigá las alertas de 008 con accesos HTTP 404 y MikroTik")
        self.assertEqual(state, "done")
        self.assertEqual(len(self.steps[-1]["tasks"]), 6)
        self.assertEqual(self.index.await_count, 5)
        self.assertIn("12 alertas", answer)
        self.assertIn("12 accesos", answer)
        self.assertNotIn("24 alertas", answer)
        for _, body in [c.args for c in self.index.await_args_list]:
            self.assertEqual(body["query"]["bool"]["filter"][0]["terms"]["agent.id"], ["008"])

    async def test_manual_limit_and_target_never_expand(self):
        status, text = await self.ask("Investigá las alertas de 009")
        self.assertEqual(status, "done")
        self.assertIn("fuera del alcance", text)
        self.index.assert_not_awaited()
        await fibot.investigate("Investigá las alertas de 008", ["008", "009"], ANCHOR, [], self.step, self.save)
        self.assertEqual(self.steps[-1]["spec"]["agents"], ["008"])
        self.assertTrue(all(r["provenance"]["agents"] == ["008"] for r in self.results))

    async def test_expired_checkpoint_refreshes_only_that_operation(self):
        await self.ask()
        old = self.results
        expired = next(item for item in old if item["operation"] == "rules")
        expired["provenance"]["queried_at"] = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
        self.results = []
        self.index.reset_mock()
        self.logs.reset_mock()
        status, text = await self.ask(context=AsyncMock(return_value={"saved": old, "resume_of": 11}))
        self.assertEqual(status, "done", text)
        self.index.assert_awaited_once()
        self.logs.assert_not_awaited()
        self.assertTrue(self.steps[-1]["tasks"]["rules"]["refreshed"])
        self.assertEqual(sum(t["reused"] for t in self.steps[-1]["tasks"].values()), 3)
        self.assertEqual(next(i for i in self.results if i["operation"] == "agents")["provenance"]["query_origin"], 11)
        self.assertIn("actualizaron", text)

    async def test_mismatched_agent_never_saved_as_verified(self):
        def invalid(*args):
            result = index_result(*args)
            result["aggregations"]["groups"]["buckets"][0]["key"] = "009"
            return result
        self.index.side_effect = invalid
        state, answer = await self.ask("Investigá la actividad del agente 008")
        self.assertEqual(state, "partial")
        self.assertIn("fuera del alcance", answer)
        self.assertEqual(self.results, [])

    async def test_rule_533_not_interpreted_as_http(self):
        p = planner.prepare("Investigá la regla 533 en 008", ["008"], ANCHOR, None)
        self.assertEqual(p["goals"], ["agents"])
        self.assertIsNone(p["status"])

    async def test_conflicting_totals_stay_pending(self):
        def inconsistent(index, body):
            data = index_result(index, body)
            if body["aggs"]["groups"]["terms"]["field"] == "rule.id":
                data["hits"]["total"]["value"] = 15
            return data
        self.index.side_effect = inconsistent
        state, text = await self.ask("Investigá las alertas en 008")
        self.assertEqual(state, "partial")
        self.assertIn("total cambió", text)
        self.assertNotIn("5503", text)
