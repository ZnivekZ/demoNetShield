"""Offline contract, regression and aggregate telemetry tests."""
import json
import os
from copy import deepcopy
from types import SimpleNamespace
from unittest import IsolatedAsyncioTestCase, TestCase

os.environ.setdefault("JWT_SECRET_KEY", "offline-harness-test-key-for-fibot-32")

from evaluation.evaluate_fibot import CASES, Case, compare, evaluate, reviewed_case, run
from services import fibot_catalog, fibot_metrics


class CatalogTests(TestCase):
    def test_provider_schema_and_capabilities_share_the_same_tools(self):
        for browser in (False, True):
            specs = fibot_catalog.capabilities(browser)["tools"]
            offered = {item["function"]["name"]: item["function"] for item in fibot_catalog.functions(browser)}
            self.assertEqual(len(specs), 12)
            self.assertEqual(set(offered), {item["name"] for item in specs if item["enabled"]})
            self.assertEqual("buscar_aviso" in offered, browser)
            for item in specs:
                self.assertTrue(item["sources"] and item["requirements"] and item["limits"])
                self.assertFalse(item["parameters"]["additionalProperties"])
                if item["enabled"]:
                    self.assertEqual(item["parameters"], offered[item["name"]]["parameters"])


class RegressionTests(IsolatedAsyncioTestCase):
    async def test_offline_reference(self):
        cases = [Case.model_validate(row) for row in json.loads(CASES.read_text())]
        report = await run(cases)
        self.assertFalse([r for r in report["cases"] if r["unexpected"]])
        self.assertEqual({r["id"] for r in report["cases"] if not r["passed"]},
                         set())
        self.assertEqual(report["metrics"]["number"], {"correct": 10, "evaluated": 10})
        self.assertEqual(sum(r["simulated_model"] for r in report["cases"]), 5)
        self.assertNotIn("MARCADOR_NO_CONFIABLE", json.dumps(report))

    async def test_review_gate_and_replay_ignore_observed_answer(self):
        row = json.loads(CASES.read_text())[0]
        row["id"] = "feedback-8"
        export = {"id": row["id"], "review_status": "pendiente", "review_required": False,
                  "regression": row, "observed_answer": "999 alertas"}
        with self.assertRaises(ValueError):
            reviewed_case(export)
        export.update(review_status="revisado", review_required=True)
        with self.assertRaises(ValueError):
            reviewed_case(export)
        export.update(review_required=False)
        self.assertTrue((await evaluate(reviewed_case(export)))["passed"])
        row["expected"]["total"] = 999
        self.assertEqual((await evaluate(reviewed_case(export)))["failures"], ["number"])
        row["expected"] = None
        with self.assertRaises(ValueError):
            reviewed_case(export)

    async def test_compare_rejects_different_questions_and_detects_new_failure(self):
        case = Case.model_validate(json.loads(CASES.read_text())[0])
        report = await run([case])
        newer = deepcopy(report)
        newer["cases"][0]["failures"].append("scope")
        self.assertEqual(compare(newer, report)["regressions"], [case.id])
        self.assertEqual(compare(report, newer)["improvements"], [case.id])
        case.question = case.question.replace("hubo", "hay")
        with self.assertRaises(ValueError):
            compare(await run([case]), report)
        with self.assertRaises(ValueError):
            await run([case, case])


class MetricsTests(TestCase):
    def test_legacy_usage_missing_tokens_and_provider_failure(self):
        start = "2026-12-23T19:00:00-03:00"
        row = fibot_metrics.turn_metrics(start, "partial", [
            {"label": "Error de groq", "data": {"error": "privado"}},
            {"label": "Respuesta de Cloudflare", "data": {"message": "privado", "ms": 120, "provider": "cloudflare"}},
            {"label": "Fin del turno", "at": "2026-12-23T22:00:01+00:00", "data": {}},
        ])
        review = SimpleNamespace(rating="down", reason="falto_informacion", review_status="pendiente")
        report = fibot_metrics.report([row], [review])
        self.assertEqual(report["provider_errors"], {"groq": 1})
        self.assertEqual(report["p95_ms"], 1000)
        self.assertEqual(report["missing_usage"], 1)
        self.assertEqual(report["pending_reviews"], 1)
        self.assertIsNone(report["tokens_per_turn"])
        self.assertIn("sin versión", report["versions"])
        self.assertNotIn("privado", json.dumps(report))

    def test_empty_or_cancelled_turn_without_end(self):
        self.assertIsNone(fibot_metrics.report([], [])["p95_ms"])
        row = fibot_metrics.turn_metrics("invalid", "cancelled", [
            {"label": "Envío a Groq", "data": {"model": "test", "messages": []}},
        ])
        self.assertIsNone(fibot_metrics.report([row], [])["tokens_per_turn"])
        self.assertIsNone(row["elapsed_ms"])
