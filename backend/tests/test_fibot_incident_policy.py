"""Offline evaluation of incident routing, anchored windows and causal-answer guard."""

import json
import unittest
from copy import deepcopy
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from services import fibot
from services.fibot_incident_policy import (
    has_unqualified_cause, incident_answer_issue, incident_coverage_suffix,
    is_outage_investigation, relative_window_arguments,
)
from services.fibot_mikrotik_incident import MikroTikIncidentInvestigation, incident_bounds


CASES = json.loads((Path(__file__).resolve().parents[1] / "evaluation/mikrotik_incident_cases.json")
                   .read_text(encoding="utf-8"))
ANCHOR = datetime.fromisoformat(CASES["anchor"])
RESPONSE_CASES = json.loads((Path(__file__).resolve().parents[1] /
                             "evaluation/mikrotik_response_cases.json").read_text(encoding="utf-8"))


def fixture_result():
    return {"source": "Investigación temporal MikroTik", "resource": "mikrotik_incident",
            "group": "documents", "window": {"event_at": {"gte": "2026-12-10T14:50:00Z",
                                                         "lt": "2026-12-10T15:00:00Z"}},
            "signals": [{"fuente": "MikroTik · logs locales", "momento": "2026-12-10T14:54:00Z",
                         "señal": "enlace_caido", "sequence": 3, "message": "ether1 link down"}],
            "sources": [{"name": "MikroTik · logs locales", "status": "partial", "total_documents": 1,
                         "shown": 1, "note": "Hay un hueco de recolección.", "coverage": {"gaps_in_window": 1}},
                        {"name": "Wazuh · alertas MikroTik", "status": "not_checked",
                         "total_documents": None, "shown": 0, "note": "Sin agentes.", "coverage": {}}],
            "rows": [{"fuente": "MikroTik · logs locales", "momento": "2026-12-10T14:54:00Z",
                      "tipo_hora": "router", "datos": {"sequence": 3, "message": "ether1 link down"}}],
            "total_documents": 1, "truncated": False}


def response_fixture(scenario):
    data = deepcopy(fixture_result())
    if scenario == "gap":
        data["signals"] = []
        data["rows"] = []
        data["total_documents"] = 0
        data["sources"][0]["total_documents"] = 0
        data["sources"][0]["shown"] = 0
    elif scenario == "recovery":
        name = "MikroTik · muestras DHCP cliente"
        data["signals"] = [
            {"fuente": name, "momento": "2026-12-10T14:55:00Z", "señal": "dhcp_dejo_de_estar_bound",
             "desde": "2026-12-10T14:54:00Z", "hasta": "2026-12-10T14:55:00Z",
             "cobertura_incompleta": False},
            {"fuente": name, "momento": "2026-12-10T14:58:00Z", "señal": "dhcp_bound_recuperado",
             "desde": "2026-12-10T14:57:00Z", "hasta": "2026-12-10T14:58:00Z",
             "cobertura_incompleta": False},
        ]
        data["sources"].insert(1, {"name": name, "status": "observed", "total_documents": 4,
                                   "shown": 4, "note": "Muestras de DHCP cliente.",
                                   "coverage": {"first_sample_at": "2026-12-10T14:54:00Z",
                                                "last_sample_at": "2026-12-10T14:58:00Z"}})
        data["rows"].extend({"fuente": name, "momento": signal["hasta"], "tipo_hora": "cambio entre muestras",
                             "datos": {"señal": signal["señal"], "desde": signal["desde"], "hasta": signal["hasta"]}}
                            for signal in data["signals"])
        data["total_documents"] += 4
    elif scenario == "dns_configuration":
        data["signals"] = []
        data["sources"].insert(1, {"name": "MikroTik · DNS actual", "status": "observed",
                                   "total_documents": 1, "shown": 1,
                                   "note": "Configuración; no prueba resolución.", "coverage": {}})
        data["rows"].append({"fuente": "MikroTik · DNS actual", "momento": "2026-12-10T15:00:00Z",
                             "tipo_hora": "consulta actual", "datos": {"servers": "9.9.9.9"}})
        data["total_documents"] += 1
    else:
        raise ValueError("Escenario de evaluación desconocido")
    return data


class RoutingCases(unittest.TestCase):
    def test_question_catalog_selects_only_actual_incidents(self):
        for case in CASES["cases"]:
            with self.subTest(case=case["id"]):
                self.assertEqual(is_outage_investigation(case["prompt"]), case["forced"])
                request, _, _ = fibot.first_request(case["prompt"], [], ANCHOR, [])
                self.assertEqual(request["tool_choice"], "required" if case["forced"] else "auto")
                if case["forced"]:
                    self.assertEqual([tool["function"]["name"] for tool in request["tools"]],
                                     ["investigar_incidente_mikrotik"])
                else:
                    self.assertGreater(len(request["tools"]), 1)
                args = relative_window_arguments(case["prompt"], ANCHOR)
                self.assertEqual(args, case["relative_args"])
                if case.get("expected_window"):
                    window = incident_bounds(MikroTikIncidentInvestigation(**args), ANCHOR)
                    self.assertEqual([point.isoformat() for point in window], case["expected_window"])

    def test_strong_causal_phrases_are_distinguished_from_uncertainty(self):
        for answer in ("El corte se debió a una falla eléctrica.",
                       "El corte se debió al DHCP.",
                       "Fue por un error del proveedor.",
                       "Se cortó Internet porque se apagó el router.",
                       "La caída se produjo por un cambio de ruta.",
                       "No hay alertas; el corte se debió a un problema de energía."):
            with self.subTest(answer=answer):
                self.assertTrue(has_unqualified_cause(answer))
        for answer in ("No sabemos si se debió a una falla eléctrica.",
                       "Probablemente fue por un problema de energía, pero falta verificarlo.",
                       "Hubo un link down; la causa del corte sigue sin confirmar."):
            with self.subTest(answer=answer):
                self.assertFalse(has_unqualified_cause(answer))

    def test_cautious_absence_and_unchecked_sources_are_not_rejected(self):
        data = response_fixture("gap")
        for answer in ("No puedo confirmar que no hubo corte.",
                       "No se puede confirmar que el DNS funciona.",
                       "No puedo afirmar que Wazuh no registró alertas.",
                       "Como DHCP está bound ahora, no sabemos si estaba bound durante el corte."):
            with self.subTest(answer=answer):
                self.assertIsNone(incident_answer_issue(answer, data))
        checked = deepcopy(data)
        checked["sources"][-1]["status"] = "no_matches"
        self.assertIsNone(incident_answer_issue("Wazuh no registró alertas en el intervalo.", checked))

    def test_other_unsupported_incident_claims_are_rejected(self):
        data = response_fixture("gap")
        for answer, issue in (("No ocurrió ningún corte.", "ausencia_de_corte_no_demostrada"),
                              ("Internet estuvo funcionando todo el tiempo.", "ausencia_de_corte_no_demostrada"),
                              ("La resolución DNS funciona.", "resolucion_dns_no_comprobada"),
                              ("No hubo alertas en Wazuh.", "wazuh_no_consultado")):
            with self.subTest(answer=answer):
                self.assertEqual(incident_answer_issue(answer, data), issue)

    def test_no_wan_samples_means_unverified_not_unqueried(self):
        data = response_fixture("gap")
        data["sources"].insert(1, {"name": "MikroTik · muestras DHCP cliente", "status": "not_checked"})
        suffix = incident_coverage_suffix(data)
        self.assertIn("MikroTik · muestras DHCP cliente (sin verificar)", suffix)
        self.assertIn("Wazuh · alertas MikroTik (no consultada)", suffix)


class TurnEvaluation(unittest.IsolatedAsyncioTestCase):
    async def run_turn(self, replies, prompt=None, data=None):
        model = AsyncMock(side_effect=replies)
        execute = AsyncMock(return_value=data or fixture_result())
        save = AsyncMock()
        steps = []

        async def step(label, data):
            steps.append((label, data))

        settings = SimpleNamespace(fibot_model="openai/gpt-oss-120b", fibot_browser_search=False,
                                   fibot_turn_tokens=18000, fibot_auto_model=False,
                                   fibot_model_attempts=8, groq_api_key="fake")
        with patch.object(fibot, "get_settings", return_value=settings), \
             patch.object(fibot.fibot_cloudflare, "configured", return_value=False), \
             patch.object(fibot, "ask_groq", model), patch.object(fibot, "execute", execute):
            status, answer = await fibot.investigate(prompt or CASES["cases"][0]["prompt"], [], ANCHOR,
                                                      [], step, save)
        return status, answer, model, execute, save, steps

    async def test_backend_corrects_model_window_and_then_allows_followup(self):
        call = {"role": "assistant", "content": None, "tool_calls": [{"id": "incident", "type": "function",
                "function": {"name": "investigar_incidente_mikrotik", "arguments": '{"period":"24h"}'}}]}
        status, answer, model, execute, save, steps = await self.run_turn([
            (call, {"tokens": 100}),
            ({"role": "assistant", "content": "Se registró un enlace caído; falta confirmar si produjo el corte."},
             {"tokens": 60, "finish_reason": "stop"}),
        ])
        self.assertEqual(status, "done")
        self.assertIn("falta confirmar", answer)
        self.assertEqual(execute.await_args.args[1], {"incident_minutes_ago": 5})
        save.assert_awaited_once()
        self.assertIn("Ventana relativa fijada por el servidor", [label for label, _ in steps])
        self.assertEqual(model.await_args_list[0].args[0]["tool_choice"], "required")
        self.assertEqual(model.await_args_list[1].args[0]["tool_choice"], "auto")

    async def test_recent_window_is_fixed_even_if_model_requests_a_day(self):
        call = {"role": "assistant", "content": None, "tool_calls": [{"id": "incident", "type": "function",
                "function": {"name": "investigar_incidente_mikrotik", "arguments": '{"period":"24h"}'}}]}
        status, _, _, execute, _, _ = await self.run_turn([
            (call, {"tokens": 100}),
            ({"role": "assistant", "content": "Hubo un enlace caído; no consta la causa."},
             {"tokens": 60, "finish_reason": "stop"}),
        ], prompt=CASES["cases"][1]["prompt"])
        self.assertEqual(status, "done")
        self.assertEqual(execute.await_args.args[1],
                         {"start": "2026-12-10T14:45:00+00:00", "end": "2026-12-10T15:00:00+00:00"})

    async def test_no_tool_call_cannot_become_unverified_answer(self):
        status, answer, _, execute, save, _ = await self.run_turn([
            ({"role": "assistant", "content": "Fue por la energía eléctrica."},
             {"tokens": 50, "finish_reason": "stop"}),
        ])
        self.assertEqual(status, "partial")
        self.assertIn("faltó la consulta temporal", answer)
        execute.assert_not_awaited()
        save.assert_not_awaited()

    async def test_unqualified_cause_is_replaced_with_evidence_bound_summary(self):
        call = {"role": "assistant", "content": None, "tool_calls": [{"id": "incident", "type": "function",
                "function": {"name": "investigar_incidente_mikrotik", "arguments": '{}'}}]}
        status, answer, _, execute, save, steps = await self.run_turn([
            (call, {"tokens": 100}),
            ({"role": "assistant", "content": "El corte se debió a una falla eléctrica."},
             {"tokens": 50, "finish_reason": "stop"}),
        ])
        self.assertEqual(status, "partial")
        self.assertIn("Las evidencias disponibles no confirman", answer)
        self.assertIn("2026-12-10T14:50:00Z", answer)
        self.assertNotIn("falla eléctrica", answer)
        self.assertIn("Wazuh · alertas MikroTik", answer)
        self.assertIn("Atribución causal rechazada", [label for label, _ in steps])
        execute.assert_awaited_once()
        save.assert_awaited_once()

    async def test_complete_response_scenarios(self):
        self.assertEqual(RESPONSE_CASES["anchor"], CASES["anchor"])
        for case in RESPONSE_CASES["cases"]:
            with self.subTest(case=case["id"]):
                call = {"role": "assistant", "content": None, "tool_calls": [{
                    "id": "incident", "type": "function", "function": {
                        "name": "investigar_incidente_mikrotik", "arguments": '{"period":"24h"}'}}]}
                status, answer, model, execute, save, steps = await self.run_turn([
                    (call, {"tokens": 100}),
                    ({"role": "assistant", "content": case["model_answer"]},
                     {"tokens": 80, "finish_reason": "stop"}),
                ], prompt=case["prompt"], data=response_fixture(case["scenario"]))
                self.assertEqual(status, case["expected_status"])
                self.assertEqual(execute.await_args.args[1], {"incident_minutes_ago": 5})
                self.assertEqual(model.await_count, 2)
                save.assert_awaited_once()
                tool_message = next(message for message in model.await_args_list[1].args[0]["messages"]
                                    if message["role"] == "tool")
                sent = json.loads(tool_message["content"])
                self.assertEqual(sent["window"]["event_at"],
                                 {"gte": "2026-12-10T14:50:00Z", "lt": "2026-12-10T15:00:00Z"})
                if case["scenario"] == "recovery":
                    self.assertIn("dhcp_bound_recuperado", [signal["señal"] for signal in sent["signals"]])
                if status == "done":
                    self.assertTrue(answer.startswith(case["model_answer"]))
                    self.assertIn("Cobertura de fuentes:", answer)
                    self.assertIn("Wazuh · alertas MikroTik (no consultada)", answer)
                else:
                    self.assertNotEqual(answer, case["model_answer"])
                    self.assertIn("Las evidencias disponibles no confirman", answer)
                    reasons = [item["motivo"] for label, item in steps
                               if label in ("Atribución causal rechazada", "Afirmación no respaldada rechazada")]
                    self.assertIn(case["expected_issue"], reasons)
                    if case["scenario"] == "recovery":
                        self.assertIn("entre 2026-12-10T14:54:00Z y 2026-12-10T14:55:00Z", answer)


if __name__ == "__main__":
    unittest.main()
