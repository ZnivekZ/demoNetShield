"""IP correlation preserves per-source evidence, time scope and failures."""

import json
import unittest
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from pydantic import ValidationError

from services import fibot
from services.fibot_ip_correlation import IPInvestigation, investigate_ip


ANCHOR = datetime(2026, 12, 10, 15, tzinfo=timezone.utc)
IP = "192.0.2.10"
SETTINGS = SimpleNamespace(fibot_alert_time_field="timestamp")


def history():
    return {"rows": [{"sequence": 7, "event_at": "2026-12-10T14:57:00Z", "time_basis": "router",
                      "topics": "warning", "message": f"denied winbox connect from {IP}", "srcip": IP}],
            "total_documents": 1, "scope": "Histórico local, última lectura correcta 14:59Z; cobertura parcial.",
            "coverage": {"last_success_at": "2026-12-10T14:59:00Z", "gaps_in_window": 1}}


def live(q):
    if q.resource == "dhcp_leases":
        return {"rows": [{"address": IP, "mac-address": "AA:BB:CC:DD:EE:FF", "status": "bound"}],
                "total_documents": 1, "fetched_at": "2026-12-10T15:01:00Z", "scope": "Estado actual."}
    return {"rows": [], "total_documents": 0, "fetched_at": "2026-12-10T15:01:01Z", "scope": "Estado actual."}


def wazuh_raw(index, body):
    if "alerts" in index:
        source = {"timestamp": "2026-12-10T14:58:00Z", "agent": {"id": "002"},
                  "rule": {"id": "100001", "level": 5, "description": "Access attempt"},
                  "data": {"srcip": IP}}
    else:
        source = {"timestamp": "2026-12-10T14:56:00Z", "agent": {"id": "003"},
                  "data": {"srcip": IP, "http_method": "GET", "url": "/", "http_status": "404"}}
    return {"hits": {"total": {"value": 1, "relation": "eq"}, "hits": [{"_source": source}]},
            "_shards": {"total": 1, "successful": 1, "failed": 0}}


class ValidationTests(unittest.TestCase):
    def test_requires_exact_ip_and_bounded_window(self):
        for args in ({"ip": "not-an-ip"}, {"ip": IP, "limit": 11},
                     {"ip": IP, "start": "2026-12-10T14:00:00Z"},
                     {"ip": IP, "start": "2026-12-10T15:00:00Z", "end": "2026-12-10T14:00:00Z"},
                     {"ip": IP, "start": "2026-10-01T00:00:00Z", "end": "2026-12-10T00:00:00Z"}):
            with self.subTest(args=args), self.assertRaises(ValidationError):
                IPInvestigation.model_validate(args)
        self.assertEqual(IPInvestigation(ip=IP).ip, IP)

    def test_tool_is_offered_and_prompt_explains_causality(self):
        request, _, _ = fibot.first_request(f"Investiga {IP}", [], ANCHOR, [])
        names = {tool["function"]["name"] for tool in request["tools"]}
        self.assertIn("investigar_ip", names)
        self.assertIn("misma causa", request["messages"][0]["content"])

    def test_model_receives_samples_from_each_source(self):
        data = {"resource": "ip_correlation", "source": "Cruce por IP", "sources": [{"name": "A"}, {"name": "B"}],
                "rows": [{"fuente": "A", "n": n} for n in range(4)] +
                        [{"fuente": "B", "n": n} for n in range(4)]}
        sample = fibot.compact(data)
        self.assertEqual([(row["fuente"], row["n"]) for row in sample["rows"]],
                         [("A", 0), ("A", 1), ("B", 0), ("B", 1)])
        self.assertEqual(sample["returned_rows"], 8)

    def test_only_observed_ip_is_available_for_followup(self):
        empty = {"resource": "ip_correlation", "ip": IP, "rows": []}
        found = {"resource": "ip_correlation", "ip": IP, "rows": [{"fuente": "MikroTik · DHCP actual"}]}
        self.assertEqual(fibot.observed_ips([empty]), set())
        self.assertEqual(fibot.observed_ips([found]), {IP})


class ExecutionTests(unittest.IsolatedAsyncioTestCase):
    async def test_no_agents_keeps_mikrotik_and_marks_wazuh_unchecked(self):
        history_reader = AsyncMock(return_value=history())
        mikrotik_reader = AsyncMock(side_effect=live)
        wazuh_reader = AsyncMock()
        data = await investigate_ip(IPInvestigation(ip=IP, period="5m"), [], ANCHOR,
                                    history_reader=history_reader, mikrotik_reader=mikrotik_reader,
                                    wazuh_reader=wazuh_reader, settings=SETTINGS)
        self.assertEqual(history_reader.await_args.args[0].ip, IP)
        self.assertEqual([call.args[0].resource for call in mikrotik_reader.await_args_list], ["dhcp_leases", "arp"])
        wazuh_reader.assert_not_awaited()
        self.assertEqual([source["status"] for source in data["sources"]],
                         ["observed", "observed", "no_matches", "not_checked", "not_checked"])
        self.assertEqual(data["total_documents"], 2)
        self.assertEqual(data["window"]["event_at"]["gte"], "2026-12-10T14:55:00Z")
        self.assertEqual(data["rows"][1]["tipo_hora"], "consulta actual")
        self.assertIn("no demuestra", data["scope"])

    async def test_wazuh_uses_same_ip_time_and_selected_agents(self):
        wazuh_reader = AsyncMock(side_effect=wazuh_raw)
        steps = []

        async def step(label, payload):
            steps.append((label, payload))

        data = await investigate_ip(IPInvestigation(ip=IP, period="5m"), ["002", "003"], ANCHOR,
                                    history_reader=AsyncMock(return_value=history()),
                                    mikrotik_reader=AsyncMock(side_effect=live),
                                    wazuh_reader=wazuh_reader, settings=SETTINGS, step=step)
        self.assertEqual([source["status"] for source in data["sources"]][-2:], ["observed", "observed"])
        self.assertEqual(data["total_documents"], 4)
        self.assertEqual(len(wazuh_reader.await_args_list), 3)
        self.assertIn("composite", wazuh_reader.await_args_list[-1].args[1]["aggs"]["groups"])
        for call in wazuh_reader.await_args_list:
            body = call.args[1]
            clauses = body["query"]["bool"]["filter"]
            self.assertIn({"terms": {"agent.id": ["002", "003"]}}, clauses)
            self.assertIn({"terms": {"data.srcip": [IP]}}, clauses)
            self.assertIn({"range": {"timestamp": {"gte": "2026-12-10T14:55:00+00:00",
                                                       "lt": "2026-12-10T15:00:00+00:00"}}}, clauses)
        self.assertEqual([label for label, _ in steps],
                         ["Consulta a Wazuh", "Respuesta de Wazuh", "Consulta a Wazuh", "Respuesta de Wazuh"])
        self.assertEqual({row["fuente"] for row in data["rows"]},
                         {"MikroTik · logs locales", "MikroTik · DHCP actual", "Wazuh · alertas", "Wazuh · accesos NPM"})
        self.assertEqual(data["sources"][-1]["coverage"]["selected_agents"], 2)
        compacted = fibot.compact(data)
        self.assertEqual({row["fuente"] for row in compacted["rows"]}, {row["fuente"] for row in data["rows"]})

    async def test_source_failure_is_not_reported_as_zero_matches(self):
        async def broken_live(q):
            if q.resource == "dhcp_leases":
                raise RuntimeError("secret internal connection detail")
            return live(q)

        data = await investigate_ip(IPInvestigation(ip=IP, period="5m"), ["002"], ANCHOR,
                                    history_reader=AsyncMock(side_effect=RuntimeError("db secret")),
                                    mikrotik_reader=broken_live,
                                    wazuh_reader=AsyncMock(side_effect=RuntimeError("index secret")),
                                    settings=SETTINGS)
        self.assertEqual([source["status"] for source in data["sources"]],
                         ["error", "error", "no_matches", "error", "error"])
        self.assertIsNone(data["sources"][0]["total_documents"])
        self.assertIn("error_parcial", data)
        self.assertNotIn("secret", json.dumps(data))

    async def test_no_log_matches_with_gap_is_partial(self):
        empty_history = {**history(), "rows": [], "total_documents": 0}
        data = await investigate_ip(IPInvestigation(ip=IP, period="5m"), [], ANCHOR,
                                    history_reader=AsyncMock(return_value=empty_history),
                                    mikrotik_reader=AsyncMock(side_effect=live), settings=SETTINGS)
        self.assertEqual(data["sources"][0]["status"], "partial")

    async def test_fibot_executes_and_saves_cross_source_result(self):
        prepared = await investigate_ip(IPInvestigation(ip=IP, period="5m"), [], ANCHOR,
                                        history_reader=AsyncMock(return_value=history()),
                                        mikrotik_reader=AsyncMock(side_effect=live), settings=SETTINGS)
        tool_call = {"role": "assistant", "content": None, "tool_calls": [{
            "id": "ip-cross", "type": "function", "function": {
                "name": "investigar_ip", "arguments": json.dumps({"ip": IP, "period": "5m"}),
            },
        }]}
        model = AsyncMock(side_effect=[
            (tool_call, {"tokens": 100}),
            ({"role": "assistant", "content": "El router registró un acceso; Wazuh quedó sin consultar."},
             {"tokens": 80, "finish_reason": "stop"}),
        ])
        settings = SimpleNamespace(fibot_model="openai/gpt-oss-120b", fibot_browser_search=False,
                                   fibot_turn_tokens=18000, fibot_auto_model=False,
                                   fibot_model_attempts=8, groq_api_key="fake")
        save = AsyncMock()
        with patch.object(fibot, "get_settings", return_value=settings), \
             patch.object(fibot.fibot_cloudflare, "configured", return_value=False), \
             patch.object(fibot, "ask_groq", model), \
             patch.object(fibot, "investigate_ip", new_callable=AsyncMock, return_value=prepared):
            status, answer = await fibot.investigate(f"Investiga {IP} en los últimos 5 minutos",
                                                      [], ANCHOR, [], AsyncMock(), save)
        self.assertEqual((status, answer), ("done", "El router registró un acceso; Wazuh quedó sin consultar."))
        save.assert_awaited_once()
        tool_message = next(message for message in model.await_args_list[1].args[0]["messages"]
                            if message["role"] == "tool")
        sent = json.loads(tool_message["content"])
        self.assertIn("Wazuh · alertas", [source["name"] for source in sent["sources"]])
        self.assertIn("MikroTik · DHCP actual", [row["fuente"] for row in sent["rows"]])
