"""Temporal MikroTik investigation with simulated RouterOS, local logs and Wazuh."""

import json
import unittest
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from pydantic import ValidationError

from services import fibot
from services.fibot_mikrotik_incident import (
    MIKROTIK_ALERT_RULE_IDS, MikroTikIncidentInvestigation, incident_bounds,
    investigate_mikrotik_incident,
)


ANCHOR = datetime(2026, 12, 10, 15, tzinfo=timezone.utc)
SETTINGS = SimpleNamespace(fibot_alert_time_field="timestamp", mikrotik_log_poll_seconds=30,
                           mikrotik_host="192.0.2.1", mikrotik_port=8728)


def history():
    events = [
        (1, "2026-12-10T14:52:00Z", "system,error,critical",
         "router rebooted without proper shutdown, probably power outage"),
        (2, "2026-12-10T14:54:00Z", "interface,info", "ether1 link down"),
        (3, "2026-12-10T14:57:00Z", "wireguard,info", "Handshake retry"),
        (4, "2026-12-10T14:58:00Z", "interface,info", "ether1 link up (speed 1G)"),
    ]
    return {"rows": [{"sequence": sequence, "event_at": at, "received_at": at,
                      "time_basis": "router", "topics": topics, "message": message}
                     for sequence, at, topics, message in reversed(events)],
            "total_documents": 4, "truncated": False, "scope": "Histórico local con hora del router.",
            "coverage": {"collector_enabled": True, "last_success_at": "2026-12-10T14:59:00Z",
                         "gaps_in_window": 0, "within_retention": True}}


async def live(query):
    at = "2026-12-10T15:01:00Z"
    if query.resource == "interfaces":
        rows = [{"name": "ether1", "type": "ether", "running": False, "disabled": False},
                {"name": "bridge", "type": "bridge", "running": True, "disabled": False}]
    elif query.resource == "routes":
        rows = [{"dst_address": "0.0.0.0/0", "gateway": "192.0.2.254", "active": False,
                 "gateway_status": "unreachable", "disabled": False, "distance": 1}]
    elif query.resource == "dhcp_clients":
        rows = [{"interface": "ether1", "status": "bound", "gateway": "192.0.2.254",
                 "disabled": False, "use_peer_dns": True}]
    elif query.resource == "pppoe_clients":
        rows = []
    elif query.resource == "dns_settings":
        rows = [{"servers": "9.9.9.9", "dynamic_servers": "192.0.2.53", "doh_enabled": False}]
    else:
        rows = [{"uptime": "2m", "cpu_percent": 12}]
    return {"rows": rows, "total_documents": len(rows), "truncated": False,
            "fetched_at": at, "scope": "Estado actual del router."}


def wazuh(index, body):
    source = {"timestamp": "2026-12-10T14:54:00Z", "agent": {"id": "002"},
              "rule": {"id": "110504", "level": 6, "description": "MikroTik: interface link down"},
              "data": {"integration": "netshield_mikrotik", "router": "192.0.2.1:8728",
                       "sequence": 2, "message": "ether1 link down", "topics": "interface,info"}}
    return {"hits": {"total": {"value": 1, "relation": "eq"}, "hits": [{"_source": source}]},
            "_shards": {"total": 1, "successful": 1, "failed": 0}}


async def wan_history(start, end, anchor, *, limit):
    samples = [{"sampled_at": f"2026-12-10T14:{minute}:00Z", "read_status": "observed",
                "rows": [{"interface": "ether1", "status": status}], "total_rows": 1,
                "truncated": False, "gap_seconds": 0, "changed": changed}
               for minute, status, changed in (("54", "bound", False), ("56", "searching", True),
                                               ("58", "bound", True))]
    return {"sources": [
        {"resource": resource, "status": "observed" if resource == "dhcp_clients" else "not_checked",
         "total_documents": len(samples) if resource == "dhcp_clients" else 0,
         "rows": samples[:limit] if resource == "dhcp_clients" else [], "scope": "Muestras locales.",
         "coverage": {"collector_enabled": True, "gaps_in_window": 0}}
        for resource in ("dhcp_clients", "pppoe_clients", "dns_settings", "routes")]}


class ValidationTests(unittest.TestCase):
    def test_alert_ids_follow_rule_package(self):
        rules = Path(__file__).resolve().parents[2] / "wazuh/rules/netshield_mikrotik_rules.xml"
        installed_candidates = [rule.attrib["id"] for rule in ET.parse(rules).getroot().findall("rule")
                                if int(rule.attrib["level"]) > 0]
        self.assertEqual(installed_candidates, list(MIKROTIK_ALERT_RULE_IDS))

    def test_relative_incident_window_and_explicit_interval(self):
        q = MikroTikIncidentInvestigation(incident_minutes_ago=5)
        start, end = incident_bounds(q, ANCHOR)
        self.assertEqual((start.isoformat(), end.isoformat()),
                         ("2026-12-10T14:50:00", "2026-12-10T15:00:00"))
        explicit = MikroTikIncidentInvestigation(start="2026-12-09T11:30:00-03:00",
                                                 end="2026-12-09T11:40:00-03:00")
        self.assertEqual(incident_bounds(explicit, ANCHOR)[0].isoformat(), "2026-12-09T14:30:00")
        self.assertEqual(incident_bounds(MikroTikIncidentInvestigation(), ANCHOR)[0].isoformat(),
                         "2026-12-10T14:45:00")

    def test_rejects_ambiguous_or_oversized_windows(self):
        for args in ({"incident_minutes_ago": 5, "period": "5m"},
                     {"context_minutes": 10},
                     {"start": "2026-12-10T14:00:00Z"},
                     {"start": "2026-12-10T15:00:00Z", "end": "2026-12-10T14:00:00Z"},
                     {"start": "2026-10-01T00:00:00Z", "end": "2026-12-10T00:00:00Z"},
                     {"limit": 21}):
            with self.subTest(args=args), self.assertRaises(ValidationError):
                MikroTikIncidentInvestigation.model_validate(args)

    def test_tool_is_offered_and_prompt_marks_causal_limits(self):
        request, _, _ = fibot.first_request("¿Qué pasó hace 5 minutos que se cortó Internet?", [], ANCHOR, [])
        names = {tool["function"]["name"] for tool in request["tools"]}
        self.assertIn("investigar_incidente_mikrotik", names)
        self.assertIn("incident_minutes_ago=N", request["messages"][0]["content"])
        self.assertIn("coincidencia temporal como causa", request["messages"][0]["content"])


class InvestigationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.wan_reader = self.enterContext(patch("services.fibot_mikrotik_incident.read_stored_wan_snapshots",
                                                  new=AsyncMock(side_effect=wan_history)))

    async def test_shared_window_sources_and_evidence(self):
        history_reader = AsyncMock(return_value=history())
        mikrotik_reader = AsyncMock(side_effect=live)
        wazuh_reader = AsyncMock(side_effect=wazuh)
        steps = []

        async def step(label, data):
            steps.append((label, data))

        data = await investigate_mikrotik_incident(MikroTikIncidentInvestigation(incident_minutes_ago=5,
                                                                                limit=3),
                                                   ["002"], ANCHOR, history_reader=history_reader,
                                                   mikrotik_reader=mikrotik_reader,
                                                   wazuh_reader=wazuh_reader, settings=SETTINGS, step=step)
        self.assertEqual(data["window"]["event_at"],
                         {"gte": "2026-12-10T14:50:00Z", "lt": "2026-12-10T15:00:00Z"})
        self.assertEqual(history_reader.await_args.args[0].limit, 50)
        self.assertEqual(self.wan_reader.await_args.args[:2],
                         (datetime(2026, 12, 10, 14, 50), datetime(2026, 12, 10, 15)))
        self.assertEqual([call.args[0].resource for call in mikrotik_reader.await_args_list],
                         ["interfaces", "routes", "system_resource", "dhcp_clients", "pppoe_clients",
                          "dns_settings"])
        self.assertEqual(mikrotik_reader.await_args_list[1].args[0].destination, "0.0.0.0/0")
        clauses = wazuh_reader.await_args.args[1]["query"]["bool"]["filter"]
        self.assertIn({"terms": {"agent.id": ["002"]}}, clauses)
        self.assertIn({"terms": {"rule.id": list(MIKROTIK_ALERT_RULE_IDS)}}, clauses)
        self.assertIn({"term": {"data.router": "192.0.2.1:8728"}}, clauses)
        self.assertIn({"range": {"timestamp": {"gte": "2026-12-10T14:50:00+00:00",
                                               "lt": "2026-12-10T15:00:00+00:00"}}}, clauses)
        self.assertEqual([source["status"] for source in data["sources"]],
                         ["observed", "observed", "not_checked", "not_checked", "not_checked",
                          "observed", "observed", "observed", "observed", "not_applicable",
                          "observed", "observed"])
        self.assertIn("otro método", data["sources"][9]["note"])
        self.assertEqual([signal["señal"] for signal in data["signals"]],
                         ["reinicio_no_ordenado", "enlace_caido", "enlace_levantado"])
        self.assertEqual(data["rows"][-1]["tipo_hora"], "consulta actual")
        self.assertIn("no reconstruye", data["sources"][5]["note"].lower())
        self.assertEqual([row["datos"]["filas"][0]["status"] for row in data["rows"]
                          if row["fuente"] == "MikroTik · muestras DHCP cliente"],
                         ["bound", "searching", "bound"])
        self.assertIn("Coincidencia temporal no demuestra causa", data["scope"])
        self.assertEqual([label for label, _ in steps], ["Consulta a Wazuh", "Respuesta de Wazuh"])
        compacted = fibot.compact(data)
        self.assertEqual(len(compacted["signals"]), 3)
        self.assertIn("MikroTik · ruta IPv4 por defecto actual", {row["fuente"] for row in compacted["rows"]})
        self.assertIn("MikroTik · clientes DHCP actuales", {row["fuente"] for row in compacted["rows"]})
        self.assertIn("MikroTik · DNS actual", {row["fuente"] for row in compacted["rows"]})
        self.assertEqual([row["datos"]["filas"][0]["status"] for row in compacted["rows"]
                          if row["fuente"] == "MikroTik · muestras DHCP cliente"],
                         ["bound", "searching", "bound"])

    async def test_no_agents_and_partial_history_remain_distinct(self):
        partial = history()
        partial["rows"] = []
        partial["total_documents"] = 0
        partial["coverage"] = {**partial["coverage"], "gaps_in_window": 2}
        wazuh_reader = AsyncMock()
        data = await investigate_mikrotik_incident(MikroTikIncidentInvestigation(period="5m"), [], ANCHOR,
                                                   history_reader=AsyncMock(return_value=partial),
                                                   mikrotik_reader=AsyncMock(side_effect=live),
                                                   wazuh_reader=wazuh_reader, settings=SETTINGS)
        self.assertEqual(data["sources"][0]["status"], "partial")
        self.assertEqual(data["sources"][-1]["status"], "not_checked")
        wazuh_reader.assert_not_awaited()
        self.assertIn("Wazuh no se consultó", data["scope"])

    async def test_unconfigured_wan_and_empty_dns_are_not_reported_as_failures(self):
        async def empty_wan(query):
            if query.resource in ("dhcp_clients", "pppoe_clients", "dns_settings"):
                return {"rows": [], "total_documents": 0, "truncated": False,
                        "fetched_at": ANCHOR.isoformat(), "scope": "Estado actual del router."}
            return await live(query)

        data = await investigate_mikrotik_incident(MikroTikIncidentInvestigation(period="5m"), [], ANCHOR,
                                                   history_reader=AsyncMock(return_value=history()),
                                                   mikrotik_reader=empty_wan, settings=SETTINGS)
        self.assertEqual([source["status"] for source in data["sources"][8:11]],
                         ["not_applicable", "not_applicable", "not_checked"])
        self.assertNotIn("error_parcial", data)

    async def test_repetitive_logs_do_not_hide_older_system_and_interface_events(self):
        general = history()
        general["rows"] = [{"sequence": n, "event_at": "2026-12-10T14:59:00Z",
                            "received_at": "2026-12-10T14:59:00Z", "time_basis": "router",
                            "topics": "wireguard,info", "message": "Handshake retry"} for n in range(10, 60)]
        general["total_documents"] = 70
        general["truncated"] = True
        focused = history()["rows"]

        async def fetch(query, anchor):
            if query.topic == "system":
                return {**general, "rows": [row for row in focused if row["sequence"] == 1],
                        "total_documents": 1, "truncated": False}
            if query.topic == "interface":
                return {**general, "rows": [row for row in focused if row["sequence"] == 2],
                        "total_documents": 1, "truncated": False}
            return general

        data = await investigate_mikrotik_incident(MikroTikIncidentInvestigation(period="15m", limit=2),
                                                   [], ANCHOR, history_reader=AsyncMock(side_effect=fetch),
                                                   mikrotik_reader=AsyncMock(side_effect=live), settings=SETTINGS)
        self.assertEqual([signal["señal"] for signal in data["signals"]],
                         ["reinicio_no_ordenado", "enlace_caido"])
        self.assertEqual(data["sources"][0]["total_documents"], 70)
        self.assertEqual(data["sources"][0]["status"], "partial")
        self.assertIn("se consultaron además system e interface", data["sources"][0]["note"])

    async def test_source_errors_do_not_become_zero_or_leak_details(self):
        async def broken_live(query):
            if query.resource == "routes":
                raise RuntimeError("private gateway credential")
            return await live(query)

        data = await investigate_mikrotik_incident(MikroTikIncidentInvestigation(period="5m"), ["002"], ANCHOR,
                                                   history_reader=AsyncMock(side_effect=RuntimeError("secret db")),
                                                   mikrotik_reader=broken_live,
                                                   wazuh_reader=AsyncMock(side_effect=RuntimeError("secret index")),
                                                   settings=SETTINGS)
        self.assertEqual([source["status"] for source in data["sources"]],
                         ["error", "observed", "not_checked", "not_checked", "not_checked",
                          "observed", "error", "observed", "observed", "not_applicable",
                          "observed", "error"])
        self.assertIsNone(data["sources"][0]["total_documents"])
        self.assertIn("error_parcial", data)
        self.assertNotIn("secret", json.dumps(data))

    async def test_fibot_executes_incident_tool(self):
        prepared = await investigate_mikrotik_incident(MikroTikIncidentInvestigation(period="5m"), [], ANCHOR,
                                                       history_reader=AsyncMock(return_value=history()),
                                                       mikrotik_reader=AsyncMock(side_effect=live), settings=SETTINGS)
        steps = []

        async def step(label, data):
            steps.append(label)

        with patch.object(fibot, "investigate_mikrotik_incident", new_callable=AsyncMock,
                          return_value=prepared) as investigation:
            result = await fibot.execute("investigar_incidente_mikrotik", {"period": "5m"}, [], ANCHOR,
                                         step, set())
        investigation.assert_awaited_once()
        self.assertEqual(result["resource"], "mikrotik_incident")
        self.assertEqual(steps, ["Investigación temporal de MikroTik", "Resultado temporal de MikroTik"])

    async def test_fibot_turn_saves_evidence_and_passes_it_to_model(self):
        prepared = await investigate_mikrotik_incident(MikroTikIncidentInvestigation(incident_minutes_ago=5),
                                                       [], ANCHOR, history_reader=AsyncMock(return_value=history()),
                                                       mikrotik_reader=AsyncMock(side_effect=live), settings=SETTINGS)
        tool_call = {"role": "assistant", "content": None, "tool_calls": [{
            "id": "incident", "type": "function", "function": {
                "name": "investigar_incidente_mikrotik",
                "arguments": json.dumps({"incident_minutes_ago": 5}),
            },
        }]}
        model = AsyncMock(side_effect=[
            (tool_call, {"tokens": 100}),
            ({"role": "assistant", "content": "Hubo un reinicio y una caída de enlace; la causa sigue sin confirmar."},
             {"tokens": 80, "finish_reason": "stop"}),
        ])
        settings = SimpleNamespace(fibot_model="openai/gpt-oss-120b", fibot_browser_search=False,
                                   fibot_turn_tokens=18000, fibot_auto_model=False,
                                   fibot_model_attempts=8, groq_api_key="fake")
        save = AsyncMock()
        with patch.object(fibot, "get_settings", return_value=settings), \
             patch.object(fibot.fibot_cloudflare, "configured", return_value=False), \
             patch.object(fibot, "ask_groq", model), \
             patch.object(fibot, "investigate_mikrotik_incident", new_callable=AsyncMock,
                          return_value=prepared):
            status, answer = await fibot.investigate("¿Qué pasó hace 5 minutos que se cortó Internet?",
                                                      [], ANCHOR, [], AsyncMock(), save)
        self.assertEqual(status, "done")
        self.assertIn("la causa sigue sin confirmar", answer)
        save.assert_awaited_once()
        tool_message = next(message for message in model.await_args_list[1].args[0]["messages"]
                            if message["role"] == "tool")
        sent = json.loads(tool_message["content"])
        self.assertEqual(sent["window"], prepared["window"])
        self.assertIn("reinicio_no_ordenado", [signal["señal"] for signal in sent["signals"]])
        self.assertEqual(sent["sources"][-1]["status"], "not_checked")


if __name__ == "__main__":
    unittest.main()
