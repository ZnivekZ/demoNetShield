"""Fibot MikroTik reads stay typed, scoped and read-only without network access."""

import json
import os
import unittest
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import httpx
from pydantic import ValidationError

os.environ.setdefault("JWT_SECRET_KEY", "test-secret-for-fibot-mikrotik-32-chars")

from services import fibot, fibot_mikrotik
from services.fibot_mikrotik import MikroTikRead
from services.mikrotik_service import MikroTikService, MikroTikUnavailable


ANCHOR = datetime(2026, 12, 10, tzinfo=timezone.utc)


class MikroTikReadValidationTests(unittest.TestCase):
    def test_latest_router_log_is_distinct_from_historical_search(self):
        self.assertTrue(fibot.asks_for_latest_router_log(
            "de que trata el ultimo log recibido por el microtik?-explicalo simple"))
        self.assertFalse(fibot.asks_for_latest_router_log("¿Cuál fue el último log guardado por el recolector?"))
        self.assertFalse(fibot.asks_for_latest_router_log("¿Cuál fue el último log de MikroTik ayer?"))

    def test_only_named_resources_and_matching_filters(self):
        for args in (
            {"resource": "/system/user"},
            {"resource": "arp"},
            {"resource": "routes"},
            {"resource": "logs", "ip": "192.0.2.1"},
            {"resource": "arp", "ip": "192.0.2.1/remove"},
            {"resource": "arp", "ip": "2001:db8::1"},
            {"resource": "interfaces", "limit": 51},
            {"resource": "pppoe_clients", "name": "pppoe-out1"},
            {"resource": "dns_settings", "ip": "192.0.2.1"},
            {"resource": "firewall_connections", "ip": "192.0.2.1"},
        ):
            with self.subTest(args=args), self.assertRaises(ValidationError):
                MikroTikRead.model_validate(args)

    def test_exact_filters_are_normalized(self):
        query = MikroTikRead(resource="arp", ip="192.0.2.1", mac="aa:bb:cc:dd:ee:ff")
        self.assertEqual(query.ip, "192.0.2.1")
        self.assertEqual(query.mac, "AA:BB:CC:DD:EE:FF")
        self.assertEqual(MikroTikRead(resource="routes", destination="192.0.2.4/24").destination,
                         "192.0.2.0/24")

    def test_fibot_offers_mikrotik_without_wazuh_agents(self):
        request, _, _ = fibot.first_request("¿Qué interfaz está activa?", [], ANCHOR, [])
        names = {tool["function"]["name"] for tool in request["tools"]}
        self.assertIn("consultar_mikrotik", names)
        self.assertIn("no requiere seleccionar agentes", request["messages"][0]["content"])

    def test_invalid_mikrotik_arguments_explain_required_filter(self):
        with self.assertRaises(ValidationError) as raised:
            MikroTikRead(resource="dhcp_leases")
        self.assertIn("indicá una IP o MAC", fibot.public_error(raised.exception))

    def test_cloudflare_rejection_keeps_sanitized_reason(self):
        response = httpx.Response(400, request=httpx.Request("POST", "https://api.cloudflare.com/ai/v1/chat/completions"),
                                  json={"errors": [{"code": 1234, "message": "Invalid tool_choice token=secret-value"}]})
        with self.assertRaises(httpx.HTTPStatusError) as raised:
            response.raise_for_status()
        detail = fibot.provider_error_detail(raised.exception)
        self.assertEqual(detail["code"], "1234")
        self.assertIn("Invalid tool_choice", detail["detail"])
        self.assertNotIn("secret-value", detail["detail"])


class MikroTikReadExecutionTests(unittest.IsolatedAsyncioTestCase):
    async def test_latest_log_reads_router_once_and_sends_only_one_row_to_model(self):
        data = {"source": "MikroTik", "resource": "logs", "fetched_at": ANCHOR.isoformat(),
                "rows": [{"time": "09:00:00", "topics": "info", "message": "old"},
                         {"time": "09:01:00", "topics": "system,error", "message": "router rebooted"}],
                "total_documents": 2, "truncated": False}
        settings = SimpleNamespace(fibot_model="openai/gpt-oss-20b", fibot_auto_model=False,
                                   fibot_turn_tokens=18000, fibot_model_attempts=8,
                                   groq_api_key="fake", fibot_browser_search=False)
        model = AsyncMock(return_value=(
            {"role": "assistant", "content": "El router se reinició."},
            {"tokens": 100, "finish_reason": "stop"}))
        step, save = AsyncMock(), AsyncMock()
        with patch.object(fibot, "get_settings", return_value=settings), \
             patch.object(fibot.fibot_cloudflare, "configured", return_value=False), \
             patch.object(fibot, "read_mikrotik", new_callable=AsyncMock, return_value=data) as reader, \
             patch.object(fibot, "ask_groq", model):
            status, answer = await fibot.investigate(
                "de que trata el ultimo log recibido por el microtik?-explicalo simple",
                [], ANCHOR, [], step, save)
        self.assertEqual((status, answer), ("done", "El router se reinició."))
        self.assertEqual(reader.await_args.args[0], MikroTikRead(resource="logs", limit=1))
        save.assert_awaited_once()
        payload = model.await_args.args[0]
        self.assertNotIn("tools", payload)
        self.assertLess(len(fibot.encode(payload)), 1800)
        self.assertIn("router rebooted", payload["messages"][1]["content"])
        self.assertNotIn("old", payload["messages"][1]["content"])

    async def test_empty_live_buffer_does_not_claim_no_router_activity(self):
        data = {"source": "MikroTik", "resource": "logs", "fetched_at": ANCHOR.isoformat(),
                "rows": [], "total_documents": 0, "truncated": False}
        with patch.object(fibot, "read_mikrotik", new_callable=AsyncMock, return_value=data), \
             patch.object(fibot, "ask_groq", new_callable=AsyncMock) as model:
            status, answer = await fibot.investigate("¿Cuál es el último log del router?", [], ANCHOR,
                                                     [], AsyncMock(), AsyncMock())
        self.assertEqual(status, "done")
        self.assertIn("no permite afirmar que no haya habido eventos", answer)
        model.assert_not_awaited()

    async def test_exact_filters_reach_routeros_print_queries(self):
        cases = (
            ("get_arp_table", {"ip": "192.0.2.1", "mac": "AA:BB:CC:DD:EE:FF"},
             "/ip/arp", {"address": "192.0.2.1", "mac-address": "AA:BB:CC:DD:EE:FF"}),
            ("get_interfaces", {"name": "ether1"}, "/interface", {"name": "ether1"}),
            ("get_routes", {"destination": "0.0.0.0/0"}, "/ip/route", {"dst-address": "0.0.0.0/0"}),
        )
        for method, arguments, path, filters in cases:
            with self.subTest(method=method):
                service = object.__new__(MikroTikService)
                service._api_call = AsyncMock(return_value=[])
                await getattr(service, method)(**arguments)
                service._api_call.assert_awaited_once_with(path, **filters)

    async def test_dhcp_filter_is_sent_to_router_and_result_is_bounded(self):
        service = object.__new__(MikroTikService)
        service._api_call = AsyncMock(return_value=[
            {".id": "*1", "address": "192.0.2.1", "mac-address": "AA:BB:CC:DD:EE:FF"},
            {".id": "*2", "address": "192.0.2.1", "mac-address": "AA:BB:CC:DD:EE:FF"},
        ])
        steps = []

        async def step(label, data):
            steps.append(label)

        with patch.object(fibot_mikrotik, "get_mikrotik_service", return_value=service):
            data = await fibot.execute("consultar_mikrotik", {
                "resource": "dhcp_leases", "ip": "192.0.2.1", "limit": 1,
            }, [], ANCHOR, step, set())

        service._api_call.assert_awaited_once_with("/ip/dhcp-server/lease", address="192.0.2.1")
        self.assertEqual(data["source"], "MikroTik")
        self.assertEqual(data["total_documents"], 2)
        self.assertEqual(len(data["rows"]), 1)
        self.assertTrue(data["truncated"])
        self.assertIn("Consulta a MikroTik", steps)

    async def test_wan_reads_use_only_print_menus_and_hide_secrets(self):
        samples = (
            ("dhcp_clients", "get_dhcp_clients", "/ip/dhcp-client",
             {"interface": "ether1", "status": "bound", "address": "192.0.2.10/24",
              "gateway": "192.0.2.1", "disabled": "false", "use-peer-dns": "true",
              "client-id": "private-dhcp-id"}),
            ("pppoe_clients", "get_pppoe_clients", "/interface/pppoe-client",
             {"name": "pppoe-out1", "interface": "ether1", "running": "true",
              "disabled": "false", "user": "private-user", "password": "private-password"}),
            ("dns_settings", "get_dns_settings", "/ip/dns",
             {"servers": "9.9.9.9", "dynamic-servers": "1.1.1.1",
              "use-doh-server": "https://private-token.example/dns?key=private-token",
              "allow-remote-requests": "true"}),
        )
        for resource, method, path, raw in samples:
            with self.subTest(resource=resource):
                service = object.__new__(MikroTikService)
                service._api_call = AsyncMock(return_value=[raw])
                with patch.object(fibot_mikrotik, "get_mikrotik_service", return_value=service):
                    data = await fibot_mikrotik.read_mikrotik(MikroTikRead(resource=resource))
                service._api_call.assert_awaited_once_with(path)
                self.assertEqual(data["path"], path)
                self.assertEqual(data["total_documents"], 1)
                self.assertNotIn("private-", json.dumps(data))
                self.assertIn("no reconstruye", data["scope"])
                if resource == "dhcp_clients":
                    self.assertEqual(data["rows"][0]["status"], "bound")
                    self.assertTrue(data["rows"][0]["use_peer_dns"])
                if resource == "pppoe_clients":
                    self.assertTrue(data["rows"][0]["running"])
                if resource == "dns_settings":
                    self.assertTrue(data["rows"][0]["doh_enabled"])
                    self.assertIn("no comprueba", data["scope"])

    async def test_logs_are_labeled_as_current_buffer(self):
        service = SimpleNamespace(get_logs=AsyncMock(return_value=[{"message": "link down"}]))
        with patch.object(fibot_mikrotik, "get_mikrotik_service", return_value=service):
            data = await fibot_mikrotik.read_mikrotik(MikroTikRead(resource="logs", limit=3))
        service.get_logs.assert_awaited_once_with(limit=3)
        self.assertIn("búfer", data["scope"])
        self.assertEqual(data["rows"], [{"message": "link down"}])

    async def test_connection_count_uses_current_conntrack_table(self):
        service = SimpleNamespace(get_connections=AsyncMock(return_value=[
            {"src_address": "192.0.2.1"}, {"src_address": "192.0.2.2"},
        ]))
        with patch.object(fibot_mikrotik, "get_mikrotik_service", return_value=service):
            data = await fibot_mikrotik.read_mikrotik(MikroTikRead(resource="firewall_connections", limit=1))
        service.get_connections.assert_awaited_once()
        self.assertEqual(data["path"], "/ip/firewall/connection")
        self.assertEqual(data["total_documents"], 2)
        self.assertEqual(len(data["rows"]), 1)
        self.assertTrue(data["truncated"])
        self.assertIn("conntrack", data["scope"])

    async def test_current_connection_question_answers_without_provider(self):
        data = {"source": "MikroTik", "resource": "firewall_connections", "total_documents": 42,
                "rows": [{"src_address": "192.0.2.1"}], "truncated": True,
                "fetched_at": ANCHOR.isoformat()}
        step, save = AsyncMock(), AsyncMock()
        with patch.object(fibot, "read_mikrotik", new=AsyncMock(return_value=data)) as read, \
             patch.object(fibot, "ask_groq", new=AsyncMock(side_effect=AssertionError("No debe usar IA"))):
            status, answer = await fibot.investigate(
                "decime cuantas conexiones activas detecta el microtik?", [], ANCHOR, [], step, save)
        self.assertEqual(status, "done")
        self.assertIn("42 entradas", answer)
        self.assertIn("lectura instantánea", answer)
        read.assert_awaited_once()
        save.assert_awaited_once()
        self.assertEqual(save.await_args.args[0]["rows"], [])

    async def test_router_failure_has_safe_public_error(self):
        service = SimpleNamespace(get_arp_table=AsyncMock(side_effect=MikroTikUnavailable("host:8728")))
        with patch.object(fibot_mikrotik, "get_mikrotik_service", return_value=service):
            with self.assertRaisesRegex(ValueError, "MikroTik no está disponible") as raised:
                await fibot_mikrotik.read_mikrotik(MikroTikRead(resource="arp", ip="192.0.2.1"))
        self.assertNotIn("host:8728", str(raised.exception))

    async def test_chat_can_use_mikrotik_without_wazuh_scope(self):
        data = {"source": "MikroTik", "resource": "interfaces", "rows": [{"name": "ether1", "running": True}],
                "total_documents": 1, "truncated": False, "scope": "Estado actual del router.",
                "fetched_at": ANCHOR.isoformat()}
        tool_call = {"role": "assistant", "content": None, "tool_calls": [{
            "id": "router-read", "type": "function", "function": {
                "name": "consultar_mikrotik", "arguments": json.dumps({"resource": "interfaces", "name": "ether1"}),
            },
        }]}
        model = AsyncMock(side_effect=[
            (tool_call, {"tokens": 100}),
            ({"role": "assistant", "content": "ether1 está activa."}, {"tokens": 80, "finish_reason": "stop"}),
        ])
        settings = SimpleNamespace(fibot_model="openai/gpt-oss-120b", fibot_browser_search=False,
                                   fibot_turn_tokens=18000, fibot_auto_model=False,
                                   fibot_model_attempts=8, groq_api_key="fake")
        step = AsyncMock()
        save = AsyncMock()
        with patch.object(fibot, "get_settings", return_value=settings), \
             patch.object(fibot.fibot_cloudflare, "configured", return_value=False), \
             patch.object(fibot, "ask_groq", model), \
             patch.object(fibot, "read_mikrotik", new_callable=AsyncMock, return_value=data):
            status, answer = await fibot.investigate("¿Está activa ether1?", [], ANCHOR, [], step, save)

        self.assertEqual((status, answer), ("done", "ether1 está activa."))
        save.assert_awaited_once()
