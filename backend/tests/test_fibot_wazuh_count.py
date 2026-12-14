"""Count-only Wazuh questions use the index total instead of a model's sample count."""

import os
import unittest
from datetime import datetime, timezone
from unittest.mock import AsyncMock, patch

os.environ.setdefault("JWT_SECRET_KEY", "test-secret-for-fibot-wazuh-32-chars")

from services import fibot


ANCHOR = datetime(2026, 12, 14, 0, 20, 52, tzinfo=timezone.utc)


class WazuhCountTests(unittest.IsolatedAsyncioTestCase):
    async def test_total_comes_from_wazuh_even_when_only_one_row_is_shown(self):
        data = {"source": "alerts", "group": "documents", "total_documents": 21,
                "rows": [{"agent.id": "009"}], "window": {"timestamp": {}}, "query_id": "test"}
        step, save = AsyncMock(), AsyncMock()
        with patch.object(fibot, "execute", new=AsyncMock(return_value=data)) as execute, \
             patch.object(fibot, "ask_groq", new=AsyncMock(side_effect=AssertionError("No debe usar IA"))):
            state, answer = await fibot.investigate(
                "En el agente Wazuh 009, ¿cuántas alertas hubo en los últimos 10 minutos?",
                ["009"], ANCHOR, [], step, save)
        self.assertEqual(state, "done")
        self.assertIn("21 alertas", answer)
        self.assertIn("agente 009", answer)
        execute.assert_awaited_once()
        name, args, agents = execute.await_args.args[:3]
        self.assertEqual((name, agents), ("consultar_wazuh", ["009"]))
        self.assertEqual(args["source"], "alerts")
        self.assertEqual(args["limit"], 1)
        self.assertEqual(args["start"], "2026-12-14T00:10:52Z")
        save.assert_awaited_once()

    async def test_unselected_agent_is_not_queried(self):
        with patch.object(fibot, "execute", new=AsyncMock()) as execute:
            state, answer = await fibot.investigate(
                "En el agente Wazuh 009, ¿cuántas alertas hubo en los últimos 10 minutos?",
                ["008"], ANCHOR, [], AsyncMock(), AsyncMock())
        self.assertEqual(state, "done")
        self.assertIn("Seleccioná el agente Wazuh 009", answer)
        execute.assert_not_awaited()

    def test_qualified_count_still_uses_general_query_path(self):
        question = fibot.normalized_question("¿Cuántas alertas de nivel 12 hubo en los últimos 10 minutos?").strip(" ¿?!¡.")
        self.assertIsNone(fibot._WAZUH_ALERT_COUNT.fullmatch(question))
