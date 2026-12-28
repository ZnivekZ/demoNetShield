"""Phase 3. Synthetic catalogue, read-only evaluation and frozen conversation."""
import json
import os
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from unittest import IsolatedAsyncioTestCase, TestCase

os.environ.setdefault("JWT_SECRET_KEY", "offline-fibot-scope-reference-key-only")
from evaluation.fibot_replay import ANCHOR
from services import fibot_scope as scope
from services.fibot_inventory import classify

QUESTIONS = json.loads((Path(__file__).parents[1] / "evaluation/fibot_scope_cases.json").read_text())


def fixture():
    config = SimpleNamespace(mail_agents="patora", fibot_agent_overrides={
        "004": {"roles": ["mikrotik_exporter"]}, "008": {"aliases": ["mx-central"]},
        "007": {"aliases": ["web-compartida"]}, "009": {"aliases": ["web-compartida"]}})
    rows = [{"id": key, "name": name, "ip": f"192.0.2.{int(key)}",
             "status": "disconnected" if key == "007" else "active"}
            for key, name in zip(["000", "004", "007", "008", "009"],
                                 ["manager-lab", "nodo-4", "frente", "patora", "zoraxy"])]
    servers = classify(rows, config, {"007": "proxy"},
                       [{"agent_id": "009", "location": "access.log", "events_7d": 10}], ANCHOR.isoformat())
    return {"agents": servers, "version": ANCHOR.isoformat(), "warnings": []}


class ScopeTests(TestCase):
    def test_question_bank(self):
        self.assertEqual(len(QUESTIONS), 40)
        for q, mode, manual, expected in QUESTIONS:
            with self.subTest(question=q):
                info = scope.resolve(q, mode, manual, fixture(), ANCHOR)
                self.assertEqual(None if info.get("clarify") else info["expected"], expected, info["reason"])
                if mode == "manual":
                    self.assertTrue(set(info["expected"]) <= set(manual))

    def test_calendar_and_followup(self):
        catalog = fixture()
        previous = scope.resolve("¿Cómo viene el correo?", "auto", [], catalog, ANCHOR)
        info = scope.resolve("¿Y ayer?", "auto", [], catalog, ANCHOR, [previous])
        self.assertEqual(info["expected"], ["008"])
        self.assertEqual(info["window"], {"start": "2026-12-22T00:00:00-03:00", "end": "2026-12-23T00:00:00-03:00"})
        follow = scope.resolve("¿Y en los demás?", "auto", [], catalog, ANCHOR,
                               [{"expected": ["009"], "follow": True}, {"expected": ["008"]}])
        self.assertEqual(follow["expected"], ["004", "007"])
        new = scope.resolve("Mostrame los logs del router", "auto", [], catalog, ANCHOR, [info])
        self.assertFalse(new["expected"])
        self.assertIsNone(new["window"])

    def test_rule_from_documentation(self):
        previous = scope.resolve("¿Qué es la regla 533?", "auto", [], fixture(), ANCHOR)
        info = scope.resolve("¿Cuántas veces apareció?", "auto", [], fixture(), ANCHOR, [previous])
        self.assertEqual((info["objective"], info["rule"]), ("alerts", "533"))
        self.assertEqual(info["expected"], ["004", "007", "008", "009"])

    def test_roles_prioritize_configuration_not_names(self):
        agents = [{"id": "001", "name": "proxy-frontend"}, {"id": "002", "name": "srv"}]
        settings = SimpleNamespace(mail_agents="srv", fibot_agent_overrides={"002": {"roles": ["server", "proxy"]}})
        result = classify(agents, settings, {}, [], ANCHOR.isoformat())
        self.assertEqual(result[0]["roles"], [])
        self.assertEqual(result[1]["roles"], ["proxy", "server"])
        self.assertEqual(result[1]["conflicts"], ["mail"])

    def test_no_scope_expansion_or_stale_inventory(self):
        for catalog in ({"agents": []}, {**fixture(), "stale": True}):
            info = scope.resolve("Alertas en patora", "auto", [], catalog, ANCHOR)
            self.assertFalse(info["expected"])
            self.assertTrue(info["clarify"])
            self.assertNotIn("clarify", scope.resolve("¿Qué es la regla 533?", "auto", [], catalog, ANCHOR))
        info = scope.resolve("Alertas en patora", "manual", ["004"], fixture(), ANCHOR)
        self.assertTrue(info["clarify"])
        self.assertEqual(info["expected"], [])

    def test_server_pins_time_ip_rule_and_marks_pending(self):
        info = scope.resolve("Alertas de la regla 5503 para 192.0.2.8 ayer", "auto", [], fixture(), ANCHOR)
        args = scope.bind_parameters("consultar_wazuh", {"source": "alerts", "rule": "1", "period": "hoy"}, info)
        self.assertNotIn("period", args)
        self.assertEqual(args["ips"], ["192.0.2.8"])
        self.assertEqual(args["rule"], "5503")
        self.assertEqual(datetime.fromisoformat(args["start"]).day, 22)
        pending = scope.audit(info, [], [])["pending"]
        self.assertIn("Wazuh", pending)
        self.assertIn("intervalo solicitado", pending)




class Migration(IsolatedAsyncioTestCase):
    async def test_upgrade_preserves_legacy_ids_and_can_run_twice(self):
        from unittest.mock import patch
        from sqlalchemy import text
        from sqlalchemy.ext.asyncio import create_async_engine
        import database
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        self.addAsyncCleanup(engine.dispose)
        async with engine.begin() as conn:
            await conn.execute(text("CREATE TABLE fibot_turns (id INTEGER PRIMARY KEY, chat_id INTEGER, created VARCHAR(40), agents JSON, rating VARCHAR(4))"))
            await conn.execute(text("INSERT INTO fibot_turns (id, chat_id, agents) VALUES (1, 1, '[\"008\"]')"))
        with patch.object(database, "engine", engine):
            await database.init_db()
            await database.init_db()
        async with engine.begin() as conn:
            saved = (await conn.execute(text("SELECT agents, scope_info, investigation FROM fibot_turns"))).one()
            self.assertEqual(json.loads(saved.agents), ["008"])
            self.assertIsNone(saved.scope_info)
            self.assertIsNone(saved.investigation)
