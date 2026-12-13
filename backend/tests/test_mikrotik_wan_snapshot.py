"""WAN/DNS history tests use a temporary SQLite database and a simulated router."""

import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from models.mikrotik_wan_snapshot import MikroTikWanSnapshot
from services import fibot
from services.fibot_mikrotik_incident import MikroTikIncidentInvestigation, investigate_mikrotik_incident
from services import mikrotik_wan_snapshot as wan


class WanSnapshotTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.engine = create_async_engine(f"sqlite+aiosqlite:///{Path(temporary.name) / 'wan.db'}")
        self.addAsyncCleanup(self.engine.dispose)
        async with self.engine.begin() as connection:
            await connection.run_sync(MikroTikWanSnapshot.__table__.create)
        self.sessions = async_sessionmaker(self.engine, expire_on_commit=False)
        self.settings = SimpleNamespace(mikrotik_host="192.0.2.1", mikrotik_port=8728,
                                        mikrotik_wan_snapshot_enabled=True,
                                        mikrotik_wan_snapshot_poll_seconds=30,
                                        mikrotik_wan_snapshot_retention_days=90)
        self.service = SimpleNamespace(
            get_dhcp_clients=AsyncMock(return_value=[]), get_pppoe_clients=AsyncMock(return_value=[]),
            get_dns_settings=AsyncMock(return_value={}), get_routes=AsyncMock(return_value=[]))
        self.collector = wan.MikroTikWanCollector(service=self.service, session_factory=self.sessions,
                                                  settings=self.settings)

    async def read(self, start, end, limit=20):
        return await wan.read_stored_wan_snapshots(start, end, end.replace(tzinfo=timezone.utc), limit=limit,
                                                   session_factory=self.sessions, settings=self.settings)

    async def test_no_samples_are_unverified(self):
        result = await self.read(datetime(2026, 12, 10, 14, 50), datetime(2026, 12, 10, 15))
        self.assertEqual([source["status"] for source in result["sources"]], ["not_checked"] * 4)
        self.assertTrue(all(source["total_documents"] == 0 for source in result["sources"]))
        self.settings.mikrotik_wan_snapshot_enabled = False
        disabled = await self.read(datetime(2026, 12, 10, 14, 50), datetime(2026, 12, 10, 15))
        self.assertIn("desactivado", disabled["sources"][0]["scope"])

    async def test_history_records_changes_errors_gaps_and_strips_secrets(self):
        moments = [datetime(2026, 12, 10, 14, 50), datetime(2026, 12, 10, 14, 50, 30),
                   datetime(2026, 12, 10, 14, 52)]
        clock = {"now": moments[0]}
        self.service.get_dhcp_clients.side_effect = [
            [{"interface": "ether1", "status": "bound", "address": "192.0.2.10/24",
              "client_id": "private-dhcp-id"}],
            [{"interface": "ether1", "status": "searching"}],
            [{"interface": "ether1", "status": "bound"}],
        ]
        self.service.get_pppoe_clients.side_effect = [
            [{"name": "pppoe-out1", "running": True, "password": "private-password"}],
            RuntimeError("private-pppoe-error"),
            [{"name": "pppoe-out1", "running": False, "password": "private-password"}],
        ]
        self.service.get_dns_settings.return_value = {
            "servers": "9.9.9.9", "doh_enabled": True, "use_doh_server": "https://private-token.example/dns"}
        self.service.get_routes.return_value = [{"dst_address": "0.0.0.0/0", "active": True}]
        with patch.object(wan, "utc_now", side_effect=lambda: clock["now"]):
            for moment in moments:
                clock["now"] = moment
                await self.collector.poll_once()

        self.service.get_routes.assert_awaited_with(destination="0.0.0.0/0")
        result = await self.read(moments[0], datetime(2026, 12, 10, 14, 52, 30))
        dhcp, pppoe, dns, routes = result["sources"]
        self.assertEqual([row["rows"][0]["status"] for row in dhcp["rows"]],
                         ["bound", "searching", "bound"])
        self.assertEqual([row["changed"] for row in dhcp["rows"]], [False, True, True])
        self.assertEqual([item["señal"] for item in dhcp["transitions"]],
                         ["dhcp_dejo_de_estar_bound", "dhcp_bound_recuperado"])
        self.assertFalse(dhcp["transitions"][0]["cobertura_incompleta"])
        self.assertTrue(dhcp["transitions"][1]["cobertura_incompleta"])
        self.assertEqual(dhcp["coverage"]["gaps_in_window"], 1)
        self.assertEqual(dhcp["status"], "partial")
        self.assertEqual(pppoe["coverage"]["failed_reads"], 1)
        self.assertEqual(pppoe["rows"][1]["read_status"], "error")
        self.assertEqual(pppoe["transitions"][0]["señal"], "pppoe_dejo_de_estar_activo")
        self.assertTrue(pppoe["transitions"][0]["cobertura_incompleta"])
        self.assertEqual(dns["rows"][0]["rows"][0]["doh_enabled"], True)
        self.assertEqual(routes["rows"][0]["rows"][0]["dst_address"], "0.0.0.0/0")
        self.assertNotIn("private-", json.dumps(result))

    async def test_large_menu_is_bounded_and_marked_partial(self):
        moment = datetime(2026, 12, 10, 14, 50)
        async with self.sessions() as db:
            db.add(MikroTikWanSnapshot(router_key="192.0.2.1:8728", resource="dhcp_clients",
                                       sampled_at=moment - timedelta(days=91), status="empty",
                                       rows_json="[]", total_rows=0, truncated=False, gap_seconds=0))
            await db.commit()
        self.service.get_dhcp_clients.return_value = [{"interface": f"wan-{number}", "status": "bound"}
                                                      for number in range(51)]
        with patch.object(wan, "utc_now", return_value=moment):
            await self.collector.poll_once()
        result = await self.read(moment, datetime(2026, 12, 10, 14, 50, 30))
        dhcp = result["sources"][0]
        self.assertEqual(dhcp["rows"][0]["total_rows"], 51)
        self.assertEqual(len(dhcp["rows"][0]["rows"]), 50)
        self.assertTrue(dhcp["truncated"])
        self.assertEqual(dhcp["status"], "partial")
        async with self.sessions() as db:
            self.assertEqual(len((await db.scalars(select(MikroTikWanSnapshot))).all()), 4)

    async def test_boundary_uses_only_a_nearby_baseline(self):
        start = datetime(2026, 12, 10, 14, 50)
        async with self.sessions() as db:
            baseline = MikroTikWanSnapshot(router_key="192.0.2.1:8728", resource="dhcp_clients",
                                           sampled_at=start - timedelta(seconds=30), status="observed",
                                           rows_json='[{"interface":"ether1","status":"bound"}]',
                                           total_rows=1, truncated=False, gap_seconds=0)
            db.add_all([baseline, MikroTikWanSnapshot(
                router_key="192.0.2.1:8728", resource="dhcp_clients", sampled_at=start,
                status="observed", rows_json='[{"interface":"ether1","status":"searching"}]',
                total_rows=1, truncated=False, gap_seconds=0)])
            await db.commit()
        near = await self.read(start, start + timedelta(seconds=30))
        self.assertEqual(near["sources"][0]["transitions"][0]["desde"], "2026-12-10T14:49:30Z")
        async with self.sessions() as db:
            previous = await db.get(MikroTikWanSnapshot, baseline.id)
            previous.sampled_at = start - timedelta(minutes=2)
            await db.commit()
        far = await self.read(start, start + timedelta(seconds=30))
        self.assertEqual(far["sources"][0]["transitions"], [])

    async def test_client_order_change_is_not_a_state_change(self):
        first = datetime(2026, 12, 10, 14, 50)
        clock = {"now": first}
        wan1 = {"interface": "ether1", "status": "bound"}
        wan2 = {"interface": "ether2", "status": "bound"}
        self.service.get_dhcp_clients.side_effect = [[wan1, wan2], [wan2, wan1]]
        with patch.object(wan, "utc_now", side_effect=lambda: clock["now"]):
            await self.collector.poll_once()
            clock["now"] = first + timedelta(seconds=30)
            await self.collector.poll_once()
        result = await self.read(first, first + timedelta(minutes=1))
        dhcp = result["sources"][0]
        self.assertEqual([row["changed"] for row in dhcp["rows"]], [False, False])
        self.assertEqual(dhcp["transitions"], [])

    async def test_transition_scan_limit_is_visible(self):
        start = datetime(2026, 12, 10, 14)
        async with self.sessions() as db:
            db.add_all([MikroTikWanSnapshot(
                router_key="192.0.2.1:8728", resource="dns_settings",
                sampled_at=start + timedelta(seconds=30 * number), status="observed",
                rows_json='[{"servers":"9.9.9.9"}]', total_rows=1,
                truncated=False, gap_seconds=0) for number in range(201)])
            await db.commit()
        result = await self.read(start, start + timedelta(seconds=30 * 201), limit=20)
        dns = result["sources"][2]
        self.assertEqual(dns["total_documents"], 201)
        self.assertEqual(len(dns["rows"]), 20)
        self.assertTrue(dns["coverage"]["transition_scan_truncated"])
        self.assertEqual(dns["coverage"]["transition_scan_limit"], 200)
        self.assertIn("últimas 200 muestras", dns["scope"])

    async def test_incident_uses_persisted_samples_in_same_window(self):
        first = datetime(2026, 12, 10, 14, 50)
        second = datetime(2026, 12, 10, 14, 50, 30)
        clock = {"now": first}
        self.service.get_dhcp_clients.side_effect = [
            [{"interface": "ether1", "status": "bound"}],
            [{"interface": "ether1", "status": "searching"}],
        ]
        with patch.object(wan, "utc_now", side_effect=lambda: clock["now"]):
            await self.collector.poll_once()
            clock["now"] = second
            await self.collector.poll_once()

        async def history_reader(query, anchor):
            return {"rows": [], "total_documents": 0, "truncated": False, "scope": "Histórico local.",
                    "coverage": {"collector_enabled": False, "last_success_at": None,
                                 "gaps_in_window": 0, "within_retention": True}}

        async def live_reader(query):
            return {"rows": [], "total_documents": 0, "truncated": False,
                    "fetched_at": "2026-12-10T14:53:00Z", "scope": "Estado actual."}

        async def wan_reader(start, end, anchor, *, limit):
            return await wan.read_stored_wan_snapshots(start, end, anchor, limit=limit,
                                                       session_factory=self.sessions, settings=self.settings)

        anchor = datetime(2026, 12, 10, 14, 53, tzinfo=timezone.utc)
        data = await investigate_mikrotik_incident(
            MikroTikIncidentInvestigation(incident_minutes_ago=1, context_minutes=2), [], anchor,
            history_reader=history_reader, wan_reader=wan_reader, mikrotik_reader=live_reader,
            settings=self.settings)
        observed = [row for row in data["rows"] if row["fuente"] == "MikroTik · muestras DHCP cliente"
                    and row["tipo_hora"] == "muestra local"]
        self.assertEqual([row["datos"]["filas"][0]["status"] for row in observed], ["bound", "searching"])
        self.assertEqual([row["tipo_hora"] for row in observed], ["muestra local", "muestra local"])
        transitions = [signal for signal in data["signals"] if signal["fuente"] == "MikroTik · muestras DHCP cliente"]
        self.assertEqual([signal["señal"] for signal in transitions], ["dhcp_dejo_de_estar_bound"])
        self.assertEqual((transitions[0]["desde"], transitions[0]["hasta"]),
                         ("2026-12-10T14:50:00Z", "2026-12-10T14:50:30Z"))
        self.assertEqual([row["datos"]["señal"] for row in fibot.compact(data)["rows"]
                          if row["tipo_hora"] == "cambio entre muestras"], ["dhcp_dejo_de_estar_bound"])
        self.assertEqual(data["window"]["event_at"],
                         {"gte": "2026-12-10T14:50:00Z", "lt": "2026-12-10T14:53:00Z"})
        self.assertEqual(data["sources"][1]["coverage"]["first_sample_at"], "2026-12-10T14:50:00Z")


if __name__ == "__main__":
    unittest.main()
