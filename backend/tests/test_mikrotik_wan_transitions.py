"""Observed WAN/DNS changes are bounded evidence, not causal diagnoses."""

import json
import unittest
from datetime import datetime

from services.mikrotik_wan_transitions import detect_wan_transitions


START = datetime(2026, 12, 10, 14, 50)


def sample(minute, rows, *, status="observed", gap=0, truncated=False):
    return {"sampled_at": f"2026-12-10T14:{minute}:00Z", "read_status": status,
            "rows": rows, "gap_seconds": gap, "truncated": truncated}


class WanTransitionTests(unittest.TestCase):
    def test_dhcp_loss_recovery_and_assignment_change_have_observation_bounds(self):
        samples = [
            sample("49", [{"interface": "ether1", "status": "bound", "address": "192.0.2.2/24"}]),
            sample("50", [{"interface": "ether1", "status": "searching"}]),
            sample("51", [{"interface": "ether1", "status": "bound", "address": "192.0.2.3/24"}]),
            sample("52", [{"interface": "ether1", "status": "bound", "address": "192.0.2.4/24"}]),
        ]
        transitions, total = detect_wan_transitions("dhcp_clients", samples, start=START, limit=10)
        self.assertEqual(total, 3)
        self.assertEqual([item["señal"] for item in transitions],
                         ["dhcp_dejo_de_estar_bound", "dhcp_bound_recuperado", "dhcp_asignacion_modificada"])
        self.assertEqual((transitions[0]["desde"], transitions[0]["hasta"]),
                         ("2026-12-10T14:49:00Z", "2026-12-10T14:50:00Z"))
        self.assertEqual(transitions[-1]["actual"], {"address": "192.0.2.4/24"})
        self.assertTrue(all(item["cobertura_incompleta"] is False for item in transitions))

    def test_failed_reads_gaps_and_empty_clients_do_not_become_outages(self):
        samples = [
            sample("50", [{"name": "pppoe-out1", "running": True}]),
            sample("51", [], status="error"),
            sample("52", [{"name": "pppoe-out1", "running": False}]),
            sample("53", [], status="empty"),
            sample("54", [{"name": "pppoe-out1", "running": True}]),
            sample("55", [{"name": "pppoe-out1", "running": False}], truncated=True),
        ]
        transitions, total = detect_wan_transitions("pppoe_clients", samples, start=START, limit=10)
        self.assertEqual(total, 1)
        self.assertEqual(transitions[0]["señal"], "pppoe_dejo_de_estar_activo")
        self.assertTrue(transitions[0]["cobertura_incompleta"])
        self.assertEqual(transitions[0]["desde"], "2026-12-10T14:50:00Z")
        self.assertEqual(transitions[0]["hasta"], "2026-12-10T14:52:00Z")

    def test_routes_distinguish_absence_inactivity_recovery_and_gateway_change(self):
        route = lambda gateway, active: [{"dst_address": "0.0.0.0/0", "gateway": gateway,
                                          "active": active}]
        samples = [sample("50", route("192.0.2.1", True)), sample("51", []),
                   sample("52", route("192.0.2.1", False)),
                   sample("53", route("192.0.2.1", True), gap=90),
                   sample("54", route("192.0.2.2", True)),
                   sample("55", route("192.0.2.2", False))]
        transitions, _ = detect_wan_transitions("routes", samples, start=START, limit=10)
        self.assertEqual([item["señal"] for item in transitions],
                         ["ruta_por_defecto_ausente", "ruta_por_defecto_activa",
                          "gateway_por_defecto_modificado", "ruta_por_defecto_inactiva"])
        self.assertTrue(transitions[1]["cobertura_incompleta"])
        self.assertFalse(transitions[0]["cobertura_incompleta"])

    def test_dns_change_is_configuration_only_and_excludes_unlisted_fields(self):
        samples = [sample("50", [{"servers": "9.9.9.9", "dynamic_servers": "", "doh_enabled": False,
                                   "use_doh_server": "https://private-token.example/dns"}]),
                   sample("51", [{"servers": "1.1.1.1", "dynamic_servers": "", "doh_enabled": True,
                                   "use_doh_server": "https://private-token.example/other"}])]
        transitions, total = detect_wan_transitions("dns_settings", samples, start=START, limit=10)
        self.assertEqual(total, 1)
        self.assertEqual(transitions[0]["señal"], "configuracion_dns_modificada")
        self.assertEqual(transitions[0]["actual"], {"servers": "1.1.1.1", "doh_enabled": True})
        self.assertNotIn("private-token", json.dumps(transitions))


if __name__ == "__main__":
    unittest.main()
