"""Check local rule fixtures and XML shape; the manager engine is tested separately."""

import json
import re
import unittest
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path

from models.mikrotik_log import MikroTikLogEvent
from services.mikrotik_wazuh import wazuh_json_preview


ROOT = Path(__file__).resolve().parents[2]
RULES = ROOT / "wazuh/rules/netshield_mikrotik_rules.xml"
CASES = ROOT / "wazuh/tests/mikrotik_cases.json"


class MikroTikWazuhRuleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.group = ET.parse(RULES).getroot()
        cls.rules = cls.group.findall("rule")
        cls.cases = json.loads(CASES.read_text(encoding="utf-8"))

    def test_rule_ids_and_parent_are_installable_shape(self):
        self.assertEqual(self.group.tag, "group")
        self.assertIn("mikrotik", self.group.attrib["name"].split(","))
        ids = [int(rule.attrib["id"]) for rule in self.rules]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(set(ids), {110500, 110501, 110502, 110503, 110504})
        parent = self.rules[0]
        self.assertEqual(parent.attrib["level"], "0")
        self.assertEqual(parent.findtext("decoded_as"), "json")
        for rule in self.rules[1:]:
            self.assertEqual(rule.findtext("if_sid"), "110500")
            self.assertGreater(int(rule.attrib["level"]), 0)
        for rule in self.rules:
            for field in rule.findall("field"):
                self.assertEqual(field.attrib["type"], "pcre2")
                re.compile(field.text)

    def test_samples_match_expected_rule_and_exporter_payload(self):
        names = [case["name"] for case in self.cases]
        self.assertEqual(len(names), len(set(names)))
        self.assertGreaterEqual(len(self.cases), 10)
        children = self.rules[1:]
        for case in self.cases:
            with self.subTest(case=case["name"]):
                event = case["event"]
                self.assertEqual(event["router"], "192.0.2.1:8728")
                self.assertEqual(event.get("srcip"), wazuh_json_preview(self._model(event)).get("srcip"))
                if event["integration"] == "netshield_mikrotik":
                    self.assertEqual(event, wazuh_json_preview(self._model(event)))

                parent_matches = self._matches(self.rules[0], event)
                matches = [int(rule.attrib["id"]) for rule in children
                           if parent_matches and self._matches(rule, event)]
                expected = case["expected_rule_id"]
                self.assertEqual(matches, [] if expected is None else [expected])

    @staticmethod
    def _matches(rule, event):
        return all(re.search(field.text, str(event.get(field.attrib["name"], "")))
                   for field in rule.findall("field"))

    @staticmethod
    def _model(event):
        timestamp = lambda value: datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
        return MikroTikLogEvent(router_key=event["router"], sequence=event["sequence"],
                                router_log_id=event["router_log_id"], fingerprint="fixture",
                                raw_time=event["router_time"], occurred_at=timestamp(event["occurred_at"]),
                                received_at=timestamp(event["received_at"]), topics=event["topics"],
                                message=event["message"], raw_json=json.dumps(event))


if __name__ == "__main__":
    unittest.main()
