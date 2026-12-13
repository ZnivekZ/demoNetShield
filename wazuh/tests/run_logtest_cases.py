"""Run the NetShield MikroTik samples against a Wazuh manager's real rule engine.

Install netshield_mikrotik_rules.xml on the manager first. This script changes no
manager configuration; wazuh-logtest loads the already installed rules.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path


CASES = Path(__file__).with_name("mikrotik_cases.json")
CUSTOM_ALERT_IDS = {110501, 110502, 110503, 110504}
PHASE_3_ID = re.compile(r"(?m)^\s*id: '(\d+)'\s*$")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--logtest", default="/var/ossec/bin/wazuh-logtest",
                        help="Path to wazuh-logtest on a Wazuh manager")
    args = parser.parse_args()
    cases = json.loads(CASES.read_text(encoding="utf-8"))
    failures = 0

    for case in cases:
        line = json.dumps(case["event"], ensure_ascii=False, separators=(",", ":"))
        try:
            result = subprocess.run([args.logtest], input=line + "\n", capture_output=True,
                                    text=True, timeout=30, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            print(f"No se pudo ejecutar wazuh-logtest: {exc}", file=sys.stderr)
            return 2
        if result.returncode != 0:
            print(f"FALLÓ {case['name']}: wazuh-logtest devolvió {result.returncode}\n"
                  f"{result.stdout}\n{result.stderr}", file=sys.stderr)
            failures += 1
            continue

        ids = [int(value) for value in PHASE_3_ID.findall(result.stdout)]
        actual = ids[-1] if ids else None
        expected = case["expected_rule_id"]
        passed = actual == expected if expected is not None else actual not in CUSTOM_ALERT_IDS
        print(f"{'OK' if passed else 'FALLÓ'} {case['name']}: regla={actual}, esperada={expected}")
        if not passed:
            print(result.stdout, file=sys.stderr)
            failures += 1

    print(f"{len(cases) - failures}/{len(cases)} casos correctos")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
