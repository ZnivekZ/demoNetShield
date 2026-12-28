"""Run from backend with python -m evaluation.evaluate_fibot. No network or live credentials required."""
import argparse
import asyncio
import hashlib
import json
import os
import re
from datetime import timedelta
from pathlib import Path
from time import perf_counter
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

if __name__ == "__main__":
    os.environ.update(JWT_SECRET_KEY="isolated-fibot-evaluation-key-offline", DATABASE_URL="sqlite+aiosqlite:///:memory:",
                      GROQ_API_KEY="", CLOUDFLARE_API_TOKEN="")

from evaluation.fibot_replay import ANCHOR, Replay
from services.fibot_catalog import HARNESS_VERSION

CASES = Path(__file__).with_name("fibot_cases.json")


class Expected(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Literal["done", "partial"] = "done"
    tools: list[str]
    scope: list[str]
    sources: list[str]
    index_queries: int = Field(1, ge=1)
    coverage: dict[str, tuple[str, int | None]] | None = None
    minutes: int | None = Field(None, gt=0)
    total: int | None = Field(None, ge=0)
    contains: list[str] = Field(min_length=1)
    excludes: list[str] = []
    clarification: bool = False


class Case(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(pattern=r"^[a-z0-9-]+$")
    question: str = Field(min_length=1)
    agents: list[str]
    previous: str | None = None
    scenario: Literal["normal", "empty", "unavailable", "untrusted", "rule", "clarify", "correlation"] = "normal"
    expected: Expected
    known_failures: list[Literal["window", "scope", "sources", "tools"]] = []


def reviewed_case(export):
    if export.get("review_status") not in {"revisado", "cambio_aplicado", "reevaluado"} or export.get("review_required") is not False:
        raise ValueError("Falta revisar y aprobar el caso anonimizado")
    case = Case.model_validate(export["regression"])
    if case.id != export["id"] or case.known_failures:
        raise ValueError("El caso debe conservar su ID y exigir todas las comprobaciones")
    return case


def checks(case, replay, status, answer):
    expected = case.expected
    scopes = [agents for agents, _ in replay.queries]
    expected_scopes = [expected.scope] * expected.index_queries if expected.scope else []
    actual = {
        "status": status == expected.status,
        "tools": replay.tools == expected.tools,
        "sources": [r["source"] for r in replay.results] == expected.sources,
        "scope": scopes == expected_scopes and set(expected.scope) <= set(case.agents),
        "answer": all(part in answer for part in expected.contains) and not any(part in answer for part in expected.excludes),
    }
    if expected.minutes is not None:
        bounds = {"gte": (ANCHOR - timedelta(minutes=expected.minutes)).isoformat(), "lt": ANCHOR.isoformat()}
        actual["window"] = [window for _, window in replay.queries] == [bounds] * expected.index_queries
    if expected.coverage is not None:
        actual["coverage"] = {s["name"]: (s["status"], s["total_documents"])
                              for result in replay.results for s in result.get("sources", [])} == expected.coverage
    if expected.total is not None:
        number = re.search(r"(?<!\d)(\d+) (?:alertas?|entradas?|hallazgos?)\b", answer)
        actual["number"] = (len(replay.results) == 1 and replay.results[0]["total_documents"] == expected.total
                            and number is not None and int(number[1]) == expected.total)
    return actual


async def evaluate(case):
    started = perf_counter()
    replay = Replay(case)
    status, answer = await replay.run()
    scores = checks(case, replay, status, answer)
    failures = sorted(key for key, ok in scores.items() if not ok)
    return {"id": case.id, "passed": not failures, "checks": scores, "failures": failures,
            "unexpected": failures != sorted(case.known_failures),
            "resolved": not failures and status == "done" and not case.expected.clarification,
            "simulated_model": bool(replay.model_calls), "index_queries": len(replay.queries),
            "elapsed_ms": round((perf_counter() - started) * 1000, 2)}


async def run(cases):
    if not cases or len({case.id for case in cases}) != len(cases):
        raise ValueError("Se requieren casos con identificadores únicos")
    results = [await evaluate(case) for case in cases]
    sample = json.dumps([c.model_dump(exclude={"known_failures"}) for c in cases], sort_keys=True)
    signature = hashlib.sha256(sample.encode() + Path(__file__).with_name("fibot_replay.py").read_bytes()).hexdigest()
    metrics = {}
    for key in ("scope", "number", "window", "sources", "coverage"):
        values = [r["checks"][key] for r in results if key in r["checks"]]
        metrics[key] = {"correct": sum(values), "evaluated": len(values)}
    modes = {}
    for simulated, mode in ((False, "direct"), (True, "simulated_model")):
        sample_cases = [r for r in results if r["simulated_model"] == simulated]
        modes[mode] = {"passed": sum(r["passed"] for r in sample_cases), "evaluated": len(sample_cases)}
    return {"modes": modes, "version": HARNESS_VERSION, "suite": signature, "cases": results, "metrics": metrics,
            "passed": sum(r["passed"] for r in results), "evaluated": len(results),
            "resolved_without_clarification": sum(r["resolved"] for r in results),
            "offline_ms": round(sum(r["elapsed_ms"] for r in results), 2)}


def compare(report, baseline):
    if report["suite"] != baseline["suite"]:
        raise ValueError("Cambiaron las preguntas, las expectativas o el simulador. Repetí la referencia.")
    old = {r["id"]: r for r in baseline["cases"]}
    if set(old) != {r["id"] for r in report["cases"]}:
        raise ValueError("Referencia incompleta")
    return {"from": baseline["version"],
            "regressions": [r["id"] for r in report["cases"] if set(r["failures"]) - set(old[r["id"]]["failures"])],
            "improvements": [r["id"] for r in report["cases"] if set(old[r["id"]]["failures"]) - set(r["failures"])],
            "offline_ms_delta": round(report["offline_ms"] - baseline["offline_ms"], 2)}


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--feedback", type=Path, action="append", default=[])
    cli.add_argument("--output", type=Path)
    cli.add_argument("--baseline", type=Path)
    cli.add_argument("--strict", action="store_true")
    args = cli.parse_args()
    try:
        cases = [Case.model_validate(row) for row in json.loads(CASES.read_text())]
        cases.extend(reviewed_case(json.loads(path.read_text())) for path in args.feedback)
        report = asyncio.run(run(cases))
        if args.baseline:
            report["comparison"] = compare(report, json.loads(args.baseline.read_text()))
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        cli.error(str(error))
    if args.output:
        args.output.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    print(json.dumps({key: value for key, value in report.items() if key != "cases"}, ensure_ascii=False))
    for row in report["cases"]:
        if not row["passed"] or row["unexpected"]:
            print(row["id"], "inesperado" if row["unexpected"] else "conocido", row["failures"])
    return int(any(r["unexpected"] or (args.strict and not r["passed"]) for r in report["cases"])
               or bool(report.get("comparison", {}).get("regressions")))


if __name__ == "__main__":
    raise SystemExit(main())
