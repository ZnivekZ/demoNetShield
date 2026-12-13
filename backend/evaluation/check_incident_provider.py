"""Optional Groq smoke test for incident tool selection, using synthetic questions.

This makes one provider call. It never invokes RouterOS, Wazuh or the NetShield
database. Run from backend/ with an existing GROQ_API_KEY configuration.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from datetime import datetime
from pathlib import Path

from openai import APIConnectionError, APIStatusError, AsyncOpenAI

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from config import get_settings
from services.fibot import first_request
from services.fibot_incident_policy import relative_window_arguments
from services.fibot_mikrotik_incident import MikroTikIncidentInvestigation, incident_bounds
from services.groq_service import GROQ_BASE_URL


CASES = Path(__file__).with_name("mikrotik_incident_cases.json")


async def check(case_id: str) -> int:
    catalog = json.loads(CASES.read_text(encoding="utf-8"))
    case = next((item for item in catalog["cases"] if item["id"] == case_id), None)
    if not case or not case["forced"]:
        raise ValueError("Elegí un caso del catálogo que requiera investigar_incidente_mikrotik")
    settings = get_settings()
    if not settings.groq_api_key:
        raise ValueError("GROQ_API_KEY no está configurada")
    anchor = datetime.fromisoformat(catalog["anchor"])
    request, _, _ = first_request(case["prompt"], [], anchor, [])
    try:
        async with AsyncOpenAI(api_key=settings.groq_api_key, base_url=GROQ_BASE_URL,
                               max_retries=0, timeout=45) as client:
            response = await client.chat.completions.create(**request)
    except APIStatusError as exc:
        print(f"No se pudo verificar al proveedor: Groq devolvió HTTP {exc.status_code}.")
        return 2
    except APIConnectionError:
        print("No se pudo verificar al proveedor: conexión con Groq no disponible.")
        return 2
    calls = response.choices[0].message.tool_calls or []
    if len(calls) != 1 or calls[0].function.name != "investigar_incidente_mikrotik":
        print("FALLÓ: el proveedor no pidió la herramienta de incidente")
        return 1
    raw = json.loads(calls[0].function.arguments)
    override = relative_window_arguments(case["prompt"], anchor)
    effective = {**{key: raw[key] for key in ("limit",) if key in raw}, **override} if override else raw
    query = MikroTikIncidentInvestigation.model_validate(effective)
    window = [point.isoformat() for point in incident_bounds(query, anchor)]
    if case.get("expected_window") and window != case["expected_window"]:
        print(f"FALLÓ: ventana efectiva {window}; esperada {case['expected_window']}")
        return 1
    print(f"OK {case_id}: herramienta=investigar_incidente_mikrotik, ventana={window}, "
          f"argumentos_del_modelo_corregidos={bool(override and raw != effective)}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", default="cut_5m", help="ID del caso del catálogo")
    args = parser.parse_args()
    return asyncio.run(check(args.case))


if __name__ == "__main__":
    raise SystemExit(main())
