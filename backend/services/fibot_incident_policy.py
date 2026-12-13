"""Narrow routing and response checks for questions about observed router outages.

These guards cover explicit incident phrasing. Other questions retain Fibot's
normal tool selection; this is not a general natural-language date parser.
"""

from __future__ import annotations

import re
import unicodedata
from datetime import datetime, timedelta


_TARGET = re.compile(r"\b(?:internet|mikrotik|router|enlace|interfaz|link)\b")
_INCIDENT = re.compile(r"\b(?:cort\w*|caid\w*|cayo|sin internet|reinici\w*|reboot\w*|fall\w*)\b")
_INVESTIGATION = re.compile(r"\b(?:que paso|por que|investig\w*|revis\w*|diagnostic\w*|hace \d+|ayer|hoy)\b")
_EXPLANATION = re.compile(r"\bcomo configur\w*\b")
_AGO = re.compile(r"\bhace\s+(\d{1,5})\s+(minutos?|horas?)\b")
_LAST = re.compile(r"\bultim[oa]s?\s+(\d{1,5})\s+(minutos?|horas?)\b")
_CAUSE = re.compile(r"\b(?:se debio a(?:l)?|se debe a(?:l)?|se produjo por|se origino por|fue causad[oa] por|"
                    r"fue provocad[oa] por|la causa fue|fue por|lo causo|causo el corte|provoco el corte|"
                    r"se corto.{0,35}porque)\b")
_QUALIFIER = re.compile(r"\b(?:podria|posiblemente|probablemente|tal vez|quizas|hipotesis|parece|"
                        r"no se sabe si|no sabemos si|no puedo afirmar que|no podemos afirmar que|"
                        r"no puedo confirmar (?:que|si)|no se puede confirmar (?:que|si)|"
                        r"sin evidencia de que)\b")
_NO_OUTAGE = re.compile(r"\b(?:no (?:hubo|ocurrio|se produjo|se registro) (?:ningun? |una? )?"
                        r"(?:corte|caida)(?: de internet)?|"
                        r"(?:internet|la conexion) (?:no se corto|estuvo (?:estable|funcionando) todo el tiempo))\b")
_DNS_WORKS = re.compile(r"\b(?:(?:el |los )?dns (?:funciona|funciono|responde|respondio|resuelve|resolvio|"
                        r"esta operativo|estaba operativo)|la resolucion dns (?:funciona|funciono))\b")
_WAZUH_ZERO = re.compile(r"\b(?:wazuh no (?:registro|detecto|reporto) alertas|"
                         r"no (?:hubo|hay|se registraron) alertas (?:en )?wazuh)\b")
_EXACT_CHANGE = re.compile(r"\b(?:exactamente|justo) a las \d{1,2}:\d{2}\b")
_CHANGE_VERB = re.compile(r"\b(?:cayo|se cayo|perdio|dejo de|cambio|se recupero|desaparecio|volvio)\b")
_WAN_NAME = re.compile(r"\b(?:dhcp|pppoe|ruta|gateway|dns)\b")
_CURRENT_AS_HISTORY = re.compile(r"\b(?:como|porque|dado que).{0,100}\b(?:ahora|actualmente)\b"
                                 r".{0,100}\b(?:durante el corte|hace \d+ minutos?|en ese momento)\b")


def normalized(text: str) -> str:
    text = text.lower().translate(str.maketrans("‐‑‒–—−", "------"))
    return "".join(char for char in unicodedata.normalize("NFKD", text)
                   if not unicodedata.combining(char))


def is_outage_investigation(prompt: str) -> bool:
    text = normalized(prompt)
    return bool(_TARGET.search(text) and _INCIDENT.search(text) and _INVESTIGATION.search(text)
                and not _EXPLANATION.search(text))


def relative_window_arguments(prompt: str, anchor: datetime) -> dict | None:
    """Resolve numeric Spanish relative time from the server's turn anchor."""
    if anchor.tzinfo is None:
        raise ValueError("La hora de referencia requiere zona horaria")
    text = normalized(prompt)
    for pattern, centered in ((_AGO, True), (_LAST, False)):
        match = pattern.search(text)
        if match is None:
            continue
        value = int(match.group(1)) * (60 if match.group(2).startswith("hora") else 1)
        if not 1 <= value <= 43200:
            raise ValueError("El tiempo relativo debe estar entre 1 minuto y 30 días")
        return ({"incident_minutes_ago": value} if centered else
                {"start": (anchor - timedelta(minutes=value)).isoformat(), "end": anchor.isoformat()})
    return None


def has_unqualified_cause(answer: str) -> bool:
    """Flag explicit causal claims that do not carry a nearby qualifier."""
    for sentence in re.split(r"(?<=[.!?])\s+|\n+", normalized(answer)):
        for match in _CAUSE.finditer(sentence):
            preceding = sentence[max(0, match.start() - 55):match.start()]
            if not (_QUALIFIER.search(preceding) or re.search(r"\bno\s*$", preceding)):
                return True
    return False


def _asserts(text: str, pattern: re.Pattern) -> bool:
    for sentence in re.split(r"(?<=[.!?])\s+|\n+", normalized(text)):
        for match in pattern.finditer(sentence):
            preceding = sentence[max(0, match.start() - 80):match.start()]
            if not (_QUALIFIER.search(preceding) or re.search(r"\bno\s*$", preceding)):
                return True
    return False


def incident_answer_issue(answer: str, data: dict) -> str | None:
    """Catch a few unsupported assertions that matter for outage answers."""
    if has_unqualified_cause(answer):
        return "causa_no_confirmada"
    if _asserts(answer, _NO_OUTAGE):
        return "ausencia_de_corte_no_demostrada"
    if _asserts(answer, _DNS_WORKS):
        return "resolucion_dns_no_comprobada"
    wazuh_unchecked = any(source.get("name", "").startswith("Wazuh ·") and
                          source.get("status") in ("not_checked", "error") for source in data.get("sources", []))
    if wazuh_unchecked and _asserts(answer, _WAZUH_ZERO):
        return "wazuh_no_consultado"
    for sentence in re.split(r"(?<=[.!?])\s+|\n+", normalized(answer)):
        if _CURRENT_AS_HISTORY.search(sentence) and not _QUALIFIER.search(sentence):
            return "estado_actual_usado_como_historico"
    if any(signal.get("desde") and signal.get("hasta") for signal in data.get("signals", [])):
        for sentence in re.split(r"(?<=[.!?])\s+|\n+", normalized(answer)):
            if _EXACT_CHANGE.search(sentence) and _CHANGE_VERB.search(sentence) and _WAN_NAME.search(sentence):
                return "hora_de_cambio_no_demostrada"
    return None


def safe_incident_summary(data: dict) -> str:
    window = data["window"]["event_at"]
    signals = data.get("signals", [])
    observed = []
    selected = signals if len(signals) <= 5 else signals[:2] + signals[-3:]
    for signal in selected:
        label = signal["señal"].replace("_", " ")
        if signal.get("desde") and signal.get("hasta"):
            label += f" observado entre {signal['desde']} y {signal['hasta']}"
            if signal.get("cobertura_incompleta"):
                label += " (cobertura incompleta)"
        observed.append(label)
    observed = ", ".join(dict.fromkeys(observed))
    detail = f"Se registraron estas señales: {observed}." if observed else "No hay señales suficientes en la muestra consultada."
    unchecked = [source["name"] for source in data.get("sources", [])
                 if source["status"] in ("error", "not_checked", "partial")]
    coverage = (" Fuentes con cobertura parcial o sin verificar: " + ", ".join(unchecked) + ".") if unchecked else ""
    return (f"Ventana consultada: {window['gte']} a {window['lt']}. {detail} "
            "Las evidencias disponibles no confirman la causa del corte. Revisá la línea temporal y el estado actual."
            + coverage)


def incident_coverage_suffix(data: dict) -> str:
    """Attach source limitations from the tool result, regardless of model wording."""
    labels = {"partial": "parcial", "not_checked": "sin verificar", "error": "con error"}
    incomplete = []
    for source in data.get("sources", []):
        status = source.get("status")
        if status in labels:
            label = ("no consultada" if status == "not_checked" and
                     source["name"].startswith("Wazuh ·") else labels[status])
            incomplete.append(f"{source['name']} ({label})")
    if not incomplete:
        return ""
    shown = incomplete[:8]
    remainder = f"; y {len(incomplete) - 8} fuentes más" if len(incomplete) > 8 else ""
    return "\n\nCobertura de fuentes: " + "; ".join(shown) + remainder + "."
