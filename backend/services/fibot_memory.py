"""Searchable evidence index for past Fibot investigations."""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from datetime import datetime

from pydantic import Field
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError

from database import async_session_factory
from models.fibot import FibotAttachment, FibotChat, FibotMemory, FibotTurn
from services.fibot_queries import Arguments


class MemorySearch(Arguments):
    query: str = Field(min_length=3, max_length=500)
    ip: str | None = None
    limit: int = Field(5, ge=1, le=10)


def normalize(value: str) -> str:
    return "".join(c for c in unicodedata.normalize("NFKD", value.lower())
                   if not unicodedata.combining(c))


def ips_in(value: str) -> list[str]:
    found = []
    for token in re.findall(r"[0-9a-fA-F:.]{3,45}", value):
        try:
            found.append(str(ipaddress.ip_address(token)))
        except ValueError:
            pass
    return sorted(set(found))


def index_turn(turn: FibotTurn, attachments=()) -> FibotMemory:
    facts = []
    for item in turn.results or []:
        if not isinstance(item, dict):
            continue
        fact = {key: item.get(key) for key in
                ("source", "resource", "group", "query", "window", "total_documents", "scope", "notice")
                if item.get(key) is not None}
        info = item.get("provenance")
        if info:
            fact["effective_agents"] = info["agents"]
            fact["queried_at"] = info["queried_at"]
            fact["status"] = info["status"]
        if item.get("sources"):
            fact.pop("total_documents", None)
            fact["sources"] = [{"name": s["name"], "status": s["status"],
                                "total_documents": s.get("verified_total", s.get("total_documents"))
                                if s["status"] not in {"error", "not_checked", "not_applicable"} else None}
                               for s in item["sources"]]
        if fact.get("status") == "not_checked":
            fact.pop("total_documents", None)
        facts.append(fact)
    visual_text = " ".join(attachment.extracted_text for attachment in attachments if attachment.extracted_text)
    if visual_text:
        facts.append({"source": "image", "extracted_text": visual_text[:2000],
                      "note": "Observación visual; requiere comprobación operativa"})
    return FibotMemory(turn_id=turn.id, chat_id=turn.chat_id, created=turn.created,
                       question_normalized=normalize(turn.prompt), agents=turn.agents,
                       ip_refs=ips_in(turn.prompt + " " + visual_text + " " +
                                      " ".join(str(item.get("ip", "")) for item in (turn.results or []) if isinstance(item, dict))),
                       facts=facts, status=turn.status)


async def backfill_memory() -> None:
    """Index existing completed turns without changing their saved evidence."""
    while True:
        async with async_session_factory() as db:
            rows = (await db.scalars(select(FibotTurn).outerjoin(FibotMemory,
                FibotMemory.turn_id == FibotTurn.id).where(FibotMemory.turn_id.is_(None),
                FibotTurn.status.in_(["done", "partial"]))
                .order_by(FibotTurn.id).limit(200))).all()
            if not rows:
                return
            ids = [turn.id for turn in rows]
            attachments = (await db.scalars(select(FibotAttachment).where(FibotAttachment.turn_id.in_(ids)))).all()
            protected_chats = set()
            for chat_id in {turn.chat_id for turn in rows}:
                claimed = await db.execute(update(FibotChat).where(FibotChat.id == chat_id,
                    FibotChat.deleting == False).values(deleting=False))  # noqa: E712
                if claimed.rowcount == 1:
                    protected_chats.add(chat_id)
            db.add_all(index_turn(turn, [item for item in attachments if item.turn_id == turn.id])
                       for turn in rows if turn.chat_id in protected_chats)
            try:
                await db.commit()
            except IntegrityError:
                await db.rollback()  # Another worker indexed the same batch.


def _window_seconds(fact: dict) -> float | None:
    window = fact.get("window") or {}
    bounds = next(iter(window.values()), {}) if isinstance(window, dict) else {}
    try:
        return (datetime.fromisoformat(bounds["lt"]) - datetime.fromisoformat(bounds["gte"])).total_seconds()
    except (KeyError, TypeError, ValueError):
        return None


def _window_bounds(fact: dict) -> tuple[datetime, datetime] | None:
    window = fact.get("window") or {}
    bounds = next(iter(window.values()), {}) if isinstance(window, dict) else {}
    try:
        return datetime.fromisoformat(bounds["gte"]), datetime.fromisoformat(bounds["lt"])
    except (KeyError, TypeError, ValueError):
        return None


def _signature(fact: dict) -> tuple:
    query = fact.get("query") or {}
    if not isinstance(query, dict):
        query = {}
    stable = tuple(sorted((key, str(value)) for key, value in query.items()
                          if key not in {"start", "end", "period"}))
    return fact.get("source"), fact.get("resource"), fact.get("group"), stable


async def search(query: MemorySearch, agents: list[str], before: datetime) -> dict:
    if query.ip:
        try:
            ip = str(ipaddress.ip_address(query.ip))
        except ValueError as exc:
            raise ValueError("IP inválida para búsqueda histórica") from exc
    else:
        ip = None
    words = {word for word in re.findall(r"[a-z0-9]{3,}", normalize(query.query))
             if word not in {"para", "como", "esto", "esta", "hace", "tengo", "hubo", "habia", "misma", "antes"}}
    ranked = []
    async with async_session_factory() as db:
        stream = await db.stream_scalars(select(FibotMemory).where(
            FibotMemory.created < before.isoformat(), FibotMemory.status.in_(["done", "partial"]))
            .order_by(FibotMemory.created.desc()))
        async for row in stream:
            if ip and ip not in row.ip_refs:
                continue
            overlap = len(words.intersection(set(re.findall(r"[a-z0-9]{3,}", row.question_normalized))))
            score = overlap * 2 + (8 if ip else 0) + (2 if row.agents == agents else 0)
            if words and score == 0:
                continue
            ranked.append((score, row))
            ranked.sort(key=lambda item: (item[0], item[1].created), reverse=True)
            del ranked[query.limit:]
    chosen = [row for _, row in ranked]
    items = [{"chat_id": row.chat_id, "turn_id": row.turn_id, "created": row.created,
              "pregunta": row.question_normalized, "agentes": row.agents,
              "mismo_alcance": row.agents == agents, "estado": row.status,
              "hechos_guardados": row.facts} for row in chosen]
    comparisons = []
    for newer in chosen:
        for older in chosen:
            if newer.created <= older.created or newer.agents != older.agents:
                continue
            for left in newer.facts:
                for right in older.facts:
                    if left.get("effective_agents", newer.agents) != right.get("effective_agents", older.agents):
                        continue
                    a, b = left.get("total_documents"), right.get("total_documents")
                    if (left.get("source") not in {"alerts", "archives"} or
                        not isinstance(a, int) or not isinstance(b, int) or _signature(left) != _signature(right)):
                        continue
                    duration = _window_seconds(left)
                    if duration is None or duration != _window_seconds(right):
                        continue
                    newer_bounds, older_bounds = _window_bounds(left), _window_bounds(right)
                    if not newer_bounds or not older_bounds or newer_bounds[0] < older_bounds[1]:
                        continue
                    comparisons.append({"nuevo_turno": newer.turn_id, "anterior_turno": older.turn_id,
                                        "metrica": "total_documents", "nuevo": a, "anterior": b,
                                        "diferencia": a-b, "fuente": left.get("source"),
                                        "ventana_segundos": duration})
    return {"source": "history", "resource": "past_investigations", "rows": items,
            "total_documents": len(items), "comparaciones_compatibles": comparisons[:10],
            "notice": "Antecedentes guardados; una pregunta previa no prueba que el hecho ocurriera. Comprobar vigencia en la fuente."}


async def investigation_context(db, turn, plan):
    """Only reuse structured, reviewed paths from compatible turns in this conversation."""
    from models.fibot import FibotFeedback
    from services.fibot_planner import REVIEW_AGE, compatible

    context = {}
    resume_of = (turn.investigation or {}).get("resume_of")
    if resume_of:
        origin = await db.get(FibotTurn, resume_of)
        if (not origin or origin.chat_id != turn.chat_id or origin.agents != turn.agents
                or (origin.investigation or {}).get("spec") != plan):
            raise ValueError("El plan original cambió. Iniciá una investigación nueva.")
        # A result may be durable just before its checkpoint. Explicitly rejected rows are retried.
        rejected = {key for key, task in origin.investigation.get("tasks", {}).items() if task.get("issue")}
        context.update(resume_of=resume_of, rejected=rejected,
                       saved=[r for r in origin.results if r.get("operation") not in rejected])
    cutoff = (datetime.fromisoformat(turn.created) - REVIEW_AGE).isoformat()
    rows = (await db.execute(select(FibotTurn.id, FibotTurn.agents, FibotTurn.investigation, FibotTurn.created)
        .where(FibotTurn.chat_id == turn.chat_id, FibotTurn.id < turn.id, FibotTurn.status == "done",
               FibotTurn.created >= cutoff, FibotTurn.created <= turn.created)
        .order_by(FibotTurn.id.desc()).limit(40))).all()
    matches = [row for row in rows if row.agents == turn.agents and row.investigation
               and not row.investigation.get("pending") and compatible(row.investigation.get("spec"), plan)]
    if not matches:
        return context
    context["antecedent"] = {"turn": matches[0].id, "created": matches[0].created,
                             "window": matches[0].investigation["spec"]["window"],
                             "totals": matches[0].investigation.get("totals", {})}
    votes = (await db.scalars(select(FibotFeedback).where(
        FibotFeedback.turn_id.in_([row.id for row in matches])))).all()
    approved = {v.turn_id for v in votes if v.review_status == "reevaluado" and v.rating == "up" and v.updated >= cutoff}
    approved -= {v.turn_id for v in votes if v.rating == "down"}
    for row in matches:
        if row.id in approved:
            keys = [key for key, t in row.investigation["tasks"].items()
                    if t.get("status") == "verified" and t.get("round", 0) > 1 and t.get("evidence")]
            if keys:
                context.update(reviewed=row.id, procedure=keys)
                break
    return context
