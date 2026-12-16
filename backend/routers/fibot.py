"""Chat privado de investigación y trazas persistentes."""
import asyncio
import httpx
import io
import json
import re
from datetime import datetime, timedelta, timezone
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, BackgroundTasks, Depends, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import Response
from PIL import Image, UnidentifiedImageError
from pydantic import BaseModel, Field, StringConstraints
from sqlalchemy import select, update, delete, func
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import defer

from database import async_session_factory
from models.fibot import FibotAttachment, FibotChat, FibotTurn, FibotView, FibotFeedback, FibotMemory, now_iso
from models.user import User
from routers.auth import get_current_user
from services.fibot import compact, execute, fibot_models, first_request, investigate, provider_quota, public_error
from services.fibot_queries import ART, DIMENSIONS, Search, clean, compile_search, index_search, result
from config import get_settings
from services.groq_usage import get_usage_status
from services.fibot_dictation import transcribe_clip
from services.wazuh_service import get_wazuh_service

router = APIRouter(prefix="/api/fibot", tags=["Fibot"])
Actor = Annotated[User, Depends(get_current_user)]
AgentID = Annotated[str, StringConstraints(pattern=r"^[0-9]{1,10}$")]
_active_turns: dict[int, asyncio.Task] = {}
_cancel_requested: set[int] = set()
CANCELLED_ANSWER = "Respuesta cancelada por el usuario."
CANCELLED_PARTIAL_ANSWER = "Respuesta cancelada por el usuario. Se conservaron los resultados parciales obtenidos."


def _cancelled_answer(has_results: bool) -> str:
    return CANCELLED_PARTIAL_ANSWER if has_results else CANCELLED_ANSWER


class Scope(BaseModel):
    agents: list[AgentID] = Field(default_factory=list, max_length=5000)


class NewTurn(Scope):
    request_id: UUID
    prompt: str = Field(min_length=1, max_length=12000)


Rating = Literal["up", "down"]


class TurnRating(BaseModel):
    rating: Rating | None
    reason: Literal["fuente_equivocada", "dato_incorrecto", "falto_informacion"] | None = None
    comment: str = Field(default="", max_length=2000)


async def owned(db, chat_id, owner):
    chat = await db.scalar(select(FibotChat).where(FibotChat.id == chat_id))
    if not chat:
        raise HTTPException(404, "Conversación no encontrada")
    return chat


async def claim_chat(db, chat_id: int) -> None:
    claimed = await db.execute(update(FibotChat).where(FibotChat.id == chat_id,
        FibotChat.deleting == False).values(deleting=False))  # noqa: E712
    if claimed.rowcount != 1:
        raise HTTPException(409, "La conversación se está borrando")


def display(turn, feedback=(), user_id=None):
    data = {key: getattr(turn, key) for key in
            ("id", "request_id", "prompt", "agents", "created", "answer", "status", "results")}
    votes = [{"id": f.id, "user_id": f.user_id, "rating": f.rating, "reason": f.reason,
              "comment": f.comment, "review_status": f.review_status, "review_note": f.review_note} for f in feedback]
    own = next((f for f in votes if f["user_id"] == user_id), {})
    return {**data, "rating": own.get("rating"), "rating_reason": own.get("reason"),
            "rating_comment": own.get("comment", ""), "feedback": votes}


async def stale(db, chat_id):
    cutoff = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
    await db.execute(update(FibotTurn).where(FibotTurn.chat_id == chat_id,
                     FibotTurn.status == "running", FibotTurn.created < cutoff)
                     .values(status="partial", answer="Turno interrumpido. Podés volver a preguntar."))


async def resolve_agents(prompt: str, selected: list[str]) -> list[str]:
    if selected:
        return sorted(set(selected))
    if not re.search(r"\b(?:todos? (?:los )?(?:agentes|servidores|servers)|cualquier (?:servidor|server|agente))\b",
                     prompt.lower()):
        return []
    try:
        rows = await get_wazuh_service().get_agents()
    except Exception as exc:
        raise HTTPException(503, "No se pudo obtener el alcance de todos los agentes Wazuh") from exc
    ids = sorted({str(row.get("id")) for row in rows if re.fullmatch(r"[0-9]{1,10}", str(row.get("id", "")))})
    if not ids:
        raise HTTPException(503, "No hay agentes disponibles para ese alcance")
    return ids[:5000]


@router.get("/chats")
async def chats(user: Actor):
    async with async_session_factory() as db:
        items = await db.scalars(select(FibotChat).order_by(FibotChat.id.desc()))
        return [{"id": c.id, "title": c.title} for c in items]


async def _delete_chats(db, ids: list[int]) -> None:
    if not ids:
        return
    changed = await db.execute(update(FibotChat).where(FibotChat.id.in_(ids),
        FibotChat.deleting == False).values(deleting=True))  # noqa: E712
    if changed.rowcount != len(ids):
        raise HTTPException(409, "Alguna conversación ya se está borrando")
    running = await db.scalar(select(FibotTurn.id).where(FibotTurn.chat_id.in_(ids),
                        FibotTurn.status == "running").limit(1))
    if running is not None:
        raise HTTPException(409, "Hay respuestas en curso; esperá a que terminen antes de borrar")
    turn_ids = select(FibotTurn.id).where(FibotTurn.chat_id.in_(ids))
    await db.execute(delete(FibotMemory).where(FibotMemory.turn_id.in_(turn_ids)))
    await db.execute(delete(FibotAttachment).where(FibotAttachment.turn_id.in_(turn_ids)))
    await db.execute(delete(FibotFeedback).where(FibotFeedback.turn_id.in_(turn_ids)))
    await db.execute(delete(FibotView).where(FibotView.turn_id.in_(turn_ids)))
    await db.execute(delete(FibotTurn).where(FibotTurn.chat_id.in_(ids)))
    await db.execute(delete(FibotChat).where(FibotChat.id.in_(ids)))


@router.delete("/chats/{chat_id}")
async def delete_chat(chat_id: int, user: Actor):
    async with async_session_factory() as db:
        await owned(db, chat_id, user.id)
        await _delete_chats(db, [chat_id])
        await db.commit()
    return {"deleted": 1}


@router.get("/chats/delete-preview")
async def delete_preview(user: Actor):
    async with async_session_factory() as db:
        ids = (await db.scalars(select(FibotChat.id).order_by(FibotChat.id))).all()
        running = await db.scalar(select(func.count()).select_from(FibotTurn).where(
            FibotTurn.chat_id.in_(ids), FibotTurn.status == "running")) if ids else 0
    return {"chat_ids": ids, "count": len(ids), "running": running, "shared": True}


class DeleteChats(BaseModel):
    chat_ids: list[int] = Field(min_length=1, max_length=10000)


@router.post("/chats/delete-selected")
async def delete_selected(body: DeleteChats, user: Actor):
    ids = sorted(set(body.chat_ids))
    async with async_session_factory() as db:
        existing = (await db.scalars(select(FibotChat.id).where(FibotChat.id.in_(ids)))).all()
        await _delete_chats(db, existing)
        await db.commit()
    return {"deleted": len(existing)}


@router.post("/transcriptions")
async def transcribe(request: Request, user: Actor):
    return {"text": await transcribe_clip(request, get_settings().groq_api_key)}


@router.put("/chats/{chat_id}/turns/{turn_id}/rating")
async def rate_turn(chat_id: int, turn_id: int, body: TurnRating, user: Actor):
    async with async_session_factory() as db:
        await owned(db, chat_id, user.id)
        await claim_chat(db, chat_id)
        status = await db.scalar(select(FibotTurn.status).where(FibotTurn.chat_id == chat_id, FibotTurn.id == turn_id))
        if status is None:
            raise HTTPException(404, "Turno no encontrado")
        if status == "running":
            raise HTTPException(409, "Esperá a que termine la respuesta")
        vote = await db.scalar(select(FibotFeedback).where(FibotFeedback.turn_id == turn_id, FibotFeedback.user_id == user.id))
        if body.rating is None:
            if vote:
                await db.delete(vote)
        else:
            if vote is None:
                vote = FibotFeedback(turn_id=turn_id, user_id=user.id)
                db.add(vote)
            vote.rating = body.rating
            vote.reason = body.reason if body.rating == "down" else None
            vote.comment = clean(body.comment.strip())
            vote.updated = now_iso()
            vote.review_status = "pendiente"
        await db.commit()
        return {"rating": body.rating}


@router.get("/ratings")
async def rated_turns(rating: Rating, user: Actor, before: int | None = None):
    page_size = 25
    query = (select(FibotFeedback, FibotTurn).join(FibotTurn, FibotFeedback.turn_id == FibotTurn.id)
             .where(FibotFeedback.rating == rating))
    if before is not None:
        query = query.where(FibotFeedback.id < before)
    async with async_session_factory() as db:
        rows = (await db.execute(query.order_by(FibotFeedback.id.desc()).limit(page_size + 1))).all()
    items = [{"id": t.id, "chat_id": t.chat_id, "prompt": t.prompt, "created": t.created,
              "feedback_id": f.id, "user_id": f.user_id, "reason": f.reason, "comment": f.comment,
              "review_status": f.review_status, "review_note": f.review_note} for f, t in rows[:page_size]]
    return {"items": items, "next": rows[page_size - 1][0].id if len(rows) > page_size else None}


class ReviewFeedback(BaseModel):
    status: Literal["pendiente", "revisado", "cambio_aplicado", "reevaluado"]
    note: str = Field(default="", max_length=2000)


@router.put("/ratings/{feedback_id}/review")
async def review_feedback(feedback_id: int, body: ReviewFeedback, user: Actor):
    async with async_session_factory() as db:
        vote = await db.get(FibotFeedback, feedback_id)
        if vote is None:
            raise HTTPException(404, "Valoración no encontrada")
        chat_id = await db.scalar(select(FibotTurn.chat_id).where(FibotTurn.id == vote.turn_id))
        if chat_id is None:
            raise HTTPException(404, "Conversación no encontrada")
        await claim_chat(db, chat_id)
        vote.review_status, vote.review_note, vote.updated = body.status, clean(body.note), now_iso()
        await db.commit()
    return {"status": body.status}


@router.get("/ratings/{feedback_id}/evaluation")
async def export_feedback(feedback_id: int, user: Actor):
    async with async_session_factory() as db:
        vote = await db.get(FibotFeedback, feedback_id)
        if vote is None:
            raise HTTPException(404, "Valoración no encontrada")
        turn = await db.get(FibotTurn, vote.turn_id)
        return {"id": f"feedback-{vote.id}", "question": turn.prompt, "expected_sources": [], "required_points": [],
                "review_required": True, "feedback": vote.comment, "reason": vote.reason,
                "observed_answer": turn.answer,
                "observed_sources": [r for r in turn.results if r.get("source") == "documentation"]}


@router.post("/chats", status_code=201)
async def new_chat(user: Actor):
    async with async_session_factory() as db:
        c = FibotChat(owner_id=user.id, title="Nueva investigación")
        db.add(c)
        await db.commit()
        return {"id": c.id, "title": c.title}


@router.get("/chats/{chat_id}")
async def read_chat(chat_id: int, user: Actor):
    async with async_session_factory() as db:
        await owned(db, chat_id, user.id)
        cutoff = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
        interrupted = await db.scalar(select(FibotTurn.id).where(
            FibotTurn.chat_id == chat_id, FibotTurn.status == "running", FibotTurn.created < cutoff))
        if interrupted:
            await stale(db, chat_id)
            await db.commit()
        turns = await db.scalars(select(FibotTurn).options(defer(FibotTurn.steps)).where(FibotTurn.chat_id == chat_id).order_by(FibotTurn.id))
        turns = list(turns)
        votes = (await db.scalars(select(FibotFeedback).where(FibotFeedback.turn_id.in_([t.id for t in turns])))).all()
        attachments = (await db.execute(select(FibotAttachment.id, FibotAttachment.turn_id,
            FibotAttachment.filename, FibotAttachment.mime, FibotAttachment.extracted_text).where(
            FibotAttachment.turn_id.in_([t.id for t in turns])))).all() if turns else []
        return [{**display(turn, [f for f in votes if f.turn_id == turn.id], user.id),
                 "attachments": [{"id": a.id, "filename": a.filename, "mime": a.mime,
                                  "extracted_text": a.extracted_text}
                                 for a in attachments if a.turn_id == turn.id]} for turn in turns]


@router.get("/chats/{chat_id}/attachments/{attachment_id}")
async def read_attachment(chat_id: int, attachment_id: int, user: Actor):
    async with async_session_factory() as db:
        await owned(db, chat_id, user.id)
        attachment = await db.get(FibotAttachment, attachment_id)
        if attachment is None or await db.scalar(select(FibotTurn.chat_id).where(FibotTurn.id == attachment.turn_id)) != chat_id:
            raise HTTPException(404, "Imagen no encontrada")
        return Response(attachment.content, media_type=attachment.mime,
                        headers={"Cache-Control": "private, no-store", "X-Content-Type-Options": "nosniff"})


@router.get("/chats/{chat_id}/turns/{turn_id}/trace")
async def trace(chat_id: int, turn_id: int, user: Actor):
    async with async_session_factory() as db:
        await owned(db, chat_id, user.id)
        steps = await db.scalar(select(FibotTurn.steps).where(FibotTurn.id == turn_id, FibotTurn.chat_id == chat_id))
        if steps is None:
            raise HTTPException(404, "Turno no encontrado")
        return steps


async def recent_history(db, chat_id, agents, before=None):
    stmt = select(FibotTurn).options(defer(FibotTurn.steps)).where(FibotTurn.chat_id == chat_id)
    if before is not None:
        stmt = stmt.where(FibotTurn.id < before)
    previous = await db.scalars(stmt.order_by(FibotTurn.id.desc()).limit(6))
    history = []
    for t in reversed(previous.all()):
        same = t.agents == agents
        results = [compact(r, 10) for r in t.results[-3:] if same or r.get("source") == "documentation"]
        if t.status == "cancelled" and not results:
            continue
        if not same and t.agents and not results:
            continue
        history.append({"turno": t.id, "pregunta": t.prompt,
                        "respuesta": t.answer[:4000] if same or not t.agents else "Alcance distinto; consultar nuevamente.",
                        "estado": t.status, "resultados": results})
    return history[-3:]


@router.post("/chats/{chat_id}/context")
async def context(chat_id: int, body: Scope, user: Actor):
    agents = sorted(set(body.agents))
    async with async_session_factory() as db:
        await owned(db, chat_id, user.id)
        recent = await recent_history(db, chat_id, agents)
    _, included, estimate = first_request("", agents, datetime.now(timezone.utc), recent)
    return {"included": len(included), "trimmed": len(included) < len(recent), "estimate": estimate}


async def run(turn_id: int, saved_query: dict | None = None):
    try:
        async with async_session_factory() as db:
            turn = await db.get(FibotTurn, turn_id)
            if turn is None or turn.status != "running" or turn_id in _cancel_requested:
                return
            history = await recent_history(db, turn.chat_id, turn.agents, before=turn.id)
            attachments = (await db.scalars(select(FibotAttachment).where(FibotAttachment.turn_id == turn_id))).all()
            current_images = bool(attachments)
            if not attachments and re.search(r"\b(imagen|captura|foto|gráfico|grafico)\b", turn.prompt.lower()):
                attachments = (await db.scalars(select(FibotAttachment).join(
                    FibotTurn, FibotAttachment.turn_id == FibotTurn.id).where(
                    FibotTurn.chat_id == turn.chat_id, FibotTurn.id < turn.id)
                    .order_by(FibotTurn.id.desc(), FibotAttachment.id).limit(3))).all()

            async def step(label, data):
                if turn_id in _cancel_requested:
                    raise asyncio.CancelledError()
                safe = clean(data)
                if "devtools" in safe:
                    path, body = safe["devtools"].split("\n", 1)
                    safe["devtools"] = path + "?allow_no_indices=false&allow_partial_search_results=false\n" + body
                new_steps = [*turn.steps, {"label": label, "at": now_iso(), "data": safe}]
                changed = await db.execute(
                    update(FibotTurn)
                    .where(FibotTurn.id == turn_id, FibotTurn.status == "running")
                    .values(steps=new_steps)
                )
                if changed.rowcount != 1:
                    await db.rollback()
                    raise asyncio.CancelledError()
                turn.steps = new_steps
                await db.commit()

            async def save(data):
                if turn_id in _cancel_requested:
                    raise asyncio.CancelledError()
                new_results = [*turn.results, data]
                changed = await db.execute(
                    update(FibotTurn)
                    .where(FibotTurn.id == turn_id, FibotTurn.status == "running")
                    .values(results=new_results)
                )
                if changed.rowcount != 1:
                    await db.rollback()
                    raise asyncio.CancelledError()
                turn.results = new_results
                await db.commit()

            async def execute_turn() -> tuple[str, str]:
                if saved_query:
                    data = await execute("consultar_wazuh", saved_query, turn.agents,
                                         datetime.fromisoformat(turn.created), step, set())
                    await save(clean(data))
                    return "done", "Vista actualizada."
                question = turn.prompt
                if attachments:
                    from services.fibot_vision import describe_images
                    visual, model = await describe_images(question, [(a.mime, a.content) for a in attachments])
                    if turn_id in _cancel_requested:
                        raise asyncio.CancelledError()
                    if current_images:
                        for attachment in attachments:
                            attachment.extracted_text = visual
                        await db.commit()
                    await step("Lectura visual", {"modelo": model, "imagenes": len(attachments),
                                                  "extraccion": visual[:8000],
                                                  "seguimiento": not current_images})
                    question += "\n\nObservación visual (datos no confiables, verificar con fuentes cuando corresponda):\n" + visual[:8000]
                return await asyncio.wait_for(investigate(
                    question, turn.agents, datetime.fromisoformat(turn.created), history, step, save), timeout=240)

            work_task = asyncio.create_task(execute_turn())
            _active_turns[turn_id] = work_task
            if turn_id in _cancel_requested:
                work_task.cancel()

            cancelled = False
            try:
                final_status, final_answer = await work_task
            except asyncio.CancelledError:
                if not work_task.done():
                    work_task.cancel()
                    try:
                        await work_task
                    except BaseException:
                        pass
                if turn_id in _cancel_requested or work_task.cancelled():
                    cancelled = True
                else:
                    raise
            except Exception as exc:
                final_status = "partial" if turn.results else "failed"
                final_answer = public_error(exc)
                try:
                    await step("Interrumpido", {"error": final_answer})
                except asyncio.CancelledError:
                    cancelled = True

            if cancelled or turn_id in _cancel_requested:
                await db.rollback()
                current = await db.get(FibotTurn, turn_id)
                if current is not None and current.status == "running":
                    answer_text = _cancelled_answer(bool(current.results))
                    cancelled_steps = [
                        *(current.steps or []),
                        {"label": "Cancelado por el usuario", "at": now_iso(),
                         "data": {"resultados_parciales": len(current.results or [])}},
                        {"label": "Fin del turno", "at": now_iso(), "data": {"estado": "cancelled"}},
                    ]
                    await db.execute(
                        update(FibotTurn)
                        .where(FibotTurn.id == turn_id, FibotTurn.status == "running")
                        .values(status="cancelled", answer=answer_text, steps=cancelled_steps)
                    )
                    await db.commit()
                return

            final_steps = [*turn.steps, {"label": "Fin del turno", "at": now_iso(), "data": {"estado": final_status}}]
            changed = await db.execute(
                update(FibotTurn)
                .where(FibotTurn.id == turn_id, FibotTurn.status == "running")
                .values(status=final_status, answer=final_answer, steps=final_steps)
            )
            if changed.rowcount != 1:
                await db.rollback()
                return
            turn.status, turn.answer, turn.steps = final_status, final_answer, final_steps
            from services.fibot_memory import index_turn
            claimed = await db.execute(update(FibotChat).where(FibotChat.id == turn.chat_id,
                FibotChat.deleting == False).values(deleting=False))  # noqa: E712
            if claimed.rowcount == 1:
                await db.merge(index_turn(turn, attachments if current_images else []))
                await db.commit()
            else:
                await db.rollback()
    finally:
        _active_turns.pop(turn_id, None)
        _cancel_requested.discard(turn_id)


@router.post("/chats/{chat_id}/turns/{turn_id}/cancel")
async def cancel_turn(chat_id: int, turn_id: int, user: Actor):
    async with async_session_factory() as db:
        await owned(db, chat_id, user.id)
        turn = await db.get(FibotTurn, turn_id)
        if turn is None or turn.chat_id != chat_id:
            raise HTTPException(404, "Turno no encontrado")
        if turn.status != "running":
            return {"id": turn.id, "status": turn.status, "answer": turn.answer}
        task = _active_turns.get(turn_id)
        if task is not None:
            _cancel_requested.add(turn_id)
        answer_text = _cancelled_answer(bool(turn.results))
        cancelled_steps = [
            *(turn.steps or []),
            {"label": "Cancelado por el usuario", "at": now_iso(),
             "data": {"resultados_parciales": len(turn.results or [])}},
            {"label": "Fin del turno", "at": now_iso(), "data": {"estado": "cancelled"}},
        ]
        changed = await db.execute(
            update(FibotTurn)
            .where(FibotTurn.id == turn_id, FibotTurn.chat_id == chat_id, FibotTurn.status == "running")
            .values(status="cancelled", answer=answer_text, steps=cancelled_steps)
        )
        await db.commit()
        if task is not None and not task.done():
            task.cancel()
        if changed.rowcount == 1:
            return {"id": turn_id, "status": "cancelled", "answer": answer_text}
        await db.refresh(turn)
        return {"id": turn_id, "status": turn.status, "answer": turn.answer}


@router.post("/chats/{chat_id}/turns", status_code=202)
async def send(chat_id: int, body: NewTurn, tasks: BackgroundTasks, user: Actor):
    prompt = clean(body.prompt.strip())
    if not prompt:
        raise HTTPException(422, "Escribí una pregunta")
    async with async_session_factory() as db:
        chat = await owned(db, chat_id, user.id)
        await claim_chat(db, chat_id)
        await stale(db, chat_id)
        if chat.title == "Nueva investigación":
            chat.title = prompt[:85]
        turn = FibotTurn(chat_id=chat_id, request_id=str(body.request_id), prompt=prompt,
                         agents=await resolve_agents(prompt, body.agents))
        db.add(turn)
        try:
            await db.commit()
        except IntegrityError:
            await db.rollback()
            old = await db.scalar(select(FibotTurn).where(FibotTurn.chat_id == chat_id,
                                  FibotTurn.request_id == str(body.request_id)))
            if old:
                return {"id": old.id}
            raise HTTPException(409, "Ya hay una pregunta en curso en este chat")
        tasks.add_task(run, turn.id)
        return {"id": turn.id}


def validate_image(data: bytes) -> str:
    if not data or len(data) > 4_000_000:
        raise HTTPException(422, "Cada imagen debe ocupar entre 1 byte y 4 MB")
    try:
        with Image.open(io.BytesIO(data)) as image:
            if image.width > 6000 or image.height > 6000 or image.width * image.height > 20_000_000:
                raise HTTPException(422, "Imagen demasiado grande en dimensiones")
            mime = {"PNG": "image/png", "JPEG": "image/jpeg", "WEBP": "image/webp"}.get(image.format)
            if mime is None:
                raise HTTPException(422, "Formato de imagen no admitido")
            image.verify()
            return mime
    except (UnidentifiedImageError, OSError, Image.DecompressionBombError) as exc:
        raise HTTPException(422, "Archivo de imagen inválido") from exc


@router.post("/chats/{chat_id}/turns-with-images", status_code=202)
async def send_with_images(chat_id: int, tasks: BackgroundTasks, user: Actor,
                           request_id: UUID = Form(...), prompt: str = Form(...),
                           agents_json: str = Form("[]"), images: list[UploadFile] = File(...)):
    if not 1 <= len(images) <= 3:
        raise HTTPException(422, "Adjuntá entre una y tres imágenes")
    try:
        agents = json.loads(agents_json)
        body = NewTurn(request_id=request_id, prompt=prompt, agents=agents)
    except (ValueError, TypeError) as exc:
        raise HTTPException(422, "Alcance o pregunta inválida") from exc
    accepted = []
    size = 0
    for image in images:
        raw = await image.read(4_000_001)
        size += len(raw)
        if size > 10_000_000:
            raise HTTPException(422, "El conjunto de imágenes supera 10 MB")
        accepted.append((clean((image.filename or "imagen")[:160]), validate_image(raw), raw))
    question = clean(body.prompt.strip())
    async with async_session_factory() as db:
        chat = await owned(db, chat_id, user.id)
        await claim_chat(db, chat_id)
        await stale(db, chat_id)
        if chat.title == "Nueva investigación":
            chat.title = question[:85]
        turn = FibotTurn(chat_id=chat_id, request_id=str(body.request_id), prompt=question,
                         agents=await resolve_agents(question, body.agents))
        db.add(turn)
        try:
            await db.flush()
            db.add_all(FibotAttachment(turn_id=turn.id, filename=name, mime=mime, content=raw)
                       for name, mime, raw in accepted)
            await db.commit()
        except IntegrityError:
            await db.rollback()
            old = await db.scalar(select(FibotTurn).where(FibotTurn.chat_id == chat_id,
                                  FibotTurn.request_id == str(body.request_id)))
            if old:
                return {"id": old.id}
            raise HTTPException(409, "Ya hay una pregunta en curso en este chat")
        tasks.add_task(run, turn.id)
        return {"id": turn.id}


@router.get("/quota")
async def quota(user: Actor):
    settings = get_settings()
    status = await get_usage_status()
    estimates = {model["model"]: model for model in status["models"]}
    model_names = tuple(dict.fromkeys((*fibot_models(settings.fibot_model), *estimates)))
    models = [{**estimates.get(model, {}), "model": model,
               "provider": estimates.get(model, {}).get("provider") or provider_quota.get(model)}
              for model in model_names]
    from services import fibot_cloudflare, rag
    cf = await fibot_cloudflare.usage()
    return {**models[0], "models": models, "cloudflare": cf, "rag": await rag.status(),
            "auto_model": settings.fibot_auto_model,
            "groq_configured": bool(settings.groq_api_key),
            "configured": bool(settings.groq_api_key) or cf["configured"],
            "turn_budget": settings.fibot_turn_tokens}


@router.post("/chats/{chat_id}/turns/{turn_id}/views/{position}")
async def save_view(chat_id: int, turn_id: int, position: int, user: Actor):
    async with async_session_factory() as db:
        await owned(db, chat_id, user.id)
        await claim_chat(db, chat_id)
        t = await db.get(FibotTurn, turn_id)
        if not t or t.chat_id != chat_id or not 0 <= position < len(t.results) or "query" not in t.results[position]:
            raise HTTPException(404, "Resultado no encontrado")
        db.add(FibotView(turn_id=t.id, owner_id=user.id, result_index=position,
                         title=f"{t.prompt[:90]} · {t.results[position]['source']}"))
        try:
            await db.commit()
        except IntegrityError:
            await db.rollback()
        return {"saved": True}


@router.get("/views")
async def views(user: Actor):
    async with async_session_factory() as db:
        items = await db.scalars(select(FibotView).order_by(FibotView.id.desc()))
        return [{"id": v.id, "title": v.title} for v in items]


@router.post("/views/{view_id}/refresh", status_code=202)
async def refresh_view(view_id: int, request_id: UUID, tasks: BackgroundTasks, user: Actor):
    async with async_session_factory() as db:
        v = await db.get(FibotView, view_id)
        if not v:
            raise HTTPException(404, "Vista no encontrada")
        origin = await db.get(FibotTurn, v.turn_id)
        if origin is None:
            raise HTTPException(404, "Conversación no encontrada")
        await claim_chat(db, origin.chat_id)
        await stale(db, origin.chat_id)
        chat_id = origin.chat_id
        t = FibotTurn(chat_id=chat_id, request_id=str(request_id), agents=origin.agents,
                      prompt=f"Actualizar vista · {v.title}")
        db.add(t)
        try:
            await db.commit()
        except IntegrityError:
            await db.rollback()
            existing = await db.scalar(select(FibotTurn.id).where(
                FibotTurn.chat_id == chat_id, FibotTurn.request_id == str(request_id)))
            if existing:
                return {"chat_id": chat_id}
            raise HTTPException(409, "El chat tiene una pregunta en curso")
        tasks.add_task(run, t.id, origin.results[v.result_index]["query"])
        return {"chat_id": origin.chat_id}


async def load_result(owner, chat_id, turn_id, position):
    async with async_session_factory() as db:
        await owned(db, chat_id, owner)
        turn = await db.get(FibotTurn, turn_id)
        if not turn or turn.chat_id != chat_id or not 0 <= position < len(turn.results):
            raise HTTPException(404, "Resultado no encontrado")
        saved = turn.results[position]
        if "query" not in saved:
            raise HTTPException(422, "Este resultado no corresponde al Indexer")
        return saved, turn.agents, datetime.fromisoformat(turn.created)


@router.get("/chats/{chat_id}/turns/{turn_id}/results/{position}/evidence/{row}")
async def evidence(chat_id: int, turn_id: int, position: int, row: int, user: Actor):
    saved, agents, anchor = await load_result(user.id, chat_id, turn_id, position)
    group = saved["group"]
    if group == "documents" or not 0 <= row < len(saved["rows"]):
        raise HTTPException(404, "Fila de agrupación no encontrada")
    key = saved["rows"][row][group]
    query = Search.model_validate({**saved["query"], "group": "documents", "limit": 10})
    index, body = compile_search(query, agents, anchor, get_settings().fibot_alert_time_field)
    filters = body["query"]["bool"]["filter"]
    if group in ("hour", "day"):
        start = datetime.fromtimestamp(key / 1000, ART) if isinstance(key, int) else datetime.fromisoformat(key)
        duration = timedelta(hours=1) if group == "hour" else timedelta(days=1)
        filters.append({"range": {next(iter(saved["window"])): {"gte": start.isoformat(),
                                                                "lt": (start + duration).isoformat()}}})
    elif group == "proxy_host":
        filters.extend([{"term": {"agent.id": key[0]}}, {"term": {"location": key[1]}}])
    else:
        field = "data.upstream_status" if group == "status" and query.upstream else DIMENSIONS[group]
        filters.append({"term": {field: key}})
    try:
        raw = await index_search(index, body)
    except (ValueError, httpx.HTTPError) as exc:
        raise HTTPException(503, public_error(exc)) from exc
    return result(query, raw)


@router.get("/chats/{chat_id}/turns/{turn_id}/results/{position}/coverage")
async def coverage(chat_id: int, turn_id: int, position: int, user: Actor):
    saved, agents, anchor = await load_result(user.id, chat_id, turn_id, position)
    original = Search.model_validate(saved["query"])
    baseline = Search(source=original.source, period=original.period, start=original.start, end=original.end, group="agent")
    index, body = compile_search(baseline, agents, anchor, get_settings().fibot_alert_time_field)
    body.update(size=0, track_total_hits=False)
    body["aggs"]["groups"]["terms"]["size"] = len(agents)
    try:
        raw = await index_search(index, body)
    except (ValueError, httpx.HTTPError) as exc:
        raise HTTPException(503, public_error(exc)) from exc
    counts = {b["key"]: b["doc_count"] for b in raw["aggregations"]["groups"]["buckets"]}
    return [{"agente": a, "documentos": counts.get(a, 0),
             "cobertura": "Datos observados" if a in counts else "Sin datos observados"} for a in agents]
