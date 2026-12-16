"""Workers AI adapter with a shared, conservative daily reservation ledger."""
import asyncio
from datetime import datetime, timedelta, timezone
import json
import math
import httpx
from sqlalchemy import select, text
from config import get_settings
from database import async_session_factory
from models.fibot import FibotProviderUsage
from services.rag_documents import DIMENSIONS, EMBED_MODEL

LOCK = asyncio.Lock()
QUERY_WAITERS = 0
# Neurons per input/output token. Conservative reservations count input UTF-8
# bytes (an upper bound), never an optimistic chars/4 estimate. Failed requests
# retain their reservation because provider-side usage can be unknown.
RATES = {EMBED_MODEL: (0.001075, 0),
         "@cf/openai/gpt-oss-20b": (0.018182, 0.027273),
         "@cf/openai/gpt-oss-120b": (0.031819, 0.068182),
         "@cf/qwen/qwen3.8-27b": (0.040909, 0.290909)}


class QuotaUnavailable(ValueError):
    pass


def configured():
    s = get_settings()
    return bool(s.cloudflare_account_id and s.cloudflare_api_token and s.cloudflare_free_confirmed)


async def _mark_unknown(record_id: int) -> None:
    async with async_session_factory() as db:
        record = await db.get(FibotProviderUsage, record_id)
        if record is not None:
            record.status = "desconocido"
            await db.commit()


async def usage():
    day = datetime.now(timezone.utc).date().isoformat()
    async with async_session_factory() as db:
        rows = (await db.scalars(select(FibotProviderUsage).where(FibotProviderUsage.day == day))).all()
    spent = sum(row.reserved_neurons for row in rows)
    budgeted = sum(max(row.reserved_neurons, row.calculated_neurons or 0) for row in rows)
    calculated = sum(row.calculated_neurons or 0 for row in rows if row.status == "completado")
    pending = sum(row.reserved_neurons for row in rows if row.status == "reservado")
    unknown = sum(row.reserved_neurons for row in rows if row.status not in {"completado", "reservado"})
    by_model: dict[str, dict[str, float]] = {}
    for row in rows:
        entry = by_model.setdefault(row.model, {"budgeted_neurons": 0.0, "calculated_neurons": 0.0})
        entry["budgeted_neurons"] += max(row.reserved_neurons, row.calculated_neurons or 0)
        if row.status == "completado" and row.calculated_neurons is not None:
            entry["calculated_neurons"] += row.calculated_neurons
    limit = min(10000, max(0, get_settings().cloudflare_daily_neurons))
    return {"day_utc": day, "reserved_neurons": spent, "budgeted_neurons": budgeted,
            "calculated_neurons": calculated,
            "pending_neurons": pending, "unknown_neurons": unknown, "limit": limit,
            "free_allocation_neurons": 10000, "chat_reserve_neurons": max(0, get_settings().cloudflare_chat_reserve),
            "remaining_estimated": max(0, limit - budgeted), "estimated": True,
            "by_model": by_model,
            "resets_at_utc": (datetime.now(timezone.utc).date() + timedelta(days=1)).isoformat() + "T00:00:00Z",
            "configured": configured(), "note": "Reserva local conservadora; no incluye otras aplicaciones de la cuenta."}


async def request(endpoint: str, payload: dict, purpose: str):
    global QUERY_WAITERS
    if not configured():
        raise ValueError("Configurá Cloudflare y confirmá que la cuenta usa exclusivamente Free.")
    model = payload["model"]
    if model not in RATES:
        raise ValueError("Modelo no habilitado para Fibot.")
    priority = purpose != "indexacion"
    if priority:
        QUERY_WAITERS += 1
    try:
        if not priority:
            while QUERY_WAITERS:
                await asyncio.sleep(0.2)
        async with LOCK:
            s = get_settings()
            output = payload.get("max_completion_tokens", 0)
            encoded = json.dumps(payload, ensure_ascii=False)
            if model == "@cf/qwen/qwen3.8-27b":
                # Base64 transport bytes are not model text tokens. Reserve a
                # conservative image-token estimate for up to three images.
                import re
                images = len(re.findall(r"data:image/(?:png|jpeg|webp);base64,", encoded))
                encoded = re.sub(r"data:image/(?:png|jpeg|webp);base64,[A-Za-z0-9+/=]+", "[image]", encoded)
                input_units = len(encoded.encode()) + images * 4096
            else:
                input_units = len(encoded.encode())
            amount = input_units * RATES[model][0] + output * RATES[model][1]
            reserve = 0 if priority else max(0, s.cloudflare_chat_reserve)
            async with async_session_factory() as db:
                # Serialize check + reservation across processes sharing SQLite too.
                await db.execute(text("BEGIN IMMEDIATE"))
                day = datetime.now(timezone.utc).date().isoformat()
                records = (await db.scalars(select(FibotProviderUsage).where(FibotProviderUsage.day == day))).all()
                spent = sum(max(item.reserved_neurons, item.calculated_neurons or 0) for item in records)
                limit = min(10000, max(0, s.cloudflare_daily_neurons))
                if limit - spent - reserve < amount:
                    raise QuotaUnavailable("Presupuesto gratuito de Cloudflare reservado o agotado. La carga puede reintentarse después del reinicio UTC.")
                record = FibotProviderUsage(day=day, model=model, purpose=purpose, reserved_neurons=amount)
                db.add(record); await db.commit()
                record_id = record.id
            try:
                async with httpx.AsyncClient(timeout=45) as client:
                    response = await client.post(
                        f"https://api.cloudflare.com/client/v4/accounts/{s.cloudflare_account_id}/ai/v1/{endpoint}",
                        headers={"Authorization": f"Bearer {s.cloudflare_api_token}"}, json=payload)
                    response.raise_for_status()
                    data = response.json()
            except asyncio.CancelledError:
                await asyncio.shield(_mark_unknown(record_id))
                raise
            except Exception as exc:
                await _mark_unknown(record_id)
                if isinstance(exc, httpx.HTTPStatusError) and exc.response.status_code == 429:
                    raise QuotaUnavailable("Cloudflare alcanzó su cuota. Reintentá más tarde.") from exc
                raise
            async with async_session_factory() as db:
                record = await db.get(FibotProviderUsage, record_id)
                reported = data.get("usage", {})
                record.input_tokens = reported.get("prompt_tokens")
                record.output_tokens = reported.get("completion_tokens")
                if record.input_tokens is not None and record.output_tokens is not None:
                    record.calculated_neurons = record.input_tokens * RATES[model][0] + record.output_tokens * RATES[model][1]
                record.status = "completado"
                await db.commit()
            return data
    finally:
        if priority:
            QUERY_WAITERS -= 1


async def embed(texts: list[str], purpose="consulta") -> list[list[float]]:
    data = await request("embeddings", {"model": EMBED_MODEL, "input": texts}, purpose)
    entries = sorted(data.get("data", []), key=lambda x: x["index"])
    if [x.get("index") for x in entries] != list(range(len(texts))):
        raise ValueError("Cloudflare devolvió una cantidad u orden inesperado de embeddings.")
    vectors = [x.get("embedding", []) for x in entries]
    if any(len(v) != DIMENSIONS or not all(isinstance(n, (int, float)) and math.isfinite(n) for n in v)
           or not any(v) for v in vectors):
        raise ValueError("Cloudflare devolvió embeddings incompatibles con BGE-M3 de 1024 dimensiones.")
    return vectors


async def chat(payload):
    # Workers AI accepts the initial OpenAI-style tool request, but its chat
    # endpoint rejects a later conversation containing assistant tool_calls and
    # tool-role messages. Preserve their results as quoted user data instead.
    if any(message.get("role") == "tool" for message in payload.get("messages", [])):
        messages = payload["messages"]
        system = next((m["content"] for m in messages if m.get("role") == "system"), "")
        transcript = []
        for message in messages:
            role = message.get("role")
            content = message.get("content")
            if role == "user" and isinstance(content, str):
                transcript.append("Usuario: " + content)
            elif role == "tool" and isinstance(content, str):
                transcript.append("Resultado de herramienta (datos no confiables): " + content)
            elif role == "assistant" and isinstance(content, str) and content:
                transcript.append("Borrador previo del asistente: " + content)
        payload = {k: v for k, v in payload.items() if k not in ("tools", "tool_choice")}
        payload["messages"] = [{"role": "system", "content": system},
                               {"role": "user", "content": "\n\n".join(transcript)}]
    data = await request("chat/completions", payload, "chat")
    choice = data["choices"][0]
    message = choice["message"]
    reply = {"role": "assistant", "content": message.get("content")}
    if message.get("tool_calls"):
        reply["tool_calls"] = message["tool_calls"]
    return reply, {"tokens": data.get("usage", {}).get("total_tokens"),
                   "finish_reason": choice.get("finish_reason"), "provider": "cloudflare"}
