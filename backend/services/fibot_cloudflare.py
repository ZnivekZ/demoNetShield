"""Workers AI adapter with a shared, conservative daily reservation ledger."""
import asyncio
from datetime import datetime, timezone
import json
import math
import httpx
from sqlalchemy import func, select, text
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
         "@cf/openai/gpt-oss-120b": (0.031819, 0.068182)}


class QuotaUnavailable(ValueError):
    pass


def configured():
    s = get_settings()
    return bool(s.cloudflare_account_id and s.cloudflare_api_token and s.cloudflare_free_confirmed)


async def usage():
    day = datetime.now(timezone.utc).date().isoformat()
    async with async_session_factory() as db:
        spent = await db.scalar(select(func.sum(FibotProviderUsage.reserved_neurons)).where(FibotProviderUsage.day == day))
    limit = min(10000, max(0, get_settings().cloudflare_daily_neurons))
    return {"day_utc": day, "reserved_neurons": spent or 0, "limit": limit,
            "remaining_estimated": max(0, limit - (spent or 0)), "estimated": True,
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
            amount = len(json.dumps(payload, ensure_ascii=False).encode()) * RATES[model][0] + output * RATES[model][1]
            reserve = 0 if priority else max(0, s.cloudflare_chat_reserve)
            async with async_session_factory() as db:
                # Serialize check + reservation across processes sharing SQLite too.
                await db.execute(text("BEGIN IMMEDIATE"))
                day = datetime.now(timezone.utc).date().isoformat()
                spent = await db.scalar(select(func.sum(FibotProviderUsage.reserved_neurons)).where(FibotProviderUsage.day == day)) or 0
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
            except httpx.HTTPStatusError as exc:
                if exc.response.status_code == 429:
                    raise QuotaUnavailable("Cloudflare alcanzó su cuota. Reintentá más tarde.") from exc
                raise
            async with async_session_factory() as db:
                record = await db.get(FibotProviderUsage, record_id)
                reported = data.get("usage", {})
                record.input_tokens = reported.get("prompt_tokens")
                record.output_tokens = reported.get("completion_tokens")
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
    data = await request("chat/completions", payload, "chat")
    choice = data["choices"][0]
    message = choice["message"]
    reply = {"role": "assistant", "content": message.get("content")}
    if message.get("tool_calls"):
        reply["tool_calls"] = message["tool_calls"]
    return reply, {"tokens": data.get("usage", {}).get("total_tokens"),
                   "finish_reason": choice.get("finish_reason"), "provider": "cloudflare"}
