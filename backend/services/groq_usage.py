"""Local Groq token ledger; this cannot see use from other clients or keys."""

from __future__ import annotations

import asyncio
from datetime import timedelta

import structlog
from sqlalchemy import func, select

from config import get_settings
from database import async_session_factory
from models.ai_diagnosis import GroqAudioUsage, GroqQuotaSnapshot, GroqUsage, utc_now

logger = structlog.get_logger(__name__)

MODEL_LIMIT_SETTING = {
    "openai/gpt-oss-120b": "groq_tpd_120b",
    "openai/gpt-oss-20b": "groq_tpd_20b",
    "qwen/qwen3.8-27b": "groq_tpd_vision",
    "whisper-large-v3": "groq_tpd_audio",
}
MODEL_TPM_SETTING = {
    "openai/gpt-oss-120b": "groq_tpm_120b",
    "openai/gpt-oss-20b": "groq_tpm_20b",
    "qwen/qwen3.8-27b": "groq_tpm_vision",
    "whisper-large-v3": "groq_tpm_audio",
}
_MODEL_REQUEST_LOCKS = {model: asyncio.Lock() for model in MODEL_LIMIT_SETTING}


def model_request_lock(model: str) -> asyncio.Lock:
    """Serialize token-consuming calls from Digest and Diagnosis for one model."""
    return _MODEL_REQUEST_LOCKS.setdefault(model, asyncio.Lock())


async def model_rate_wait(model: str, projected_tokens: int) -> float:
    """Seconds until local rolling-minute use has room for another request."""
    setting = MODEL_TPM_SETTING.get(model)
    if not setting:
        return 0.0
    limit = max(0, int(getattr(get_settings(), setting, 0)))
    if not limit:
        return 0.0
    now = utc_now()
    async with async_session_factory() as db:
        rows = (await db.execute(
            select(GroqUsage.created_at, GroqUsage.total_tokens)
            .where(GroqUsage.model == model, GroqUsage.created_at >= now - timedelta(minutes=1))
            .order_by(GroqUsage.created_at)
        )).all()
    remaining = sum(int(tokens or 0) for _, tokens in rows)
    reservation = min(max(projected_tokens, 1), limit)
    if remaining + reservation <= limit:
        return 0.0
    for created_at, tokens in rows:
        remaining -= int(tokens or 0)
        if remaining + reservation <= limit:
            return max(0.0, (created_at + timedelta(minutes=1) - now).total_seconds() + 0.5)
    return 60.0


async def record_usage(model: str, feature: str, usage: object | None) -> None:
    if usage is None:
        return
    prompt = int(getattr(usage, "prompt_tokens", 0) or 0)
    completion = int(getattr(usage, "completion_tokens", 0) or 0)
    total = int(getattr(usage, "total_tokens", 0) or prompt + completion)
    try:
        async with async_session_factory() as db:
            db.add(GroqUsage(model=model, feature=feature, input_tokens=prompt,
                             output_tokens=completion, total_tokens=total))
            await db.commit()
    except Exception as exc:  # Usage failure must not discard a successful analysis.
        logger.warning("groq_usage_record_failed", error=str(exc))


async def record_quota_headers(model: str, headers) -> None:
    def number(name):
        try:
            return int(headers.get(name))
        except (TypeError, ValueError):
            return None
    values = {"limit_tpm": number("x-ratelimit-limit-tokens"),
              "remaining_tpm": number("x-ratelimit-remaining-tokens"),
              "reset_tpm": headers.get("x-ratelimit-reset-tokens"),
              "limit_rpd": number("x-ratelimit-limit-requests"),
              "remaining_rpd": number("x-ratelimit-remaining-requests"),
              "reset_rpd": headers.get("x-ratelimit-reset-requests")}
    if all(value is None for value in values.values()):
        return
    try:
        async with async_session_factory() as db:
            db.add(GroqQuotaSnapshot(model=model, **values))
            await db.commit()
    except Exception as exc:
        logger.warning("groq_quota_record_failed", error=str(exc))


async def record_audio_request(model: str, bytes_sent: int) -> None:
    try:
        async with async_session_factory() as db:
            db.add(GroqAudioUsage(model=model, bytes_sent=bytes_sent))
            await db.commit()
    except Exception as exc:
        logger.warning("groq_audio_record_failed", error=str(exc))


async def get_usage_status() -> dict:
    now = utc_now()
    cutoff = now - timedelta(hours=24)
    settings = get_settings()
    async with async_session_factory() as db:
        rows = (await db.execute(
            select(GroqUsage.model, func.sum(GroqUsage.total_tokens),
                   func.sum(GroqUsage.total_tokens).filter(GroqUsage.created_at >= now - timedelta(minutes=1)))
            .where(GroqUsage.created_at >= cutoff)
            .group_by(GroqUsage.model)
        )).all()
        snapshots = (await db.scalars(select(GroqQuotaSnapshot).order_by(GroqQuotaSnapshot.observed_at.desc())
                                      .limit(100))).all()
        audio_requests = await db.scalar(select(func.count()).select_from(GroqAudioUsage).where(
            GroqAudioUsage.created_at >= cutoff))
    used = {model: (int(total or 0), int(minute or 0)) for model, total, minute in rows}
    models = []
    for model, setting in MODEL_LIMIT_SETTING.items():
        limit = max(0, int(getattr(settings, setting, 0)))
        count, minute = used.get(model, (0, 0))
        tpm = max(0, int(getattr(settings, MODEL_TPM_SETTING[model], 0)))
        snapshot = next((row for row in snapshots if row.model == model), None)
        models.append({"model": model, "limit_24h_configured": limit,
                       "used_24h_local": count,
                       "remaining_24h_estimated": max(0, limit - count) if limit else None,
                       "limit_tpm_configured": tpm, "used_1m_local": minute,
                       "remaining_1m_estimated": max(0, tpm - minute) if tpm else None,
                       "audio_requests_24h_local": audio_requests if model == "whisper-large-v3" else None,
                       "provider": {"at": snapshot.observed_at.isoformat() + "Z",
                                    "limit_tokens": snapshot.limit_tpm, "remaining_tokens": snapshot.remaining_tpm,
                                    "reset_tokens": snapshot.reset_tpm, "limit_requests": snapshot.limit_rpd,
                                    "remaining_requests": snapshot.remaining_rpd, "reset_requests": snapshot.reset_rpd}
                       if snapshot else None})
    return {"models": models, "window": "rolling_24h_utc", "estimated": True,
            "configured": bool(settings.groq_api_key.strip()),
            "note": "No incluye uso de otras aplicaciones o claves de la organización."}
