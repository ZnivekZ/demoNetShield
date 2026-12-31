"""Agent diagnostics, local finding follow-up and Groq usage."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.ext.asyncio import AsyncSession

from database import get_db
from models.ai_diagnosis import SecurityFinding
from services import finding_service, verification_service

from schemas.common import APIResponse
from services.ai_diagnosis_service import get_run, get_run_history, service
from services.groq_usage import get_usage_status

router = APIRouter(prefix="/api/ai-diagnosis", tags=["AI Diagnosis"])


class DiagnosisRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    agent_id: str | None = Field(None, pattern=r"^[0-9]{1,32}$")


class FollowUp(BaseModel):
    model_config = ConfigDict(extra="forbid")
    follow_up: Literal["pending", "in_review", "awaiting_check"]
    intervention_at: datetime | None = None


class VerificationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    restart: Literal["unknown", "not_required", "confirmed"] = "unknown"


@router.post("/runs")
async def start_run(request: DiagnosisRequest | None = None) -> APIResponse:
    try:
        run_id = await service.start(request.agent_id if request else None)
        return APIResponse.ok({"id": run_id, "status": "running"})
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.get("/runs/latest")
async def latest_run() -> APIResponse:
    return APIResponse.ok(await get_run())


@router.get("/runs/history")
async def run_history() -> APIResponse:
    return APIResponse.ok(await get_run_history())


@router.get("/runs/{run_id}")
async def read_run(run_id: int) -> APIResponse:
    run = await get_run(run_id)
    if run is None:
        raise HTTPException(status_code=404, detail="Diagnóstico no encontrado")
    return APIResponse.ok(run)


@router.get("/groq-usage")
async def groq_usage() -> APIResponse:
    return APIResponse.ok(await get_usage_status())


@router.get("/runs/{run_id}/agents/{agent_id}/findings")
async def read_findings(run_id: int, agent_id: str, db: AsyncSession = Depends(get_db)) -> APIResponse:
    return APIResponse.ok(await finding_service.list_findings(db, run_id, agent_id))


@router.get("/findings/{finding_id}/history")
async def finding_history(finding_id: int, db: AsyncSession = Depends(get_db)) -> APIResponse:
    return APIResponse.ok(await finding_service.history(db, finding_id))


@router.post("/runs/{run_id}/agents/{agent_id}/ports/{index}/track")
async def track_port(run_id: int, agent_id: str, index: int, db: AsyncSession = Depends(get_db)) -> APIResponse:
    try:
        return APIResponse.ok(await finding_service.track_port(db, run_id, agent_id, index))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.get("/findings/{finding_id}/verifications")
async def verifications(finding_id: int, db: AsyncSession = Depends(get_db)) -> APIResponse:
    case = await db.get(SecurityFinding, finding_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Hallazgo no encontrado")
    return APIResponse.ok(await verification_service.verification_history(db, case))


@router.post("/findings/{finding_id}/verify")
async def verify(finding_id: int, request: VerificationRequest | None = None,
                 db: AsyncSession = Depends(get_db)) -> APIResponse:
    case = await db.get(SecurityFinding, finding_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Hallazgo no encontrado")
    try:
        result = await verification_service.verify(db, case, request.restart if request else "unknown")
        return APIResponse.ok(result)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.patch("/findings/{finding_id}")
async def follow_up(finding_id: int, change: FollowUp, db: AsyncSession = Depends(get_db)) -> APIResponse:
    case = await db.get(SecurityFinding, finding_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Hallazgo no encontrado")
    try:
        return APIResponse.ok(await finding_service.update_follow_up(
            db, case, change.follow_up, change.intervention_at))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
