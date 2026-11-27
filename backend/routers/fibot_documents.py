"""Shared authenticated document library. All writes are explicit user uploads."""
from pathlib import Path
from typing import Annotated
from uuid import UUID
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field, ConfigDict
from sqlalchemy.exc import SQLAlchemyError, IntegrityError
from config import get_settings
from routers.auth import get_current_user
from models.user import User
from services import rag
from services.rag_documents import parse

router = APIRouter(prefix="/api/fibot/documents", tags=["Fibot documentos"], dependencies=[Depends(get_current_user)])
Actor = Annotated[User, Depends(get_current_user)]


class Upload(BaseModel):
    model_config = ConfigDict(extra="forbid")
    markdown: str = Field(min_length=1, max_length=524288)


class IndexRequest(Upload):
    request_id: UUID
    document_id: UUID | None = None
    reviewed: bool


async def database_call(operation):
    try:
        return await operation
    except IntegrityError as exc:
        raise HTTPException(409, "Ya existe una carga en curso o una solicitud con ese identificador.") from exc
    except ValueError as exc:
        raise HTTPException(422, str(exc)[:400]) from exc
    except (SQLAlchemyError, OSError) as exc:
        raise HTTPException(503, "Biblioteca no disponible. Revisá PostgreSQL y las migraciones RAG.") from exc


@router.get("/prompt")
async def prompt():
    return {"version": 1, "text": (Path(__file__).resolve().parent.parent / "prompts" / "fibot_normalize.md").read_text()}


@router.get("/status")
async def status():
    return await rag.status()


@router.post("/preview")
async def preview(body: Upload):
    try:
        doc = parse(body.markdown, get_settings().rag_max_bytes)
        return {"metadata": doc["metadata"], "body": doc["body"], "hash": doc["hash"],
                "chunks": [{k: c[k] for k in ("position", "section", "text", "tokens")} for c in doc["chunks"]],
                "estimated_tokens": doc["estimated_tokens"], "token_count_is_estimate": True}
    except ValueError as exc:
        raise HTTPException(422, str(exc)[:1000]) from exc


@router.post("", status_code=202)
async def index(body: IndexRequest, user: Actor):
    if not body.reviewed:
        raise HTTPException(422, "Revisá el documento y sus incidencias antes de indexar.")
    result = await database_call(rag.submit(body.markdown, body.request_id, user.id, body.document_id))
    rag.start()
    return result


@router.get("")
async def documents():
    return await database_call(rag.rows("""SELECT d.id,d.metadata,d.removed,d.active_generation IS NOT NULL AS published,
        d.created_at,d.updated_at,j.id AS job_id,j.status,j.done,j.total,j.error
        FROM rag_documents d LEFT JOIN LATERAL
        (SELECT id,status,done,total,error FROM rag_jobs WHERE document_id=d.id ORDER BY created_at DESC LIMIT 1) j ON true
        ORDER BY d.updated_at DESC LIMIT 500"""))


@router.get("/jobs/{job_id}")
async def job(job_id: UUID):
    found = await database_call(rag.rows("SELECT id,document_id,status,done,total,error,retry_at,created_at,updated_at FROM rag_jobs WHERE id=:id", id=job_id))
    if not found:
        raise HTTPException(404, "Carga no encontrada.")
    return found[0]


@router.post("/jobs/{job_id}/retry")
async def retry(job_id: UUID):
    await database_call(rag.retry(job_id))
    rag.start()
    return {"status": "pendiente"}


@router.get("/{document_id}")
async def document(document_id: UUID):
    found = await database_call(rag.rows("SELECT id,metadata,markdown,removed,updated_at FROM rag_documents WHERE id=:id", id=document_id))
    if not found:
        raise HTTPException(404, "Documento no encontrado.")
    return found[0]


@router.delete("/{document_id}")
async def withdraw(document_id: UUID):
    await database_call(rag.withdraw(document_id))
    return {"removed": True}
