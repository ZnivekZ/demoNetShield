"""Document jobs, atomic publication and hybrid retrieval on PostgreSQL."""
import asyncio
from contextlib import suppress
from datetime import datetime, timedelta, timezone
import json
import logging
import re
from uuid import uuid4

from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
import httpx
from config import get_settings
import rag_database as store
from services import fibot_cloudflare as cloudflare
from services.rag_documents import parse, EMBED_MODEL, CHUNK_VERSION, tokens

_task = None
_wake = asyncio.Event()
log = logging.getLogger(__name__)


def encode(value):
    return json.dumps(value, ensure_ascii=False)


async def rows(sql, **params):
    async with store.session() as db:
        return [dict(r) for r in (await db.execute(text(sql), params)).mappings()]


async def status():
    s = get_settings()
    result = {"enabled": s.rag_enabled, "available": False, "embeddings_configured": cloudflare.configured(),
              "documents": 0, "model": EMBED_MODEL}
    if not s.rag_enabled:
        return result
    try:
        count = await rows("SELECT count(*) AS n FROM rag_documents WHERE NOT removed AND active_generation IS NOT NULL")
        result.update(available=True, documents=count[0]["n"])
    except (SQLAlchemyError, ValueError, OSError):
        result["error"] = "Biblioteca no disponible. Revisá PostgreSQL y las migraciones RAG."
    return result


async def submit(markdown, request_id, author_id, document_id=None):
    doc = parse(markdown, get_settings().rag_max_bytes)
    async with store.session() as db:
        existing = (await db.execute(text("SELECT id,document_id,content_hash,status FROM rag_jobs WHERE id=:id"),
                                    {"id": request_id})).mappings().first()
        if existing:
            if existing["content_hash"] != doc["hash"] or (document_id and str(existing["document_id"]) != str(document_id)):
                raise ValueError("La solicitud ya existe con otro contenido o documento.")
            return dict(existing)
        if document_id:
            current = (await db.execute(text("SELECT * FROM rag_documents WHERE id=:id FOR UPDATE"), {"id": document_id})).mappings().first()
            if not current:
                raise ValueError("Documento no encontrado.")
            active = await db.scalar(text("SELECT 1 FROM rag_jobs WHERE document_id=:id AND status IN ('pendiente','procesando','esperando_cuota')"), {"id": document_id})
            if active:
                raise ValueError("Este documento ya tiene una carga en curso.")
            if current["content_hash"] == doc["hash"] and current["active_generation"] and not current["removed"]:
                return {"document_id": str(document_id), "status": "sin_cambios"}
        else:
            duplicate = await db.scalar(text("SELECT id FROM rag_documents WHERE content_hash=:hash AND NOT removed AND active_generation IS NOT NULL"), {"hash": doc["hash"]})
            if duplicate:
                return {"document_id": str(duplicate), "status": "sin_cambios"}
            document_id = uuid4()
            await db.execute(text("INSERT INTO rag_documents(id,metadata,author_id) VALUES (:id,CAST(:meta AS jsonb),:author)"),
                             {"id": document_id, "meta": encode(doc["metadata"]), "author": author_id})
        await db.execute(text("""INSERT INTO rag_jobs(id,document_id,metadata,markdown,content_hash,chunks,model,chunk_version,status,total,author_id)
            VALUES (:id,:doc,CAST(:meta AS jsonb),:md,:hash,CAST(:chunks AS jsonb),:model,:version,'pendiente',:total,:author)"""),
            {"id": request_id, "doc": document_id, "meta": encode(doc["metadata"]), "md": doc["markdown"],
             "hash": doc["hash"], "chunks": encode(doc["chunks"]), "model": EMBED_MODEL,
             "version": CHUNK_VERSION, "total": len(doc["chunks"]), "author": author_id})
        await db.commit()
    _wake.set()
    return {"id": str(request_id), "document_id": str(document_id), "status": "pendiente"}


async def retry(job_id):
    async with store.session() as db:
        job = (await db.execute(text("SELECT * FROM rag_jobs WHERE id=:id FOR UPDATE"), {"id": job_id})).mappings().first()
        if not job or job["status"] not in ("fallido", "interrumpido", "esperando_cuota"):
            raise ValueError("La carga no admite reintento.")
        newer = await db.scalar(text("SELECT 1 FROM rag_jobs WHERE document_id=:doc AND created_at>:created"),
                                {"doc": job["document_id"], "created": job["created_at"]})
        if newer:
            raise ValueError("Hay una carga más reciente. Subí nuevamente el documento para reemplazarla.")
        await db.execute(text("UPDATE rag_jobs SET status='pendiente',error=NULL,retry_at=NULL,updated_at=now() WHERE id=:id"), {"id": job_id})
        await db.commit()
    _wake.set()


async def withdraw(document_id):
    async with store.session() as db:
        found = await db.scalar(text("SELECT id FROM rag_documents WHERE id=:id FOR UPDATE"), {"id": document_id})
        if not found:
            raise ValueError("Documento no encontrado.")
        if await db.scalar(text("SELECT 1 FROM rag_jobs WHERE document_id=:id AND status IN ('pendiente','procesando','esperando_cuota')"), {"id": document_id}):
            raise ValueError("Esperá a que termine la carga antes de retirar el documento.")
        await db.execute(text("UPDATE rag_documents SET removed=true,updated_at=now() WHERE id=:id"), {"id": document_id})
        await db.commit()


async def process(job):
    jid = job["id"]
    async with store.session() as db:
        await db.execute(text("UPDATE rag_jobs SET status='procesando',error=NULL,updated_at=now() WHERE id=:id"), {"id": jid})
        await db.commit()
    for item in job["chunks"]:
        cached = await rows("SELECT embedding::text AS vector FROM rag_chunks WHERE input_hash=:hash AND embedding_model=:model LIMIT 1",
                            hash=item["hash"], model=job["model"])
        vector = json.loads(cached[0]["vector"]) if cached else (await cloudflare.embed([item["input"]], "indexacion"))[0]
        async with store.session() as db:
            await db.execute(text("""INSERT INTO rag_chunks(id,document_id,generation,position,section,content,input_hash,embedding_model,embedding,estimated_tokens)
                VALUES (:id,:doc,:gen,:pos,:section,:content,:hash,:model,CAST(:vector AS vector),:tokens)
                ON CONFLICT (document_id,generation,position) DO NOTHING"""),
                {"id": uuid4(), "doc": job["document_id"], "gen": jid, "pos": item["position"],
                 "section": item["section"], "content": item["text"], "hash": item["hash"],
                 "model": job["model"], "vector": encode(vector), "tokens": item["tokens"]})
            await db.execute(text("UPDATE rag_jobs SET done=:done,updated_at=now() WHERE id=:id"), {"id": jid, "done": item["position"] + 1})
            await db.commit()
        await asyncio.sleep(0)  # Let interactive queries run before taking the next provider slot.
    async with store.session() as db:
        await db.execute(text("UPDATE rag_documents SET metadata=CAST(:meta AS jsonb),markdown=:md,content_hash=:hash,active_generation=:gen,removed=false,updated_at=now() WHERE id=:doc"),
                         {"meta": encode(job["metadata"]), "md": job["markdown"], "hash": job["content_hash"], "gen": jid, "doc": job["document_id"]})
        await db.execute(text("DELETE FROM rag_chunks WHERE document_id=:doc AND generation<>:gen"), {"doc": job["document_id"], "gen": jid})
        await db.execute(text("UPDATE rag_jobs SET status='listo',markdown='',chunks='[]'::jsonb,error=NULL,updated_at=now() WHERE id=:id"), {"id": jid})
        # Discard superseded candidate contents, retaining only compact job status.
        await db.execute(text("UPDATE rag_jobs SET markdown='',chunks='[]'::jsonb WHERE document_id=:doc AND id<>:id"), {"doc": job["document_id"], "id": jid})
        await db.commit()


async def worker():
    while True:
        try:
            await store.migrate()
            # A session lock also prevents duplicate processors if someone starts a
            # second API process. Locks are released explicitly before pooling.
            async with store.engine().connect() as guard:
                locked = await guard.scalar(text("SELECT pg_try_advisory_lock(74901302)"))
                await guard.commit()
                if not locked:
                    await asyncio.sleep(10)
                    continue
                try:
                    async with store.session() as db:
                        await db.execute(text("UPDATE rag_jobs SET status='interrumpido',error='El backend se reinició. Reintentá la carga.',updated_at=now() WHERE status='procesando'"))
                        await db.commit()
                    while True:
                        # Check lock connection liveness before claiming work.
                        await guard.execute(text("SELECT 1")); await guard.commit()
                        _wake.clear()
                        jobs = await rows("SELECT * FROM rag_jobs WHERE status='pendiente' OR (status='esperando_cuota' AND retry_at<=now()) ORDER BY created_at LIMIT 1")
                        if not jobs:
                            with suppress(asyncio.TimeoutError):
                                await asyncio.wait_for(_wake.wait(), 5)
                            continue
                        job = jobs[0]
                        try:
                            await process(job)
                        except asyncio.CancelledError:
                            raise
                        except Exception as exc:
                            quota = isinstance(exc, cloudflare.QuotaUnavailable)
                            retry_at = datetime.now(timezone.utc) + timedelta(minutes=15) if quota else None
                            error = str(exc)[:300] if isinstance(exc, ValueError) else f"Falló la carga ({type(exc).__name__}). Revisá la conexión y reintentá."
                            async with store.session() as db:
                                await db.execute(text("UPDATE rag_jobs SET status=:state,error=:error,retry_at=:retry,updated_at=now() WHERE id=:id"),
                                                 {"state": "esperando_cuota" if quota else "fallido", "error": error, "retry": retry_at, "id": job["id"]})
                                await db.commit()
                finally:
                    with suppress(Exception):
                        await guard.execute(text("SELECT pg_advisory_unlock(74901302)")); await guard.commit()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            # API remains usable without PostgreSQL; status endpoint reports it.
            log.warning("Procesador RAG no disponible (%s); reintento en 15 segundos.", type(exc).__name__)
            await asyncio.sleep(15)


def start():
    global _task
    if get_settings().rag_enabled and (_task is None or _task.done()):
        _task = asyncio.create_task(worker(), name="fibot-documentos")


async def stop():
    global _task
    if _task:
        _task.cancel()
        with suppress(asyncio.CancelledError):
            await _task
    _task = None
    await store.close()


async def search(question: str, product=None, version=None, limit=5, topic=None):
    params = {"question": question, "product": product, "version": version, "topic": topic}
    where = """ FROM rag_chunks c JOIN rag_documents d ON d.id=c.document_id
        WHERE NOT d.removed AND c.generation=d.active_generation
        AND (CAST(:product AS text) IS NULL OR lower(d.metadata->>'producto')=lower(CAST(:product AS text)))
        AND (CAST(:version AS text) IS NULL OR d.metadata->>'version_producto'=:version)
        AND (CAST(:topic AS text) IS NULL OR d.metadata->>'tema'=:topic) """
    fields = "c.id,c.document_id,c.section,c.content,c.position,d.metadata,c.generation"
    has_sources = await rows("SELECT c.id" + where + " LIMIT 1", **params)
    notices = []
    if not has_sources and topic is not None:
        params["topic"] = None
        has_sources = await rows("SELECT c.id" + where + " LIMIT 1", **params)
        if has_sources:
            notices.append("No hubo coincidencias con el tema solicitado; se amplió la búsqueda a todos los temas.")
    if not has_sources and version is not None:
        params["version"] = None
        params["topic"] = None
        has_sources = await rows("SELECT c.id" + where + " LIMIT 1", **params)
        if has_sources:
            notices.append(f"No hay documentos publicados para la versión {version}; se buscaron otras versiones. Verificá su aplicabilidad al sistema consultado.")
    if not has_sources:
        return {"source": "documentation", "rows": [], "retrieval": "none", "question": question,
                "notice": "No hay documentos publicados con estos filtros. Probá sin versión o tema si no se conocen.", "total_documents": 0}
    # Exact literal matches supplement language-independent full text matching.
    literal = re.findall(r"(?:CVE-\d{4}-\d+|/[\w./-]+|[\w]+[_-][\w_.-]+|\b\d{4,}\b)", question, re.I)[:10]
    required_identifiers = [term for term in literal if "_" in term or term.startswith("/") or term.upper().startswith("CVE-")]
    params["terms"] = literal
    lexical = await rows("SELECT " + fields + ",ts_rank_cd(c.search_vector,websearch_to_tsquery('simple',:question)) AS score" + where +
                         " AND (c.search_vector @@ websearch_to_tsquery('simple',:question) OR EXISTS (SELECT 1 FROM unnest(CAST(:terms AS text[])) term WHERE strpos(lower(c.content),lower(term))>0)) ORDER BY score DESC,c.id LIMIT 20", **params)
    semantic, warning = [], None
    try:
        vector = (await cloudflare.embed([question]))[0]
        semantic = await rows("SELECT " + fields + ",1-(c.embedding <=> CAST(:vector AS vector)) AS score" + where +
                              " AND c.embedding_model=:model ORDER BY c.embedding <=> CAST(:vector AS vector),c.id LIMIT 20",
                              **params, vector=encode(vector), model=EMBED_MODEL)
        semantic = [r for r in semantic if r["score"] >= 0.45 and
                    (not required_identifiers or any(term.lower() in r["content"].lower() for term in required_identifiers))]
    except (ValueError, httpx.HTTPError, KeyError):
        warning = "Búsqueda textual: embeddings no disponibles o cuota insuficiente."
    candidates, scores = {}, {}
    for ranking in (lexical, semantic):
        for rank, item in enumerate(ranking):
            key = str(item["id"])
            candidates[key] = item
            scores[key] = scores.get(key, 0) + 1 / (60 + rank + 1)
    selected, seen = [], set()
    budget = get_settings().rag_context_tokens
    picked = []
    def append(item):
        nonlocal budget
        content = item["content"]
        if content in seen or tokens(content) > budget:
            return
        seen.add(content); budget -= tokens(content)
        meta = item["metadata"]
        selected.append({"citation_id": "D" + str(item["id"]).replace("-", ""), "document_id": str(item["document_id"]),
                         "generation": str(item["generation"]), "title": meta["titulo"], "product": meta["producto"],
                         "version": meta.get("version_producto"), "url": meta.get("url_origen"),
                         "origin": meta["referencia_origen"], "section": item["section"], "excerpt": content})
        picked.append(item)
    for key in sorted(scores, key=lambda k: (-scores[k], k)):
        append(candidates[key])
        if len(selected) >= limit:
            break
    requested_rule_ids = re.findall(r"\b(?:regla|rule)\s*#?\s*(\d{3,7})\b", question, re.I)
    for item in picked[:2]:
        if not any(f"Regla {rule_id}:" in item["section"] for rule_id in requested_rule_ids):
            continue
        parent_ids = re.findall(r"<if_sid>\s*(.*?)\s*</if_sid>", item["content"], re.S)
        for parent_id in re.findall(r"\d+", " ".join(parent_ids))[:2]:
            parents = await rows("SELECT " + fields + where +
                " AND c.document_id=:doc AND c.section LIKE :parent_section ORDER BY c.position LIMIT 1",
                **params, doc=item["document_id"], parent_section=f"% / Regla {parent_id}:%")
            for parent in parents:
                append(parent)
            if len(selected) >= limit + 2:
                break
    # A small, explicit neighbor allowance restores continuity without consuming
    # the context budget or replacing higher-ranked sources from other documents.
    for item in picked[:2]:
        neighbors = await rows("SELECT " + fields + where +
            " AND c.document_id=:doc AND c.section=:section AND abs(c.position-:position)=1 ORDER BY c.position",
            **params, doc=item["document_id"], section=item["section"], position=item["position"])
        for neighbor in neighbors:
            if len(selected) >= limit + 2:
                break
            append(neighbor)
    return {"source": "documentation", "rows": selected, "retrieval": "textual" if warning else "hybrid",
            "notice": " ".join([*notices, *([warning] if warning else [])]) or None,
            "question": question, "total_documents": len(selected)}
