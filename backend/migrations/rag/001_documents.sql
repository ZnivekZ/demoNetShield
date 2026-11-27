CREATE TABLE rag_documents (
    id uuid PRIMARY KEY,
    metadata jsonb NOT NULL,
    markdown text NOT NULL DEFAULT '',
    content_hash text NOT NULL DEFAULT '',
    active_generation uuid,
    removed boolean NOT NULL DEFAULT false,
    author_id integer NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE rag_jobs (
    id uuid PRIMARY KEY,
    document_id uuid NOT NULL REFERENCES rag_documents(id),
    metadata jsonb NOT NULL,
    markdown text NOT NULL,
    content_hash text NOT NULL,
    chunks jsonb NOT NULL,
    model text NOT NULL,
    chunk_version text NOT NULL,
    status text NOT NULL CHECK (status IN ('pendiente','procesando','esperando_cuota','listo','fallido','interrumpido')),
    done integer NOT NULL DEFAULT 0,
    total integer NOT NULL,
    error text,
    retry_at timestamptz,
    author_id integer NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX rag_job_active ON rag_jobs(document_id) WHERE status IN ('pendiente','procesando','esperando_cuota');
CREATE TABLE rag_chunks (
    id uuid PRIMARY KEY,
    document_id uuid NOT NULL REFERENCES rag_documents(id) ON DELETE CASCADE,
    generation uuid NOT NULL,
    position integer NOT NULL,
    section text NOT NULL,
    content text NOT NULL,
    input_hash text NOT NULL,
    embedding_model text NOT NULL,
    embedding vector(1024) NOT NULL,
    estimated_tokens integer NOT NULL,
    search_vector tsvector GENERATED ALWAYS AS (to_tsvector('simple', section || ' ' || content)) STORED,
    UNIQUE(document_id, generation, position)
);
CREATE INDEX rag_chunks_text ON rag_chunks USING gin(search_vector);
CREATE INDEX rag_chunks_document ON rag_chunks(document_id, generation);
CREATE INDEX rag_chunks_reuse ON rag_chunks(input_hash, embedding_model);
