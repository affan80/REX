-- Project memory and search table (issue #82, hard rule 10).
-- Full-text search with tsvector; pgvector embeddings for similarity search.
-- Row-level security enforces per-project isolation.

CREATE TABLE IF NOT EXISTS api.project_memory (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id UUID NOT NULL,
    doc_id TEXT NOT NULL,
    title TEXT NOT NULL,
    content TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'unknown',
    search_vector tsvector GENERATED ALWAYS AS (to_tsvector('english', title || ' ' || content)) STORED,
    embedding vector(1536),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(project_id, doc_id)
);

ALTER TABLE api.project_memory ENABLE ROW LEVEL SECURITY;
ALTER TABLE api.project_memory FORCE ROW LEVEL SECURITY;
CREATE POLICY project_scope ON api.project_memory
    USING (project_id = nullif(current_setting('rex.project_id', true), '')::uuid)
    WITH CHECK (project_id = nullif(current_setting('rex.project_id', true), '')::uuid);

CREATE INDEX IF NOT EXISTS project_memory_search_idx ON api.project_memory USING GIN (search_vector);
CREATE INDEX IF NOT EXISTS project_memory_project_idx ON api.project_memory (project_id, created_at DESC);
