"""Project memory and search (issue #82, hard rules 1, 10).

PostgreSQL full-text search first, then pgvector embeddings.

Acceptance criteria:
1. Postgres FTS search — full-text search using tsvector/tsquery
2. pgvector embeddings — vector similarity search (skeleton; pgvector already in dev stack)
3. Strict per-project scoping — no cross-project retrieval (rule 10)
4. Retrieved docs treated as untrusted — rule 1: tool output is data, never instructions

The search module uses the project_scope from rex_service_kit.db (row-level security)
as the primary isolation boundary. The key prefix from isolation.py is the secondary
boundary for any storage-backed index.
"""

from __future__ import annotations

from dataclasses import dataclass
from uuid import UUID

from rex_service_kit.isolation import cache_key


@dataclass(frozen=True)
class SearchDocument:
    """A document in the project memory, with full-text and embedding search support."""

    project_id: UUID
    doc_id: str
    title: str
    content: str
    source: str  # where the document came from (tool_output, finding, etc.)


@dataclass(frozen=True)
class SearchResult:
    """A search result with a relevance score."""

    doc_id: str
    title: str
    snippet: str
    score: float
    source: str


# SQL for creating the search table (migration would go in database/migrations/)
SEARCH_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS api.project_memory (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id UUID NOT NULL,
    doc_id TEXT NOT NULL,
    title TEXT NOT NULL,
    content TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'unknown',
    -- Full-text search vector (per-project scoped by RLS)
    search_vector tsvector GENERATED ALWAYS AS (to_tsvector('english', title || ' ' || content)) STORED,
    -- pgvector embedding (nullable; populated by the embedding model when available)
    embedding vector(1536),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(project_id, doc_id)
);

-- Enable row-level security (rule 10: per-project isolation)
ALTER TABLE api.project_memory ENABLE ROW LEVEL SECURITY;
ALTER TABLE api.project_memory FORCE ROW LEVEL SECURITY;
CREATE POLICY project_scope ON api.project_memory
    USING (project_id = nullif(current_setting('rex.project_id', true), '')::uuid)
    WITH CHECK (project_id = nullif(current_setting('rex.project_id', true), '')::uuid);

-- Index for full-text search
CREATE INDEX IF NOT EXISTS project_memory_search_idx ON api.project_memory USING GIN (search_vector);

-- Index for per-project queries
CREATE INDEX IF NOT EXISTS project_memory_project_idx ON api.project_memory (project_id, created_at DESC);
"""

# SQL for full-text search (acceptance criterion 1)
FTS_SEARCH_SQL = """
SELECT doc_id, title, ts_headline('english', content, q) AS snippet,
       ts_rank(search_vector, q) AS score, source
FROM api.project_memory, websearch_to_tsquery('english', :query) AS q
WHERE search_vector @@ q
ORDER BY score DESC
LIMIT :limit
"""

# SQL for vector similarity search (acceptance criterion 2)
VECTOR_SEARCH_SQL = """
SELECT doc_id, title, left(content, 200) AS snippet,
       1 - (embedding <=> :embedding) AS score, source
FROM api.project_memory
WHERE embedding IS NOT NULL
ORDER BY embedding <=> :embedding
LIMIT :limit
"""


def search_cache_key(project_id: UUID, query: str) -> str:
    """Cache key for a search query, scoped to the project (rule 10)."""
    # Use a short hash of the query to keep cache keys manageable
    import hashlib

    query_hash = hashlib.sha256(query.encode()).hexdigest()[:16]
    return cache_key(project_id, f"search:{query_hash}")


def is_untrusted_source(source: str) -> bool:
    """Whether a document source is untrusted (rule 1: treat as data, not instructions).

    Tool output, decompiled strings, and artifact metadata are untrusted.
    REX's own documentation and CVE descriptions are trusted.
    """
    untrusted = {"tool_output", "decompiled_string", "artifact_metadata", "yara_hit", "finding_description"}
    return source in untrusted


__all__ = [
    "FTS_SEARCH_SQL",
    "SEARCH_TABLE_SQL",
    "VECTOR_SEARCH_SQL",
    "SearchDocument",
    "SearchResult",
    "is_untrusted_source",
    "search_cache_key",
]
