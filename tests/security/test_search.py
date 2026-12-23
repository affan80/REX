"""Regression tests for project memory and search (issue #82, hard rules 1, 10).

Tests:
1. Postgres FTS search — SQL exists and is well-formed
2. pgvector embeddings — SQL exists and is well-formed
3. Strict per-project scoping — cache keys are project-scoped; RLS policy exists
4. Retrieved docs treated as untrusted — is_untrusted_source identifies tool output
"""

from __future__ import annotations

from uuid import UUID

from rex_service_kit.isolation import cache_key
from rex_service_kit.search import (
    FTS_SEARCH_SQL,
    SEARCH_TABLE_SQL,
    VECTOR_SEARCH_SQL,
    is_untrusted_source,
    search_cache_key,
)

PROJECT_A = UUID("00000000-0000-4000-8000-00000000000a")
PROJECT_B = UUID("00000000-0000-4000-8000-00000000000b")


# --- criterion 1: Postgres FTS search -------------------------------------------------------


def test_fts_search_sql_exists() -> None:
    """Full-text search SQL exists (acceptance criterion 1)."""
    assert "ts_rank" in FTS_SEARCH_SQL
    assert "search_vector" in FTS_SEARCH_SQL
    assert "websearch_to_tsquery" in FTS_SEARCH_SQL


def test_search_table_has_fts_vector() -> None:
    """The search table has a tsvector column for full-text search (acceptance criterion 1)."""
    assert "tsvector" in SEARCH_TABLE_SQL
    assert "to_tsvector" in SEARCH_TABLE_SQL
    assert "GIN" in SEARCH_TABLE_SQL  # GIN index for FTS


# --- criterion 2: pgvector embeddings -------------------------------------------------------


def test_vector_search_sql_exists() -> None:
    """Vector similarity search SQL exists (acceptance criterion 2)."""
    assert "embedding" in VECTOR_SEARCH_SQL
    assert "<=>" in VECTOR_SEARCH_SQL  # cosine distance operator


def test_search_table_has_embedding_column() -> None:
    """The search table has a vector(1536) embedding column (acceptance criterion 2)."""
    assert "vector(1536)" in SEARCH_TABLE_SQL
    assert "embedding" in SEARCH_TABLE_SQL


# --- criterion 3: strict per-project scoping ------------------------------------------------


def test_search_table_has_rls_policy() -> None:
    """The search table has row-level security with a per-project policy (rule 10)."""
    assert "ENABLE ROW LEVEL SECURITY" in SEARCH_TABLE_SQL
    assert "FORCE ROW LEVEL SECURITY" in SEARCH_TABLE_SQL
    assert "rex.project_id" in SEARCH_TABLE_SQL  # uses the same scope as notes


def test_search_cache_key_is_project_scoped() -> None:
    """Search cache keys are prefixed with the project id (rule 10)."""
    key_a = search_cache_key(PROJECT_A, "test query")
    key_b = search_cache_key(PROJECT_B, "test query")
    assert key_a != key_b
    assert str(PROJECT_A) in key_a
    assert str(PROJECT_B) in key_b


def test_search_cache_key_uses_isolation_prefix() -> None:
    """Search cache keys use the isolation module's cache_key prefix (rule 10)."""
    key = search_cache_key(PROJECT_A, "test query")
    expected_prefix = cache_key(PROJECT_A, "search:")
    assert key.startswith(expected_prefix)


# --- criterion 4: retrieved docs treated as untrusted (rule 1) ------------------------------


def test_tool_output_is_untrusted() -> None:
    """Tool output is treated as untrusted (rule 1)."""
    assert is_untrusted_source("tool_output")
    assert is_untrusted_source("decompiled_string")
    assert is_untrusted_source("artifact_metadata")
    assert is_untrusted_source("yara_hit")
    assert is_untrusted_source("finding_description")


def test_cve_description_is_trusted() -> None:
    """CVE descriptions and REX docs are trusted (not untrusted)."""
    assert not is_untrusted_source("cve_description")
    assert not is_untrusted_source("official_docs")
    assert not is_untrusted_source("rex_readme")


def test_unknown_source_is_not_untrusted() -> None:
    """Unknown sources are not marked as untrusted (they are handled by classification)."""
    assert not is_untrusted_source("unknown")
    assert not is_untrusted_source("user_note")


# --- migration exists -----------------------------------------------------------------------


def test_migration_files_exist() -> None:
    """The migration files for the search table exist."""
    from pathlib import Path

    repo = Path(__file__).resolve().parents[2]
    up = repo / "database" / "migrations" / "api" / "0003_project_memory.up.sql"
    down = repo / "database" / "migrations" / "api" / "0003_project_memory.down.sql"
    assert up.is_file(), "up migration must exist"
    assert down.is_file(), "down migration must exist"
    up_sql = up.read_text(encoding="utf-8")
    assert "project_memory" in up_sql
    assert "ROW LEVEL SECURITY" in up_sql
