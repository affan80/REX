"""Regression tests for per-project isolation across data stores (issue #48, rule 10).

Tests storage key and cache key isolation:
- Storage keys are prefixed with the project id
- Cache keys are prefixed with the project id
- Path traversal in storage keys is rejected
- Cross-project access is detected and refused

PostgreSQL row-level security is tested separately in test_project_isolation.py.
"""

from __future__ import annotations

from uuid import UUID

import pytest
from rex_service_kit.isolation import (
    cache_key,
    project_id_from_storage_key,
    storage_key,
    validate_cache_key,
    validate_storage_key,
)

PROJECT_A = UUID("00000000-0000-4000-8000-00000000000a")
PROJECT_B = UUID("00000000-0000-4000-8000-00000000000b")


# --- storage key isolation ------------------------------------------------------------------


def test_storage_key_is_prefixed_with_project_id() -> None:
    """Storage keys are prefixed with projects/<project_id>/ (rule 10)."""
    key = storage_key(PROJECT_A, "artifact.bin")
    assert key == f"projects/{PROJECT_A}/artifact.bin"


def test_storage_keys_differ_between_projects() -> None:
    """The same key in different projects produces different storage keys (rule 10)."""
    key_a = storage_key(PROJECT_A, "artifact.bin")
    key_b = storage_key(PROJECT_B, "artifact.bin")
    assert key_a != key_b
    assert str(PROJECT_A) in key_a
    assert str(PROJECT_B) in key_b


def test_storage_key_rejects_path_traversal() -> None:
    """Path traversal in storage keys is rejected (rule 10, rule 5)."""
    with pytest.raises(ValueError, match="traversal"):
        storage_key(PROJECT_A, "../../../etc/passwd")
    with pytest.raises(ValueError, match="traversal"):
        storage_key(PROJECT_A, "/absolute/path")


def test_storage_key_rejects_empty_key() -> None:
    """Empty storage keys are rejected."""
    with pytest.raises(ValueError, match="empty"):
        storage_key(PROJECT_A, "")


@pytest.mark.parametrize(
    "malformed",
    [
        "a/../b",  # traversal via a '..' segment
        "../../../etc/passwd",
        "./probe",  # a '.' segment (the assessment got this INTO S3)
        "a/./b",
        "a//b",  # an empty segment: distinct ids collide into one object key
        "a/",  # trailing empty segment
        "..",
        "/absolute/path",
    ],
)
def test_storage_key_rejects_ambiguous_or_hostile_segments(malformed: str) -> None:
    """Issue #274: every segment of a storage key must be real text.

    The assessment showed '..' probes surfacing as 500s (a hostile probe treated as a
    server fault) and 'a//b' ACCEPTED with a double-slash key — two distinct artifact
    ids colliding into one object. Empty, '.' and '..' segments are all refused now.
    """
    with pytest.raises(ValueError):
        storage_key(PROJECT_A, malformed)


def test_validate_storage_key_detects_cross_project_access() -> None:
    """A key from project B is rejected when checking against project A (rule 10)."""
    key_b = storage_key(PROJECT_B, "secret.bin")
    assert not validate_storage_key(PROJECT_A, key_b), "cross-project storage access was not detected"
    key_a = storage_key(PROJECT_A, "my.bin")
    assert validate_storage_key(PROJECT_A, key_a)


def test_project_id_from_storage_key_extracts_correctly() -> None:
    """The project id can be extracted from a storage key."""
    key = storage_key(PROJECT_A, "artifact.bin")
    extracted = project_id_from_storage_key(key)
    assert extracted == PROJECT_A


def test_project_id_from_storage_key_returns_none_for_malformed() -> None:
    """Malformed storage keys return None."""
    assert project_id_from_storage_key("not-a-key") is None
    assert project_id_from_storage_key("projects/not-a-uuid/file") is None
    assert project_id_from_storage_key("projects/") is None


# --- cache key isolation --------------------------------------------------------------------


def test_cache_key_is_prefixed_with_project_id() -> None:
    """Cache keys are prefixed with rex:project:<project_id>: (rule 10)."""
    key = cache_key(PROJECT_A, "analysis:result")
    assert key == f"rex:project:{PROJECT_A}:analysis:result"


def test_cache_keys_differ_between_projects() -> None:
    """The same key in different projects produces different cache keys (rule 10)."""
    key_a = cache_key(PROJECT_A, "session:1")
    key_b = cache_key(PROJECT_B, "session:1")
    assert key_a != key_b


def test_cache_key_rejects_empty_key() -> None:
    """Empty cache keys are rejected."""
    with pytest.raises(ValueError, match="empty"):
        cache_key(PROJECT_A, "")


def test_validate_cache_key_detects_cross_project_access() -> None:
    """A cache key from project B is rejected when checking against project A (rule 10)."""
    key_b = cache_key(PROJECT_B, "secret")
    assert not validate_cache_key(PROJECT_A, key_b), "cross-project cache access was not detected"
    key_a = cache_key(PROJECT_A, "my")
    assert validate_cache_key(PROJECT_A, key_a)


# --- per-project listing and deletion -------------------------------------------------------


def test_storage_prefix_allows_per_project_listing() -> None:
    """The storage prefix makes per-project listing trivial (rule 10)."""
    keys_a = [storage_key(PROJECT_A, f"file{i}") for i in range(3)]
    keys_b = [storage_key(PROJECT_B, f"file{i}") for i in range(3)]
    all_keys = keys_a + keys_b
    # Filter by project A's prefix
    prefix_a = f"projects/{PROJECT_A}/"
    project_a_keys = [k for k in all_keys if k.startswith(prefix_a)]
    assert set(project_a_keys) == set(keys_a)
    assert len(project_a_keys) == 3
