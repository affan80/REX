"""Per-project isolation for storage and cache keys (issue #48, hard rule 10).

Hard rule 10: per-project isolation of data, caches and AI context. No cross-project leakage.

This module provides:
- ``storage_key(project_id, key)`` — prefix S3/object-storage keys with the project id
- ``cache_key(project_id, key)`` — prefix Valkey/cache keys with the project id
- ``validate_storage_key(project_id, key)`` — verify a key belongs to the project

PostgreSQL row-level security is already enforced by ``project_scope`` in
``rex_service_kit.db`` (tested by ``tests/security/test_project_isolation.py``).
This module covers the other data stores: object storage and cache.
"""

from __future__ import annotations

from uuid import UUID

# Storage keys use a flat prefix: projects/<project_id>/<key>
# This makes per-project listing and deletion trivial in S3.
_STORAGE_PREFIX = "projects/{project_id}/"

# Cache keys use a colon-separated prefix: rex:project:<project_id>:<key>
# This makes per-project pattern matching and deletion trivial in Valkey.
_CACHE_PREFIX = "rex:project:{project_id}:"


def validate_storage_segments(key: str) -> None:
    """Reject the key shapes that make an object key ambiguous or hostile (issue #274).

    The assessment showed the damage of a validation gap: '..' probes surfaced as 500s
    (a hostile probe treated as a server fault, logged as unhandled_error every time)
    and ``a//b`` was ACCEPTED — a double-slash key two distinct artifact ids collide
    into. Every segment must be real text: no empty segments (which ``//`` and a
    trailing ``/`` produce), no ``.`` or ``..``.
    """
    if not key:
        raise ValueError("storage key must not be empty")
    if key.startswith("/"):
        raise ValueError(f"storage key {key!r} contains a path traversal (leading '/')")
    if any(segment in {"", ".", ".."} for segment in key.split("/")):
        raise ValueError(f"storage key {key!r} contains a path traversal (an empty, '.' or '..' path segment)")


def storage_key(project_id: UUID, key: str) -> str:
    """Prefix an object-storage key with the project id (hard rule 10).

    Args:
        project_id: the project the object belongs to
        key: the object key within the project

    Returns:
        A storage key prefixed with ``projects/<project_id>/``

    Raises:
        ValueError: if the key is empty or contains a path traversal or an ambiguous
            segment (empty, ``.`` or ``..`` — issue #274)
    """
    validate_storage_segments(key)
    return _STORAGE_PREFIX.format(project_id=project_id) + key


def cache_key(project_id: UUID, key: str) -> str:
    """Prefix a cache key with the project id (hard rule 10).

    Args:
        project_id: the project the cache entry belongs to
        key: the cache key within the project

    Returns:
        A cache key prefixed with ``rex:project:<project_id>:``

    Raises:
        ValueError: if the key is empty
    """
    if not key:
        raise ValueError("cache key must not be empty")
    return _CACHE_PREFIX.format(project_id=project_id) + key


def validate_storage_key(project_id: UUID, full_key: str) -> bool:
    """Verify that a storage key belongs to the given project (hard rule 10).

    Args:
        project_id: the expected project
        full_key: the storage key to check

    Returns:
        True if the key starts with the project's prefix; False otherwise.
    """
    expected_prefix = _STORAGE_PREFIX.format(project_id=project_id)
    return full_key.startswith(expected_prefix)


def validate_cache_key(project_id: UUID, full_key: str) -> bool:
    """Verify that a cache key belongs to the given project (hard rule 10).

    Args:
        project_id: the expected project
        full_key: the cache key to check

    Returns:
        True if the key starts with the project's prefix; False otherwise.
    """
    expected_prefix = _CACHE_PREFIX.format(project_id=project_id)
    return full_key.startswith(expected_prefix)


def project_id_from_storage_key(full_key: str) -> UUID | None:
    """Extract the project id from a storage key, or None if malformed."""
    if not full_key.startswith("projects/"):
        return None
    parts = full_key.split("/", 2)
    if len(parts) < 3:
        return None
    try:
        return UUID(parts[1])
    except ValueError:
        return None


__all__ = [
    "cache_key",
    "project_id_from_storage_key",
    "storage_key",
    "validate_cache_key",
    "validate_storage_key",
]
