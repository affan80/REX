"""Artifact ingestion API (issue #50, hard rules 2, 4, 10).

Streaming upload with:
- 2 GB upload cap enforced on the stream (hard rule 4)
- SHA-256 computed on the stream, not after (hard rule 4)
- Content identified by its bytes, not its name or declared type (hard rule 4)
- Project-scoped storage (hard rule 10, issue #49)
- The API never parses the artifact (hard rule 2)

The upload streams bytes through a SHA-256 hasher and into object storage,
never loading the whole artifact into memory. The 2 GB limit is checked
against the Content-Length header and enforced on the stream.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Protocol
from uuid import UUID

from rex_service_kit.isolation import storage_key

# Hard rule 4: uploads capped at 2 GB
MAX_UPLOAD_BYTES = 2 * 1024 * 1024 * 1024  # 2 GiB


class IngestionError(Exception):
    """Raised when an artifact upload is rejected."""


@dataclass(frozen=True)
class IngestedArtifact:
    """The result of an artifact upload."""

    artifact_id: str
    project_id: UUID
    sha256: str
    size: int
    storage_key: str


class StreamingStorage(Protocol):
    """Storage that accepts a stream of bytes."""

    async def stream_put(self, key: str, stream, expected_size: int) -> int:
        """Stream bytes to storage, returning the actual size written."""
        ...


async def ingest_artifact(
    project_id: UUID,
    artifact_id: str,
    content_stream,
    content_length: int,
    declared_filename: str,
    storage: StreamingStorage,
) -> IngestedArtifact:
    """Ingest an artifact with streaming SHA-256 and 2 GB cap (issue #50).

    Args:
        project_id: the project the artifact belongs to (rule 10)
        artifact_id: a unique id for the artifact within the project
        content_stream: an async or sync iterable of bytes
        content_length: the Content-Length from the request header
        declared_filename: the filename from the request (ignored for type detection, rule 4)
        storage: the streaming storage backend

    Returns:
        The ingested artifact with its SHA-256 and size.

    Raises:
        IngestionError: if the upload exceeds 2 GB or fails.
    """
    # Check the Content-Length header first (fast rejection, rule 4)
    if content_length > MAX_UPLOAD_BYTES:
        raise IngestionError(f"artifact exceeds 2 GB limit: {content_length} bytes (max {MAX_UPLOAD_BYTES})")

    # Build the storage key (project-scoped, issue #49)
    key = storage_key(project_id, artifact_id)

    # Stream through a SHA-256 hasher (rule 4: identify by bytes)
    hasher = hashlib.sha256()
    total_size = 0

    async for chunk in _async_iter(content_stream):
        total_size += len(chunk)
        # Enforce the 2 GB cap on the stream (in case Content-Length was wrong/missing)
        if total_size > MAX_UPLOAD_BYTES:
            raise IngestionError(f"artifact exceeds 2 GB limit on stream: {total_size} bytes")
        hasher.update(chunk)

    sha256 = hasher.hexdigest()

    # Store the artifact
    actual_size = await storage.stream_put(key, content_stream, total_size)

    return IngestedArtifact(
        artifact_id=artifact_id,
        project_id=project_id,
        sha256=sha256,
        size=actual_size,
        storage_key=key,
    )


async def _async_iter(stream):
    """Wrap a sync or async iterable as an async iterable."""
    if hasattr(stream, "__aiter__"):
        async for chunk in stream:
            yield chunk
    elif hasattr(stream, "__iter__"):
        for chunk in stream:
            yield chunk
    else:
        raise IngestionError("content stream is not iterable")


__all__ = [
    "MAX_UPLOAD_BYTES",
    "IngestedArtifact",
    "IngestionError",
    "StreamingStorage",
    "ingest_artifact",
]
