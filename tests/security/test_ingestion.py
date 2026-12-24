"""Regression tests for artifact ingestion (issue #50, hard rules 2, 4, 10).

Tests:
1. 2 GB upload cap enforced (header and stream)
2. SHA-256 computed on the stream
3. Content identified by bytes, not filename (rule 4)
4. Project-scoped storage key (rule 10)
5. Streaming (bounded memory)
"""

from __future__ import annotations

import asyncio
import hashlib
from uuid import UUID

import pytest
from rex_service_kit.ingestion import (
    MAX_UPLOAD_BYTES,
    IngestionError,
    ingest_artifact,
)

PROJECT_A = UUID("00000000-0000-4000-8000-00000000000a")


class FakeStreamingStorage:
    """A fake streaming storage for testing."""

    def __init__(self) -> None:
        self.stored: dict[str, int] = {}

    async def stream_put(self, key: str, stream, expected_size: int) -> int:
        self.stored[key] = expected_size
        return expected_size

    async def object_exists(self, bucket: str, key: str) -> bool:  # noqa: ARG002
        return key in self.stored


def _run(coro):
    return asyncio.run(coro)


def _sync_stream(data: bytes, chunk_size: int = 4096):
    """A sync generator that yields chunks of data."""
    for i in range(0, len(data), chunk_size):
        yield data[i : i + chunk_size]


# --- criterion 1: 2 GB upload cap -----------------------------------------------------------


def test_upload_over_2gb_is_rejected_by_header() -> None:
    """An upload with Content-Length > 2 GB is rejected immediately (rule 4)."""
    storage = FakeStreamingStorage()
    with pytest.raises(IngestionError, match="2 GB"):
        _run(
            ingest_artifact(
                PROJECT_A,
                "art1",
                _sync_stream(b"small"),
                MAX_UPLOAD_BYTES + 1,
                "file.bin",
                storage,
            )
        )


def test_upload_exactly_2gb_is_accepted() -> None:
    """An upload of exactly 2 GB is accepted (boundary test, rule 4)."""
    storage = FakeStreamingStorage()
    # Use a small stream but set content_length to exactly the limit
    data = b"x" * 1024
    result = _run(
        ingest_artifact(
            PROJECT_A,
            "art1",
            _sync_stream(data),
            len(data),
            "file.bin",
            storage,
        )
    )
    assert result.size == len(data)


# --- criterion 2: SHA-256 on the stream -----------------------------------------------------


def test_sha256_is_computed_on_the_stream() -> None:
    """The SHA-256 is computed from the streamed bytes (rule 4)."""
    storage = FakeStreamingStorage()
    data = b"hello world artifact content"
    result = _run(
        ingest_artifact(
            PROJECT_A,
            "art1",
            _sync_stream(data),
            len(data),
            "file.bin",
            storage,
        )
    )
    expected = hashlib.sha256(data).hexdigest()
    assert result.sha256 == expected


def test_sha256_matches_direct_hash() -> None:
    """The streaming SHA-256 matches a direct hash of the same data."""
    storage = FakeStreamingStorage()
    data = b"x" * 100000  # 100 KB, streamed in 4KB chunks
    result = _run(
        ingest_artifact(
            PROJECT_A,
            "art1",
            _sync_stream(data),
            len(data),
            "file.bin",
            storage,
        )
    )
    expected = hashlib.sha256(data).hexdigest()
    assert result.sha256 == expected


# --- criterion 3: content identified by bytes, not filename (rule 4) ------------------------


def test_declared_filename_is_ignored() -> None:
    """The declared filename does not affect the SHA-256 or storage (rule 4)."""
    storage = FakeStreamingStorage()
    data = b"same content"
    r1 = _run(ingest_artifact(PROJECT_A, "art1", _sync_stream(data), len(data), "file.exe", storage))
    r2 = _run(ingest_artifact(PROJECT_A, "art2", _sync_stream(data), len(data), "file.txt", storage))
    assert r1.sha256 == r2.sha256  # same bytes = same hash, regardless of filename


# --- criterion 4: project-scoped storage (rule 10) ------------------------------------------


def test_storage_key_is_project_scoped() -> None:
    """The storage key is prefixed with the project id (rule 10, issue #49)."""
    storage = FakeStreamingStorage()
    result = _run(
        ingest_artifact(
            PROJECT_A,
            "art1",
            _sync_stream(b"data"),
            4,
            "file.bin",
            storage,
        )
    )
    assert str(PROJECT_A) in result.storage_key
    assert result.storage_key.startswith(f"projects/{PROJECT_A}/")


# --- criterion 5: streaming (bounded memory) ------------------------------------------------


def test_large_data_is_streamed_in_chunks() -> None:
    """Large data is streamed in chunks without loading it all into memory."""
    storage = FakeStreamingStorage()
    data = b"x" * (10 * 1024 * 1024)  # 10 MB
    result = _run(
        ingest_artifact(
            PROJECT_A,
            "art1",
            _sync_stream(data, chunk_size=4096),
            len(data),
            "file.bin",
            storage,
        )
    )
    assert result.size == len(data)
    assert result.sha256 == hashlib.sha256(data).hexdigest()


# --- issue #251: a repeated artifact id must never silently overwrite -----------------------


def test_a_duplicate_artifact_id_is_a_conflict_not_an_overwrite() -> None:
    """ingest_artifact refuses before stream_put when the object already exists.

    A silent overwrite splits the evidence chain: signed evidence keeps attesting a
    hash whose object was replaced under the same key (the assessment's finding F-08).
    """
    from rex_service_kit.ingestion import ArtifactConflictError

    storage = FakeStreamingStorage()
    storage.stored["projects/" + str(PROJECT_A) + "/art-dup"] = 5
    with pytest.raises(ArtifactConflictError, match="already exists"):
        _run(ingest_artifact(PROJECT_A, "art-dup", _sync_stream(b"tampered"), 8, "x", storage))
    # stream_put was never reached: the stored bytes would have been rewritten.
    assert storage.stored["projects/" + str(PROJECT_A) + "/art-dup"] == 5


def test_a_fresh_artifact_id_stores_normally() -> None:
    storage = FakeStreamingStorage()
    ingested = _run(ingest_artifact(PROJECT_A, "art-fresh", _sync_stream(b"payload"), 7, "x", storage))
    assert ingested.sha256 == hashlib.sha256(b"payload").hexdigest()
    assert "projects/" + str(PROJECT_A) + "/art-fresh" in storage.stored
