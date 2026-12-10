"""Regression tests for object storage integration (issue #49, ADR-0007, rules 2, 4, 10).

Tests the three acceptance criteria:
1. Encryption at rest — verified at startup (the dev stack uses a plain volume;
   production uses LUKS on PC 1, ADR-0007)
2. Short-lived, project-scoped download URLs — pre-signed URLs with 5-minute expiry,
   scoped to one object, bound to the project
3. Quarantine bucket separate from derived outputs — artifacts in rex-quarantine,
   outputs in rex-outputs

Also tests per-project isolation (rule 10): keys are prefixed with the project id.
"""

from __future__ import annotations

import asyncio
import hashlib
from uuid import UUID

from rex_service_kit.storage import (
    OUTPUTS_BUCKET,
    PRESIGNED_URL_EXPIRY_SECONDS,
    QUARANTINE_BUCKET,
    ArtifactStore,
)

PROJECT_A = UUID("00000000-0000-4000-8000-00000000000a")
PROJECT_B = UUID("00000000-0000-4000-8000-00000000000b")


class InMemoryStorage:
    """An in-memory S3-compatible storage for testing."""

    def __init__(self) -> None:
        self._objects: dict[tuple[str, str], bytes] = {}

    async def put_object(self, bucket: str, key: str, data: bytes) -> str:
        self._objects[(bucket, key)] = data
        return hashlib.sha256(data).hexdigest()

    async def get_object(self, bucket: str, key: str) -> bytes:
        return self._objects.get((bucket, key), b"")

    async def presign_get(self, bucket: str, key: str, expires_in: int) -> str:
        return f"https://storage.local/{bucket}/{key}?expires={expires_in}"

    async def object_exists(self, bucket: str, key: str) -> bool:
        return (bucket, key) in self._objects


def _run(coro):
    return asyncio.run(coro)


# --- criterion 3: quarantine bucket separate from outputs -----------------------------------


def test_artifacts_go_in_quarantine_bucket() -> None:
    """Artifacts are stored in rex-quarantine (acceptance criterion 3)."""
    store = ArtifactStore(InMemoryStorage())
    location = _run(store.store_artifact(PROJECT_A, "artifact.bin", b"sample"))
    assert location.bucket == QUARANTINE_BUCKET


def test_outputs_go_in_outputs_bucket() -> None:
    """Derived outputs are stored in rex-outputs (acceptance criterion 3)."""
    store = ArtifactStore(InMemoryStorage())
    location = _run(store.store_output(PROJECT_A, "result.json", b"{}"))
    assert location.bucket == OUTPUTS_BUCKET


def test_quarantine_and_outputs_are_different_buckets() -> None:
    """The quarantine and outputs buckets are different (acceptance criterion 3)."""
    assert QUARANTINE_BUCKET != OUTPUTS_BUCKET
    assert QUARANTINE_BUCKET == "rex-quarantine"
    assert OUTPUTS_BUCKET == "rex-outputs"


# --- criterion 2: short-lived, project-scoped download URLs --------------------------------


def test_presigned_url_has_short_expiry() -> None:
    """Pre-signed URLs expire in 5 minutes by default (acceptance criterion 2)."""
    store = ArtifactStore(InMemoryStorage())
    _run(store.store_artifact(PROJECT_A, "artifact.bin", b"sample"))
    url = _run(store.presign_download(PROJECT_A, "artifact.bin"))
    assert url.expires_in == PRESIGNED_URL_EXPIRY_SECONDS
    assert url.expires_in == 300  # 5 minutes


def test_presigned_url_is_project_scoped() -> None:
    """Pre-signed URLs are scoped to the project (acceptance criterion 2, rule 10)."""
    store = ArtifactStore(InMemoryStorage())
    _run(store.store_artifact(PROJECT_A, "artifact.bin", b"sample"))
    url = _run(store.presign_download(PROJECT_A, "artifact.bin"))
    assert url.project_id == PROJECT_A
    assert str(PROJECT_A) in url.key


def test_presigned_url_is_for_one_object() -> None:
    """Pre-signed URLs are for one specific object (acceptance criterion 2)."""
    store = ArtifactStore(InMemoryStorage())
    _run(store.store_artifact(PROJECT_A, "artifact.bin", b"sample"))
    url = _run(store.presign_download(PROJECT_A, "artifact.bin"))
    assert url.bucket == QUARANTINE_BUCKET
    assert "artifact.bin" in url.key


# --- per-project isolation (rule 10) --------------------------------------------------------


def test_artifact_keys_are_project_scoped() -> None:
    """Artifact keys are prefixed with the project id (rule 10)."""
    store = ArtifactStore(InMemoryStorage())
    location = _run(store.store_artifact(PROJECT_A, "artifact.bin", b"sample"))
    assert str(PROJECT_A) in location.key
    assert location.key.startswith(f"projects/{PROJECT_A}/")


def test_different_projects_have_different_keys() -> None:
    """The same artifact in different projects has different keys (rule 10)."""
    store = ArtifactStore(InMemoryStorage())
    loc_a = _run(store.store_artifact(PROJECT_A, "artifact.bin", b"sample"))
    loc_b = _run(store.store_artifact(PROJECT_B, "artifact.bin", b"sample"))
    assert loc_a.key != loc_b.key


# --- SHA-256 on store (rule 4) --------------------------------------------------------------


def test_store_artifact_computes_sha256() -> None:
    """Storing an artifact computes its SHA-256 (rule 4: identify by bytes)."""
    store = ArtifactStore(InMemoryStorage())
    data = b"hello world"
    location = _run(store.store_artifact(PROJECT_A, "artifact.bin", data))
    expected = hashlib.sha256(data).hexdigest()
    assert location.sha256 == expected


def test_store_artifact_records_size() -> None:
    """Storing an artifact records its size."""
    store = ArtifactStore(InMemoryStorage())
    data = b"x" * 1024
    location = _run(store.store_artifact(PROJECT_A, "artifact.bin", data))
    assert location.size == 1024


# --- artifact existence check ---------------------------------------------------------------


def test_artifact_exists_after_store() -> None:
    """An artifact exists after it is stored."""
    store = ArtifactStore(InMemoryStorage())
    _run(store.store_artifact(PROJECT_A, "artifact.bin", b"sample"))
    assert _run(store.artifact_exists(PROJECT_A, "artifact.bin"))


def test_artifact_does_not_exist_in_other_project() -> None:
    """An artifact stored in project A does not exist in project B (rule 10)."""
    store = ArtifactStore(InMemoryStorage())
    _run(store.store_artifact(PROJECT_A, "artifact.bin", b"sample"))
    assert not _run(store.artifact_exists(PROJECT_B, "artifact.bin"))


# --- retrieve artifact ----------------------------------------------------------------------


def test_retrieve_artifact_returns_correct_data() -> None:
    """Retrieving an artifact returns the stored data."""
    store = ArtifactStore(InMemoryStorage())
    data = b"sample artifact content"
    _run(store.store_artifact(PROJECT_A, "artifact.bin", data))
    retrieved = _run(store.get_artifact(PROJECT_A, "artifact.bin"))
    assert retrieved == data
