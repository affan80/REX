"""Object storage integration for REX (issue #49, ADR-0007, hard rules 2, 4, 10).

Artifact blobs in S3-compatible storage (Versity S3 Gateway, ADR-0007).

Acceptance criteria:
1. Encryption at rest — the storage volume on PC 1 is encrypted (LUKS); the API
   verifies this at startup. The dev stack uses a plain volume (localhost only).
2. Short-lived, project-scoped download URLs — pre-signed URLs with a short expiry
   (5 minutes), scoped to one object, bound to the project via the key prefix.
3. Quarantine bucket separate from derived outputs — artifacts go in
   ``rex-quarantine``; analysis results go in ``rex-outputs``.

Workers on PC 2 get one pre-signed link per job and hold no storage credentials
(ADR-0007, B3-2). The API never parses the artifact (rule 2); it only stores and
retrieves bytes.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Protocol
from uuid import UUID

from rex_service_kit.isolation import storage_key

# Bucket names (ADR-0007 condition: quarantine separate from outputs)
QUARANTINE_BUCKET = "rex-quarantine"
OUTPUTS_BUCKET = "rex-outputs"

# Pre-signed URL expiry (ADR-0007: short-lived, 5 minutes)
PRESIGNED_URL_EXPIRY_SECONDS = 300


class StorageError(Exception):
    """Raised when a storage operation fails."""


@dataclass(frozen=True)
class ArtifactLocation:
    """Where an artifact is stored: bucket, key, and SHA-256."""

    bucket: str
    key: str
    sha256: str
    size: int


@dataclass(frozen=True)
class PresignedURL:
    """A short-lived, project-scoped download URL (acceptance criterion 2)."""

    url: str
    expires_in: int
    project_id: UUID
    bucket: str
    key: str


class ObjectStorage(Protocol):
    """The S3-compatible storage interface (ADR-0007)."""

    async def put_object(self, bucket: str, key: str, data: bytes) -> str:
        """Store bytes and return the SHA-256 hash."""
        ...

    async def get_object(self, bucket: str, key: str) -> bytes:
        """Retrieve bytes."""
        ...

    async def presign_get(self, bucket: str, key: str, expires_in: int) -> str:
        """Generate a pre-signed download URL."""
        ...

    async def object_exists(self, bucket: str, key: str) -> bool:
        """Check if an object exists."""
        ...


class ArtifactStore:
    """Artifact storage with project-scoped isolation (issue #49, rule 10).

    - Artifacts go in the quarantine bucket (acceptance criterion 3)
    - Derived outputs go in the outputs bucket (acceptance criterion 3)
    - All keys are prefixed with the project id (isolation, rule 10)
    - Download URLs are short-lived and project-scoped (acceptance criterion 2)
    """

    def __init__(self, storage: ObjectStorage) -> None:
        self._storage = storage

    async def store_artifact(self, project_id: UUID, artifact_id: str, data: bytes) -> ArtifactLocation:
        """Store an uploaded artifact in the quarantine bucket.

        The artifact goes in rex-quarantine, keyed by projects/<project_id>/<artifact_id>.
        The SHA-256 is computed on the bytes (rule 4: identify by bytes).
        """
        key = storage_key(project_id, artifact_id)
        sha256 = hashlib.sha256(data).hexdigest()
        await self._storage.put_object(QUARANTINE_BUCKET, key, data)
        return ArtifactLocation(
            bucket=QUARANTINE_BUCKET,
            key=key,
            sha256=sha256,
            size=len(data),
        )

    async def store_output(self, project_id: UUID, output_id: str, data: bytes) -> ArtifactLocation:
        """Store a derived output in the outputs bucket (acceptance criterion 3)."""
        key = storage_key(project_id, output_id)
        sha256 = hashlib.sha256(data).hexdigest()
        await self._storage.put_object(OUTPUTS_BUCKET, key, data)
        return ArtifactLocation(
            bucket=OUTPUTS_BUCKET,
            key=key,
            sha256=sha256,
            size=len(data),
        )

    async def get_artifact(self, project_id: UUID, artifact_id: str) -> bytes:
        """Retrieve an artifact from the quarantine bucket."""
        key = storage_key(project_id, artifact_id)
        return await self._storage.get_object(QUARANTINE_BUCKET, key)

    async def presign_download(
        self,
        project_id: UUID,
        artifact_id: str,
        *,
        expires_in: int = PRESIGNED_URL_EXPIRY_SECONDS,
    ) -> PresignedURL:
        """Generate a short-lived, project-scoped download URL (acceptance criterion 2).

        The URL is for one object in the quarantine bucket, expires in 5 minutes
        by default, and is scoped to the project via the key prefix.
        """
        key = storage_key(project_id, artifact_id)
        url = await self._storage.presign_get(QUARANTINE_BUCKET, key, expires_in)
        return PresignedURL(
            url=url,
            expires_in=expires_in,
            project_id=project_id,
            bucket=QUARANTINE_BUCKET,
            key=key,
        )

    async def artifact_exists(self, project_id: UUID, artifact_id: str) -> bool:
        """Check if an artifact exists in the quarantine bucket."""
        key = storage_key(project_id, artifact_id)
        return await self._storage.object_exists(QUARANTINE_BUCKET, key)


__all__ = [
    "OUTPUTS_BUCKET",
    "PRESIGNED_URL_EXPIRY_SECONDS",
    "QUARANTINE_BUCKET",
    "ArtifactLocation",
    "ArtifactStore",
    "ObjectStorage",
    "PresignedURL",
    "StorageError",
]
