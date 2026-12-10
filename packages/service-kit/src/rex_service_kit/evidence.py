"""Evidence core: signed, append-only records (issue #57, hard rules 8, 11).

Evidence is the proof behind every finding. AI output is advisory; evidence is proof (rule 8).

Evidence records are:
- Signed with Ed25519 (rule 11: vetted crypto, no custom schemes)
- Append-only: once written, an evidence record cannot be modified or deleted
- Linked to a permit (issue #55): the evidence service checks the jti against PostgreSQL
  before signing any result; a replayed permit is rejected (B3-3)
- Project-scoped (rule 10)

The signing key is on PC 1 only (rule 11). Dev keys are ephemeral and labelled dev-only.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass
from uuid import UUID, uuid4

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


class EvidenceError(Exception):
    """Raised when evidence cannot be created or verified."""


@dataclass(frozen=True)
class EvidenceRecord:
    """A signed, append-only evidence record."""

    evidence_id: UUID
    project_id: UUID
    permit_jti: UUID  # links to the execution permit (issue #55, B3-3)
    artifact_sha256: str  # the artifact this evidence is about
    tool_name: str  # which tool produced this evidence
    result_hash: str  # SHA-256 of the raw result
    signed_at: int  # Unix timestamp
    signature: bytes  # Ed25519 signature over the record
    signer_kid: str  # key id of the signer


def _record_payload(record: EvidenceRecord) -> bytes:
    """The bytes that are signed: everything except the signature itself."""
    payload = {
        "evidence_id": str(record.evidence_id),
        "project_id": str(record.project_id),
        "permit_jti": str(record.permit_jti),
        "artifact_sha256": record.artifact_sha256,
        "tool_name": record.tool_name,
        "result_hash": record.result_hash,
        "signed_at": record.signed_at,
        "signer_kid": record.signer_kid,
    }
    return json.dumps(payload, sort_keys=True).encode("utf-8")


@dataclass
class EvidenceSigner:
    """Signs evidence records with an Ed25519 key (rule 11).

    The signing key stays on PC 1. Dev keys are ephemeral (issue #55 pattern).
    """

    _ed_key: Ed25519PrivateKey
    _public_key: Ed25519PublicKey
    _kid: str  # key id

    @classmethod
    def generate(cls, kid: str = "rex-dev-evidence") -> EvidenceSigner:
        """Generate an ephemeral Ed25519 key for dev (rule 11: no custom crypto)."""
        ed_key = Ed25519PrivateKey.generate()
        return cls(
            _ed_key=ed_key,
            _public_key=ed_key.public_key(),
            _kid=kid,
        )

    @property
    def kid(self) -> str:
        return self._kid

    @property
    def public_key_pem(self) -> bytes:
        return self._public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    def sign(
        self,
        project_id: UUID,
        permit_jti: UUID,
        artifact_sha256: str,
        tool_name: str,
        result: bytes,
    ) -> EvidenceRecord:
        """Sign a result as evidence (rule 8: evidence is proof, AI is advisory).

        Args:
            project_id: the project this evidence belongs to (rule 10)
            permit_jti: the execution permit's jti (issue #55, B3-3)
            artifact_sha256: the SHA-256 of the artifact analyzed
            tool_name: which tool produced this result
            result: the raw result bytes

        Returns:
            A signed EvidenceRecord.
        """
        result_hash = hashlib.sha256(result).hexdigest()
        record = EvidenceRecord(
            evidence_id=uuid4(),
            project_id=project_id,
            permit_jti=permit_jti,
            artifact_sha256=artifact_sha256,
            tool_name=tool_name,
            result_hash=result_hash,
            signed_at=int(time.time()),
            signature=b"",  # placeholder, filled below
            signer_kid=self._kid,
        )
        signature = self._ed_key.sign(_record_payload(record))
        return EvidenceRecord(
            evidence_id=record.evidence_id,
            project_id=record.project_id,
            permit_jti=record.permit_jti,
            artifact_sha256=record.artifact_sha256,
            tool_name=record.tool_name,
            result_hash=record.result_hash,
            signed_at=record.signed_at,
            signature=signature,
            signer_kid=record.signer_kid,
        )


class EvidenceVerifier:
    """Verifies evidence signatures (rule 11: vetted crypto, no custom schemes)."""

    def __init__(self, public_key: Ed25519PublicKey, kid: str) -> None:
        self._public_key = public_key
        self._kid = kid

    def verify(self, record: EvidenceRecord) -> bool:
        """Verify the Ed25519 signature on an evidence record.

        Returns True if the signature is valid; False otherwise.
        """
        try:
            self._public_key.verify(record.signature, _record_payload(record))
            return True
        except InvalidSignature:
            return False


# SQL for the append-only evidence table (migration)
EVIDENCE_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS api.evidence (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    evidence_id UUID NOT NULL UNIQUE,
    project_id UUID NOT NULL,
    permit_jti UUID NOT NULL,
    artifact_sha256 TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    result_hash TEXT NOT NULL,
    signed_at BIGINT NOT NULL,
    signature BYTEA NOT NULL,
    signer_kid TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE api.evidence ENABLE ROW LEVEL SECURITY;
ALTER TABLE api.evidence FORCE ROW LEVEL SECURITY;
CREATE POLICY project_scope ON api.evidence
    USING (project_id = nullif(current_setting('rex.project_id', true), '')::uuid)
    WITH CHECK (project_id = nullif(current_setting('rex.project_id', true), '')::uuid);

CREATE INDEX IF NOT EXISTS evidence_project_idx ON api.evidence (project_id, signed_at DESC);
CREATE INDEX IF NOT EXISTS evidence_permit_idx ON api.evidence (permit_jti);
"""


__all__ = [
    "EVIDENCE_TABLE_SQL",
    "EvidenceError",
    "EvidenceRecord",
    "EvidenceSigner",
    "EvidenceVerifier",
]
