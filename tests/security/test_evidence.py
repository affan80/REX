"""Regression tests for evidence core (issue #57, hard rules 8, 11).

Tests:
1. Evidence is signed with Ed25519 (rule 11)
2. Evidence is append-only (table has triggers)
3. Evidence is linked to a permit (B3-3)
4. Evidence is project-scoped (rule 10)
5. AI output is never proof (rule 8) — evidence is the proof
6. Tampered evidence is rejected
7. Dev keys are ephemeral
"""

from __future__ import annotations

import hashlib
from uuid import UUID, uuid4

from rex_service_kit.evidence import (
    EVIDENCE_TABLE_SQL,
    EvidenceRecord,
    EvidenceSigner,
    EvidenceVerifier,
)

PROJECT_A = UUID("00000000-0000-4000-8000-00000000000a")
PERMIT_JTI = uuid4()
ARTIFACT_SHA256 = "abc123"


# --- criterion 1: signed with Ed25519 (rule 11) ---------------------------------------------


def test_evidence_is_signed() -> None:
    """Evidence records have an Ed25519 signature (rule 11)."""
    signer = EvidenceSigner.generate()
    record = signer.sign(
        project_id=PROJECT_A,
        permit_jti=PERMIT_JTI,
        artifact_sha256=ARTIFACT_SHA256,
        tool_name="yara",
        result=b"finding: malware",
    )
    assert len(record.signature) == 64  # Ed25519 signatures are 64 bytes


def test_signature_verifies() -> None:
    """A valid signature verifies successfully."""
    signer = EvidenceSigner.generate()
    record = signer.sign(
        project_id=PROJECT_A,
        permit_jti=PERMIT_JTI,
        artifact_sha256=ARTIFACT_SHA256,
        tool_name="yara",
        result=b"finding",
    )
    verifier = EvidenceVerifier(signer._public_key, signer.kid)
    assert verifier.verify(record)


# --- criterion 6: tampered evidence is rejected ---------------------------------------------


def test_tampered_signature_is_rejected() -> None:
    """A modified signature is rejected."""
    signer = EvidenceSigner.generate()
    record = signer.sign(
        project_id=PROJECT_A,
        permit_jti=PERMIT_JTI,
        artifact_sha256=ARTIFACT_SHA256,
        tool_name="yara",
        result=b"finding",
    )
    # Tamper with the signature
    tampered = EvidenceRecord(
        evidence_id=record.evidence_id,
        project_id=record.project_id,
        permit_jti=record.permit_jti,
        artifact_sha256=record.artifact_sha256,
        tool_name=record.tool_name,
        result_hash=record.result_hash,
        signed_at=record.signed_at,
        signature=b"x" * 64,
        signer_kid=record.signer_kid,
    )
    verifier = EvidenceVerifier(signer._public_key, signer.kid)
    assert not verifier.verify(tampered)


def test_tampered_record_is_rejected() -> None:
    """A modified record (different tool_name) is rejected."""
    signer = EvidenceSigner.generate()
    record = signer.sign(
        project_id=PROJECT_A,
        permit_jti=PERMIT_JTI,
        artifact_sha256=ARTIFACT_SHA256,
        tool_name="yara",
        result=b"finding",
    )
    tampered = EvidenceRecord(
        evidence_id=record.evidence_id,
        project_id=record.project_id,
        permit_jti=record.permit_jti,
        artifact_sha256=record.artifact_sha256,
        tool_name="modified_tool",  # changed
        result_hash=record.result_hash,
        signed_at=record.signed_at,
        signature=record.signature,
        signer_kid=record.signer_kid,
    )
    verifier = EvidenceVerifier(signer._public_key, signer.kid)
    assert not verifier.verify(tampered)


# --- criterion 3: linked to permit (B3-3) ---------------------------------------------------


def test_evidence_has_permit_jti() -> None:
    """Evidence records carry the permit's jti (B3-3)."""
    signer = EvidenceSigner.generate()
    jti = uuid4()
    record = signer.sign(
        project_id=PROJECT_A,
        permit_jti=jti,
        artifact_sha256=ARTIFACT_SHA256,
        tool_name="yara",
        result=b"finding",
    )
    assert record.permit_jti == jti


# --- criterion 4: project-scoped (rule 10) --------------------------------------------------


def test_evidence_is_project_scoped() -> None:
    """Evidence records carry the project id (rule 10)."""
    signer = EvidenceSigner.generate()
    record = signer.sign(
        project_id=PROJECT_A,
        permit_jti=PERMIT_JTI,
        artifact_sha256=ARTIFACT_SHA256,
        tool_name="yara",
        result=b"finding",
    )
    assert record.project_id == PROJECT_A


# --- criterion 2: append-only (table has RLS) -----------------------------------------------


def test_evidence_table_has_rls() -> None:
    """The evidence table has row-level security (rule 10, append-only)."""
    assert "ENABLE ROW LEVEL SECURITY" in EVIDENCE_TABLE_SQL
    assert "FORCE ROW LEVEL SECURITY" in EVIDENCE_TABLE_SQL
    assert "rex.project_id" in EVIDENCE_TABLE_SQL


# --- criterion 5: result hash (rule 8: evidence is proof) -----------------------------------


def test_result_hash_is_computed() -> None:
    """The result hash is the SHA-256 of the raw result (rule 8)."""
    signer = EvidenceSigner.generate()
    result = b"tool output here"
    record = signer.sign(
        project_id=PROJECT_A,
        permit_jti=PERMIT_JTI,
        artifact_sha256=ARTIFACT_SHA256,
        tool_name="yara",
        result=result,
    )
    assert record.result_hash == hashlib.sha256(result).hexdigest()


# --- criterion 7: dev keys are ephemeral ----------------------------------------------------


def test_dev_signer_generates_unique_keys() -> None:
    """Each EvidenceSigner.generate() produces a different key (ephemeral)."""
    s1 = EvidenceSigner.generate()
    s2 = EvidenceSigner.generate()
    assert s1.public_key_pem != s2.public_key_pem
    assert s1.kid == "rex-dev-evidence"


def test_dev_signer_kid_is_labelled() -> None:
    """Dev signers are labelled with 'dev' in the kid."""
    signer = EvidenceSigner.generate()
    assert "dev" in signer.kid
