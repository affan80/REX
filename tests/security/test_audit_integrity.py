"""Audit-log integrity + wiring tests (issues #246, #264, #270) and the #261 contract.

Local legs (no database):

- migration 0008 declares FORCE RLS, the auditor policy and the TRUNCATE trigger;
- the grant matrix stays intact (audit_log SELECT+INSERT for rex_api, #265);
- the runner groups evidence rows per project (one RLS scope per group, #264);
- the signer key bundle round-trips and binds records to pinned kids (#261).

The live legs (real Postgres) run in CI: TRUNCATE refused, cross-project audit read
hidden, least-privilege evidence writes through the runner, audit rows written by the
routes and the runner.
"""

from __future__ import annotations

from pathlib import Path
from uuid import UUID

import pytest
from rex_scheduler.runner import EvidenceRow, group_evidence_rows
from rex_service_kit.evidence import (
    EvidenceError,
    EvidenceRecord,
    EvidenceSigner,
    signer_public_key_bundle,
    verify_with_bundle,
)

REPO = Path(__file__).resolve().parents[2]
MIGRATION = REPO / "database" / "migrations" / "api" / "0008_audit_integrity.up.sql"


def test_migration_0008_declares_rls_the_auditor_policy_and_the_truncate_guard() -> None:
    sql = MIGRATION.read_text(encoding="utf-8")
    assert "ALTER TABLE api.audit_log ENABLE ROW LEVEL SECURITY" in sql
    assert "ALTER TABLE api.audit_log FORCE ROW LEVEL SECURITY" in sql
    assert "CREATE POLICY project_scope ON api.audit_log" in sql
    assert "FOR SELECT TO rex_auditor USING (true)" in sql
    assert "BEFORE TRUNCATE ON api.audit_log" in sql
    # the application role keeps only INSERT+SELECT (the 0006 grant matrix, issue #246)
    grants = (REPO / "database" / "migrations" / "api" / "0006_grants.up.sql").read_text(encoding="utf-8")
    assert "GRANT SELECT, INSERT ON api.audit_log TO rex_api" in grants
    assert "TRUNCATE" not in grants


def test_migration_0008_down_undoes_up() -> None:
    up = MIGRATION.read_text(encoding="utf-8")
    down = (REPO / "database" / "migrations" / "api" / "0008_audit_integrity.down.sql").read_text(encoding="utf-8")
    assert "audit_log_no_truncate" in up and "audit_log_no_truncate" in down
    assert "auditor_read" in up and "auditor_read" in down
    assert "DISABLE ROW LEVEL SECURITY" in down


# --- #264: the runner writes each project inside its own RLS scope ---------------------------


def _row(project: str, tool: str = "rex-identify") -> EvidenceRow:
    return EvidenceRow(
        evidence_id="e" * 8,
        project_id=project,
        permit_jti="p" * 8,
        artifact_sha256="a" * 64,
        tool_name=tool,
        result_hash="r" * 64,
        signed_at=1,
        signature=b"\x00" * 64,
        signer_kid="rex-dev-evidence",
    )


def test_evidence_rows_group_per_project_preserving_order() -> None:
    rows = [
        _row("00000000-0000-4000-8000-00000000000a", "yara"),
        _row("00000000-0000-4000-8000-00000000000b"),
        _row("00000000-0000-4000-8000-00000000000a", "syft"),
    ]
    grouped = group_evidence_rows(rows)
    assert list(grouped) == ["00000000-0000-4000-8000-00000000000a", "00000000-0000-4000-8000-00000000000b"]
    assert [row.tool_name for row in grouped["00000000-0000-4000-8000-00000000000a"]] == ["yara", "syft"]


def test_the_runner_persists_per_project_with_the_rls_scope_set() -> None:
    """Static leg: the write transaction sets rex.project_id per group before the INSERT."""
    source = (REPO / "services" / "scheduler" / "src" / "rex_scheduler" / "runner.py").read_text(encoding="utf-8")
    assert "set_config('rex.project_id'" in source, "the evidence write must set the RLS scope (#264)"
    assert "group_evidence_rows(rows)" in source


# --- #261: the signer key distribution contract ----------------------------------------------


def _record(signer: EvidenceSigner) -> EvidenceRecord:
    return signer.sign(
        project_id=UUID("00000000-0000-4000-8000-00000000000a"),
        permit_jti=UUID("00000000-0000-4000-8000-0000000000e2"),
        artifact_sha256="a" * 64,
        tool_name="yara",
        result=b"raw result bytes",
    )


def test_the_bundle_round_trips_and_verifies_its_own_records() -> None:
    signer = EvidenceSigner.generate(kid="rex-evidence-epoch-1")
    record = _record(signer)
    bundle = signer_public_key_bundle(signer, key_epoch=1)
    assert verify_with_bundle(record, bundle) is True
    assert b'"kid": "rex-evidence-epoch-1"' in bundle
    assert b'"key_epoch": 1' in bundle


def test_a_record_from_an_unpinned_kid_does_not_verify() -> None:
    pinned = EvidenceSigner.generate(kid="rex-evidence-epoch-1")
    other = EvidenceSigner.generate(kid="rex-evidence-epoch-2")
    bundle = signer_public_key_bundle(pinned, key_epoch=1)
    assert verify_with_bundle(_record(other), bundle) is False


def test_a_malformed_or_unsupported_bundle_raises_evidence_error() -> None:
    signer = EvidenceSigner.generate()
    record = _record(signer)
    with pytest.raises(EvidenceError, match="malformed"):
        verify_with_bundle(record, b"not json")
    with pytest.raises(EvidenceError, match="bundle version"):
        verify_with_bundle(record, b'{"bundle_version": 99}')
    with pytest.raises(EvidenceError, match="algorithm"):
        verify_with_bundle(
            record,
            b'{"bundle_version": 1, "algorithm": "RSA", "kid": "k", "public_key_pem": "x"}',
        )


def test_a_rotation_verifies_records_from_both_epochs() -> None:
    old = EvidenceSigner.generate(kid="rex-evidence-epoch-1")
    new = EvidenceSigner.generate(kid="rex-evidence-epoch-2")
    old_bundle = signer_public_key_bundle(old, key_epoch=1)
    new_bundle = signer_public_key_bundle(new, key_epoch=2)
    assert verify_with_bundle(_record(old), old_bundle) is True
    assert verify_with_bundle(_record(new), new_bundle) is True
    # a bundle from the other epoch does not verify a record it did not sign
    assert verify_with_bundle(_record(old), new_bundle) is False
