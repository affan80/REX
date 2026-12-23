"""The token-layer fixes from the security assessment (#263, #266, #250, #271).

Four findings, one kernel (`rex_service_kit.permits` / `target_scope`):

- **#266** — `verify_permit` defaults to `allow_dev=False` (fail-closed): a dev-issued
  permit is refused unless the verifier opts in explicitly. Production refusal is no
  longer opt-out.
- **#250** — the `key_epoch` claim is bound to the key whose signature verified: a
  stolen old-epoch key cannot mint tokens claiming a newer epoch during a rotation
  grace window (`==`, not `>=`, in both `verify_permit` and `verify_target_scope`).
- **#271** — a signature that verifies against a pinned key whose footer ``kid`` does
  not match is a clean `PermitError`, not a `NameError` crash.
- **#263** (verifier half) — a permit may not claim a lifetime beyond the 5-minute
  cap (condition 9); only validation jobs (``aud=validation`` with a ``target``) may
  carry a job-deadline lifetime. The replay half lives in the evidence unique index
  (migration 0007) and the scheduler's per-artifact idempotency.
"""

from __future__ import annotations

import time
from uuid import UUID

import pytest
from rex_service_kit.permits import (
    DEV_ISSUER,
    PERMIT_LIFETIME_SECONDS,
    PRODUCTION_ISSUER,
    PermitError,
    generate_signing_key,
    issue_permit,
    public_key_to_verifier_key,
    verify_permit,
)
from rex_service_kit.target_scope import TargetScopeError, new_scope_claims_for_project

PROJECT = UUID("00000000-0000-4000-8000-00000000000a")
JOB_ID = "job-001"
SHA = "abc123def456"
AUD = "analysis"


def _now() -> int:
    return int(time.time())


# --- #266: the default is fail-closed against dev permits -----------------------------------


def test_the_default_verifier_refuses_a_dev_permit() -> None:
    now = _now()
    key = generate_signing_key(key_epoch=1, issuer=DEV_ISSUER)
    token = issue_permit(key, job_id=JOB_ID, project_id=PROJECT, artifact_sha256=SHA, aud=AUD, now=now)
    with pytest.raises(PermitError, match="dev permit"):
        verify_permit(token, [public_key_to_verifier_key(key)], now=now)


def test_the_default_verifier_accepts_a_production_permit() -> None:
    now = _now()
    key = generate_signing_key(key_epoch=1, issuer=PRODUCTION_ISSUER)
    token = issue_permit(key, job_id=JOB_ID, project_id=PROJECT, artifact_sha256=SHA, aud=AUD, now=now)
    claims = verify_permit(token, [public_key_to_verifier_key(key)], now=now)
    assert claims.iss == PRODUCTION_ISSUER


def test_dev_remains_explicitly_allowed_for_dev_wiring() -> None:
    now = _now()
    key = generate_signing_key(key_epoch=1, issuer=DEV_ISSUER)
    token = issue_permit(key, job_id=JOB_ID, project_id=PROJECT, artifact_sha256=SHA, aud=AUD, now=now)
    claims = verify_permit(token, [public_key_to_verifier_key(key)], now=now, allow_dev=True)
    assert claims.iss == DEV_ISSUER


# --- #250: the epoch claim is bound to the matching key -------------------------------------


def _old_key_with_forged_epoch(stolen_key, *, issuer: str, kid: str, epoch: int):
    """A SigningKey built from stolen old key material claiming a far newer epoch."""
    return type(stolen_key)(
        sk=stolen_key.sk,
        public_key=stolen_key.public_key,
        key_epoch=epoch,
        issuer=issuer,
        kid=kid,
    )


def test_an_old_key_cannot_claim_a_newer_epoch_in_a_permit() -> None:
    now = _now()
    old_key = generate_signing_key(key_epoch=1, issuer=PRODUCTION_ISSUER, kid="rex-pc1-epoch-1")
    current_key = generate_signing_key(key_epoch=2, issuer=PRODUCTION_ISSUER, kid="rex-pc1-epoch-2")
    grace_pins = [public_key_to_verifier_key(old_key), public_key_to_verifier_key(current_key)]
    token = _grace_window_attack_token(old_key, issuer=PRODUCTION_ISSUER, kid="rex-pc1-epoch-1")
    with pytest.raises(PermitError, match="key_epoch"):
        verify_permit(token, grace_pins, now=now)


def test_an_old_key_cannot_claim_a_newer_epoch_in_a_target_scope() -> None:
    from dataclasses import replace

    from rex_service_kit.target_scope import issue_target_scope, verify_target_scope

    old_key = generate_signing_key(key_epoch=1, issuer=PRODUCTION_ISSUER, kid="rex-pc1-epoch-1")
    claims = replace(
        new_scope_claims_for_project(PROJECT, authorizer="assessor", hosts=("10.0.0.1",)),
        key_epoch=99,  # the stolen old key claims the current epoch
    )
    token = issue_target_scope(old_key, claims)
    with pytest.raises(TargetScopeError, match="SCOPE-WRONG-EPOCH|key_epoch"):
        verify_target_scope(token, [public_key_to_verifier_key(old_key)], project_id=PROJECT)


def test_a_target_scope_claiming_its_own_epoch_still_verifies() -> None:
    from dataclasses import replace

    from rex_service_kit.target_scope import issue_target_scope, verify_target_scope

    key = generate_signing_key(key_epoch=2, issuer=PRODUCTION_ISSUER, kid="rex-pc1-epoch-2")
    claims = replace(
        new_scope_claims_for_project(PROJECT, authorizer="assessor", hosts=("10.0.0.1",)),
        key_epoch=2,
    )
    token = issue_target_scope(key, claims)
    verified = verify_target_scope(token, [public_key_to_verifier_key(key)], project_id=PROJECT)
    assert verified.key_epoch == 2


def test_the_matching_epoch_still_verifies_during_a_grace_window() -> None:
    """The honest case is untouched: a token claiming exactly the matching key's epoch."""
    now = _now()
    old_key = generate_signing_key(key_epoch=1, issuer=PRODUCTION_ISSUER, kid="rex-pc1-epoch-1")
    token = issue_permit(old_key, job_id=JOB_ID, project_id=PROJECT, artifact_sha256=SHA, aud=AUD, now=now)
    claims = verify_permit(token, [public_key_to_verifier_key(old_key)], now=now)
    assert claims.key_epoch == 1


# --- #271: a kid mismatch is a PermitError, not a crash -------------------------------------


def _grace_window_attack_token(stolen_key, *, issuer: str, kid: str) -> str:
    """Mint with the stolen old key but claim a far newer epoch (the rotation attack)."""
    forged_epoch_key = _old_key_with_forged_epoch(stolen_key, issuer=issuer, kid=kid, epoch=99)
    return issue_permit(forged_epoch_key, job_id=JOB_ID, project_id=PROJECT, artifact_sha256=SHA, aud=AUD, now=_now())


def test_a_signature_that_verifies_with_a_mismatched_kid_is_a_clean_error() -> None:
    """The same key pinned under a renamed kid: verify must raise PermitError, not NameError."""
    now = _now()
    key = generate_signing_key(key_epoch=1, issuer=PRODUCTION_ISSUER, kid="rex-pc1-epoch-1")
    token = issue_permit(key, job_id=JOB_ID, project_id=PROJECT, artifact_sha256=SHA, aud=AUD, now=now)
    renamed_pin = _old_key_with_forged_epoch(key, issuer=key.issuer, kid="rex-pc1-epoch-1-renamed", epoch=key.key_epoch)
    with pytest.raises(PermitError) as excinfo:
        verify_permit(token, [public_key_to_verifier_key(renamed_pin)], now=now)
    assert "kid" in str(excinfo.value) or "no key matched" in str(excinfo.value)


# --- #263 (verifier half): the lifetime cap -------------------------------------------------


def test_a_permit_claiming_a_lifetime_beyond_the_cap_is_refused() -> None:
    now = _now()
    key = generate_signing_key(key_epoch=1, issuer=PRODUCTION_ISSUER)
    token = issue_permit(
        key,
        job_id=JOB_ID,
        project_id=PROJECT,
        artifact_sha256=SHA,
        aud=AUD,
        lifetime_seconds=86400,
        now=now,
    )
    with pytest.raises(PermitError, match="lifetime"):
        verify_permit(token, [public_key_to_verifier_key(key)], now=now)


def test_a_validation_permit_may_carry_its_job_deadline() -> None:
    now = _now()
    key = generate_signing_key(key_epoch=1, issuer=PRODUCTION_ISSUER)
    token = issue_permit(
        key,
        job_id=JOB_ID,
        project_id=PROJECT,
        artifact_sha256=SHA,
        aud="validation",
        target="10.0.0.1:443",
        lifetime_seconds=PERMIT_LIFETIME_SECONDS * 12,
        now=now,
    )
    claims = verify_permit(token, [public_key_to_verifier_key(key)], now=now)
    assert claims.target == "10.0.0.1:443"


def test_a_validation_audience_without_a_target_still_capped() -> None:
    """The deadline exception requires the target claim — aud alone is not enough."""
    now = _now()
    key = generate_signing_key(key_epoch=1, issuer=PRODUCTION_ISSUER)
    token = issue_permit(
        key,
        job_id=JOB_ID,
        project_id=PROJECT,
        artifact_sha256=SHA,
        aud="validation",
        lifetime_seconds=86400,
        now=now,
    )
    with pytest.raises(PermitError, match="lifetime"):
        verify_permit(token, [public_key_to_verifier_key(key)], now=now)
