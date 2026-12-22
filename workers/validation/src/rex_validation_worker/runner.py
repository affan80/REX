"""Exploit validation runner (issue #94).

Runs one authorized, scoped validation job and records every result as
signed evidence (#57). Offline fixtures only in the first iteration.

The caller (the worker runtime, #54) has already verified the PASETO
permit before handing the claims over: kind ``validation`` requires a
target, artifact/project/job ids match, and the permit is alive. This
module re-checks the scope (offline only) and turns the result into
evidence.
"""

from __future__ import annotations

import json
from dataclasses import dataclass

from rex_service_kit.evidence import EvidenceRecord, EvidenceSigner
from rex_service_kit.permits import PermitClaims

from rex_validation_worker.scope import OfflineTargetScope, ScopeError, parse_target_scope

TOOL_NAME = "exploit-validation"


@dataclass(frozen=True)
class ValidationOutcome:
    """One validation run: the structured result and its evidence record."""

    result: dict  # structured result, not raw text (rule 1)
    record: EvidenceRecord  # signed evidence (rule 8)


def _execute_check(scope: OfflineTargetScope) -> dict:
    """Execute the authorized check against the offline fixture.

    The check definition comes from the signed scope, so the worker executes
    exactly what the control plane authorized. No network is touched: the
    fixture's canned response stands in for the service under test.
    """
    check = scope.check
    name = str(check.get("check", "unknown-check"))
    fixture = check.get("fixture", {})
    expectation = check.get("expectation", {})
    body = str((fixture.get("response") or {}).get("body", ""))
    match = str(expectation.get("match", ""))
    matched = match != "" and match in body
    finding = str(expectation.get("finding", "no-expectation"))
    return {
        "check": name,
        "scope": "offline-fixture",
        "matched": matched,
        "finding": finding if matched else None,
    }


def run_validation(claims: PermitClaims, *, signer: EvidenceSigner) -> ValidationOutcome:
    """Run one validation job and record the result as evidence.

    Args:
        claims: verified permit claims (kind ``validation``, target present)
        signer: the evidence signer (its key stays on PC 1, rule 11)

    Returns:
        The ValidationOutcome (result + evidence record).

    Raises:
        ScopeError: the permit's target is missing or not offline.
    """
    scope = parse_target_scope(claims.target)
    if not isinstance(scope, OfflineTargetScope):
        raise ScopeError("SCOPE-OFFLINE-ONLY: only offline fixtures run in the first iteration")
    result = _execute_check(scope)
    result_bytes = json.dumps(result, sort_keys=True).encode("utf-8")
    record = signer.sign(
        project_id=claims.project_id,
        permit_jti=claims.jti,
        artifact_sha256=claims.artifact_sha256,
        tool_name=TOOL_NAME,
        result=result_bytes,
    )
    return ValidationOutcome(result=result, record=record)
