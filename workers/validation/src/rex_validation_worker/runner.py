"""Exploit validation runner (issues #94, #95).

Runs one authorized, scoped validation job and records every result as
signed evidence (#57). Offline fixtures run as-is; external targets run
only through the PC 3 gateway with a verified TargetScope (ADR-0019,
rule 6): no verified ALLOWED decision, no egress — fail closed.

The caller (the worker runtime, #54) has already verified the PASETO
permit before handing the claims over: kind ``validation`` requires a
target, artifact/project/job ids match, and the permit is alive. This
module re-checks the scope and turns the result into evidence.

The worker never touches the network itself: external egress goes through
the gateway decision and the PC 3 egress transport (``ExternalTransport``;
the production transport is the PC 3 egress proxy, tests inject fakes).
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Protocol

from rex_service_kit.evidence import EvidenceRecord, EvidenceSigner
from rex_service_kit.gateway import EgressRequest, SecurityGateway
from rex_service_kit.permits import PermitClaims

from rex_validation_worker.scope import ExternalTargetScope, OfflineTargetScope, ScopeError, parse_target_scope

TOOL_NAME = "exploit-validation"


class ExternalTransport(Protocol):
    """The PC 3 egress proxy: sends exactly one decision-approved request."""

    def send(self, request: EgressRequest) -> dict: ...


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


def _external_target_of(check: dict) -> dict:
    """Extract and validate the destination triple from the check definition."""
    target = check.get("target")
    if not isinstance(target, dict):
        raise ScopeError("SCOPE-MALFORMED: the external check carries no target object")
    try:
        host = str(target["host"])
        protocol = str(target["protocol"])
        port = int(target["port"])
    except (KeyError, TypeError, ValueError) as exc:
        raise ScopeError(f"SCOPE-MALFORMED: the external check target is incomplete: {exc}") from exc
    payload_bytes = int(target.get("payload_bytes", 0))
    return {"host": host, "protocol": protocol, "port": port, "payload_bytes": payload_bytes}


def _run_external(
    scope: ExternalTargetScope,
    claims: PermitClaims,
    *,
    signer: EvidenceSigner,
    gateway: SecurityGateway | None,
    transport: ExternalTransport | None,
    now: int | None,
) -> ValidationOutcome:
    """Run an external-target check through the PC 3 gateway (issue #95).

    Rule 6: no verified ALLOWED decision, no egress. The gateway decides
    from the signed TargetScope claims only; this module just obeys the
    decision and records it — allow or deny — as signed evidence (rule 8).
    """
    if gateway is None:
        raise ScopeError(
            "SCOPE-GATEWAY-REQUIRED: external targets run only with the PC 3 gateway wired "
            "(rule 6; offline-first default without one)"
        )
    if transport is None:
        raise ScopeError("SCOPE-TRANSPORT-REQUIRED: external egress needs the PC 3 transport wired")

    check = scope.check
    name = str(check.get("check", "unknown-check"))
    target = _external_target_of(check)
    request = EgressRequest(
        destination=target["host"],
        protocol=target["protocol"],
        port=target["port"],
        payload_bytes=target["payload_bytes"],
    )
    decision = gateway.decide_external(
        request,
        scope.scope_token,
        project_id=claims.project_id,
        permit_jti=claims.jti,
        now=now,
    )
    # the verified scope (or None when verification failed) drives the
    # evidence identity: scope id, authorizer, doc hash (ADR-0019)
    verified = decision.scope_claims
    result: dict = {
        "check": name,
        "scope": "external-target",
        "scope_jti": str(decision.scope_jti) if decision.scope_jti is not None else None,
        "decision_id": str(decision.decision_id),
        "authorizer": verified.authorizer if verified is not None else None,
        "doc_hash": verified.doc_hash if verified is not None else None,
    }
    if not decision.allowed:
        # denied egress: nothing is sent, the denial itself is the finding
        result.update({"egress": "denied", "reason": decision.reason, "matched": False, "finding": None})
    else:
        response = transport.send(request)
        body = str((response or {}).get("body", ""))
        expectation = check.get("expectation", {})
        match = str(expectation.get("match", ""))
        matched = match != "" and match in body
        finding = str(expectation.get("finding", "no-expectation"))
        result.update({"egress": "allowed", "matched": matched, "finding": finding if matched else None})

    result_bytes = json.dumps(result, sort_keys=True).encode("utf-8")
    record = signer.sign(
        project_id=claims.project_id,
        permit_jti=claims.jti,
        artifact_sha256=claims.artifact_sha256,
        tool_name=TOOL_NAME,
        result=result_bytes,
    )
    return ValidationOutcome(result=result, record=record)


def run_validation(
    claims: PermitClaims,
    *,
    signer: EvidenceSigner,
    gateway: SecurityGateway | None = None,
    transport: ExternalTransport | None = None,
    now: int | None = None,
) -> ValidationOutcome:
    """Run one validation job and record the result as evidence.

    Args:
        claims: verified permit claims (kind ``validation``, target present)
        signer: the evidence signer (its key stays on PC 1, rule 11)
        gateway: the PC 3 gateway; required for external targets (#95)
        transport: the PC 3 egress transport; required for external targets
        now: current Unix timestamp override (tests); the gateway re-derives
            its own decision timestamp from this

    Returns:
        The ValidationOutcome (result + evidence record).

    Raises:
        ScopeError: the permit's target is missing, malformed, or external
            without a wired gateway/transport.
    """
    scope = parse_target_scope(claims.target)
    if isinstance(scope, OfflineTargetScope):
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
    return _run_external(scope, claims, signer=signer, gateway=gateway, transport=transport, now=now)
