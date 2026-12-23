"""Regression tests for external-target authorization (issue #95, rule 6).

ADR-0019 is the accepted mechanism: the authorization proof is a signed
TargetScope object (PASETO v4.public, the owner's Ed25519 key — the same
trust anchor as permits, ADR-0010), carried in the permit's ``target``
claim and verified by the PC 3 gateway before the first packet leaves.

The ADR's confirmation matrix, encoded here:
- a job targeting an in-scope host with a valid permit+TargetScope passes
  the gateway;
- forged worker-supplied scope values (rule 7 regression), expired and
  not-yet-valid windows, out-of-scope destinations/protocols/ports,
  exhausted budgets, tampered scope objects, wrong projects and revoked
  key epochs are all denied and logged;
- the worker refuses an external target when no gateway is wired
  (offline-first default, #94);
- the evidence chain records the verified scope (scope_jti, decision id,
  doc_hash) with every external-target job.
"""

from __future__ import annotations

import json
from uuid import UUID

import pytest
from rex_service_kit.evidence import EvidenceSigner, EvidenceVerifier
from rex_service_kit.gateway import EgressRequest, SecurityGateway
from rex_service_kit.permits import (
    VerifierKey,
    generate_signing_key,
    issue_permit,
    public_key_to_verifier_key,
    verify_permit,
)
from rex_service_kit.target_scope import (
    TargetScopeClaims,
    TargetScopeError,
    issue_target_scope,
    verify_target_scope,
)
from rex_validation_worker.runner import run_validation
from rex_validation_worker.scope import ExternalTargetScope, ScopeError, parse_target_scope

PROJECT_A = UUID("00000000-0000-4000-8000-00000000000a")
PROJECT_B = UUID("00000000-0000-4000-8000-00000000000b")
ARTIFACT = "cd" * 32
NOW = 1_800_000_000
SCOPE_JTI = UUID("00000000-0000-4000-8000-000000005c0e")
DOC_SHA = "ab" * 32

HOST = "192.0.2.10"  # TEST-NET-1, an in-scope target


class FakeTransport:
    """A stand-in for the PC 3 egress proxy: sends only what a decision allowed."""

    def __init__(self) -> None:
        self.sent: list[EgressRequest] = []

    def send(self, request: EgressRequest) -> dict:
        self.sent.append(request)
        return {"status": 200, "body": "REX-VALIDATED"}


def make_scope_claims(**overrides) -> TargetScopeClaims:
    values: dict = dict(
        scope_jti=SCOPE_JTI,
        project_id=PROJECT_A,
        authorizer="affan80",
        hosts=(HOST, "192.0.2.0/24"),
        protocols={"tcp": (443,)},
        not_before=NOW - 3600,
        not_after=NOW + 3600,
        budget_bytes=2048,
        doc_hash=DOC_SHA,
        key_epoch=1,
    )
    values.update(overrides)
    return TargetScopeClaims(**values)


def external_check(**target_overrides) -> dict:
    """The check definition the worker executes against the external target."""
    target = {"host": HOST, "protocol": "tcp", "port": 443, "payload_bytes": 512}
    target.update(target_overrides)
    return {
        "check": "banner-grab",
        "target": target,
        "expectation": {"match": "REX-VALIDATED", "finding": "banner-matches"},
    }


def external_target(scope_token: str, check: dict | None = None, forged: dict | None = None) -> str:
    """The permit ``target`` claim for an external run: check + scope token."""
    payload = {"kind": "external-target", "check": check or external_check(), "scope_token": scope_token}
    if forged:
        payload["authorized"] = forged  # a forged worker assertion (rule 7 probe)
    return json.dumps(payload, sort_keys=True)


@pytest.fixture
def owner_key():
    return generate_signing_key(key_epoch=1)


@pytest.fixture
def scope_token(owner_key):
    return issue_target_scope(owner_key, make_scope_claims())


@pytest.fixture
def gateway(owner_key):
    return SecurityGateway(rules=(), scope_verifier_keys=(public_key_to_verifier_key(owner_key),))


@pytest.fixture
def transport():
    return FakeTransport()


def run_with(scope_token_str, gateway=None, transport=None, check=None, owner_key=None, now=NOW, signer=None):
    """Issue a permit whose target claim carries the external check + scope token."""
    key = owner_key or generate_signing_key(key_epoch=1)
    permit = issue_permit(
        key,
        job_id="job-95",
        project_id=PROJECT_A,
        artifact_sha256=ARTIFACT,
        aud="validation",
        target=external_target(scope_token_str, check=check),
        lifetime_seconds=3600,
        now=now,
    )
    claims = verify_permit(permit, [public_key_to_verifier_key(key)], now=now, allow_dev=True)
    return run_validation(
        claims,
        signer=signer or EvidenceSigner.generate(),
        gateway=gateway,
        transport=transport,
        now=now,
    )


# --- TargetScope verification -------------------------------------------------


def test_valid_scope_verifies(owner_key, scope_token):
    claims = verify_target_scope(scope_token, [public_key_to_verifier_key(owner_key)], project_id=PROJECT_A, now=NOW)
    assert claims.authorizer == "affan80"
    assert claims.budget_bytes == 2048
    assert claims.doc_hash == DOC_SHA
    assert claims.scope_jti == SCOPE_JTI


def test_expired_scope_denied(owner_key):
    token = issue_target_scope(owner_key, make_scope_claims(not_after=NOW - 61))
    with pytest.raises(TargetScopeError, match="SCOPE-EXPIRED"):
        verify_target_scope(token, [public_key_to_verifier_key(owner_key)], project_id=PROJECT_A, now=NOW)


def test_not_yet_valid_scope_denied(owner_key):
    token = issue_target_scope(owner_key, make_scope_claims(not_before=NOW + 61))
    with pytest.raises(TargetScopeError, match="SCOPE-NOT-YET-VALID"):
        verify_target_scope(token, [public_key_to_verifier_key(owner_key)], project_id=PROJECT_A, now=NOW)


def test_wrong_project_scope_denied(owner_key, scope_token):
    with pytest.raises(TargetScopeError, match="SCOPE-WRONG-PROJECT"):
        verify_target_scope(scope_token, [public_key_to_verifier_key(owner_key)], project_id=PROJECT_B, now=NOW)


def test_tampered_scope_token_denied(owner_key, scope_token):
    tampered = scope_token[:-8] + ("A" * 8)
    with pytest.raises(TargetScopeError, match="SCOPE-INVALID"):
        verify_target_scope(tampered, [public_key_to_verifier_key(owner_key)], project_id=PROJECT_A, now=NOW)


def test_revoked_key_epoch_denied(owner_key, scope_token):
    """The key-epoch kill switch (ADR-0010) extends to TargetScopes."""
    vk = public_key_to_verifier_key(owner_key)
    rotated = VerifierKey(public_key=vk.public_key, key_epoch=2, issuer=vk.issuer, kid=vk.kid)
    with pytest.raises(TargetScopeError, match="SCOPE-WRONG-EPOCH"):
        verify_target_scope(scope_token, [rotated], project_id=PROJECT_A, now=NOW)


# --- Gateway enforcement ------------------------------------------------------


def test_in_scope_request_allowed(gateway, scope_token):
    decision = gateway.decide_external(
        EgressRequest(destination=HOST, protocol="tcp", port=443, payload_bytes=512),
        scope_token,
        project_id=PROJECT_A,
        permit_jti=UUID("00000000-0000-4000-8000-0000000000f1"),
        now=NOW,
    )
    assert decision.allowed is True
    assert decision.scope_jti == SCOPE_JTI
    assert decision.scope_claims is not None
    assert decision.scope_claims.authorizer == "affan80"
    assert len(gateway.decisions) == 1


def test_out_of_scope_destination_denied(gateway, scope_token):
    decision = gateway.decide_external(
        EgressRequest(destination="198.51.100.9", protocol="tcp", port=443, payload_bytes=512),
        scope_token,
        project_id=PROJECT_A,
        permit_jti=None,
        now=NOW,
    )
    assert decision.allowed is False
    assert decision.reason == "SCOPE-OUT-OF-SCOPE"
    assert len(gateway.decisions) == 1  # denial is logged too


def test_out_of_scope_port_denied(gateway, scope_token):
    decision = gateway.decide_external(
        EgressRequest(destination=HOST, protocol="tcp", port=8080, payload_bytes=512),
        scope_token,
        project_id=PROJECT_A,
        permit_jti=None,
        now=NOW,
    )
    assert decision.allowed is False
    assert decision.reason == "SCOPE-OUT-OF-SCOPE"


def test_scope_budget_exhausted_denied(gateway, scope_token):
    for _ in range(4):
        decision = gateway.decide_external(
            EgressRequest(destination=HOST, protocol="tcp", port=443, payload_bytes=512),
            scope_token,
            project_id=PROJECT_A,
            permit_jti=None,
            now=NOW,
        )
        assert decision.allowed is True
    exhausted = gateway.decide_external(
        EgressRequest(destination=HOST, protocol="tcp", port=443, payload_bytes=512),
        scope_token,
        project_id=PROJECT_A,
        permit_jti=None,
        now=NOW,
    )
    assert exhausted.allowed is False
    assert exhausted.reason == "SCOPE-BUDGET-EXCEEDED"


def test_forged_worker_values_ignored(gateway, scope_token):
    """Rule 7: decisions come from the signed claims, never the request's assertions."""
    decision = gateway.decide_external(
        EgressRequest(
            destination=HOST,
            protocol="tcp",
            port=443,
            payload_bytes=512,
            worker_policy={"hosts": ["0.0.0.0/0"], "budget_bytes": 999_999_999},
        ),
        scope_token,
        project_id=PROJECT_A,
        permit_jti=None,
        now=NOW,
    )
    assert decision.allowed is True
    # the forged assertion is visible in the audit detail, but never enforced
    assert decision.worker_policy == {"hosts": ["0.0.0.0/0"], "budget_bytes": 999_999_999}


def test_invalid_scope_token_denied_and_logged(gateway):
    decision = gateway.decide_external(
        EgressRequest(destination=HOST, protocol="tcp", port=443, payload_bytes=512),
        "v4.public.not-a-real-token",
        project_id=PROJECT_A,
        permit_jti=None,
        now=NOW,
    )
    assert decision.allowed is False
    assert decision.reason == "SCOPE-INVALID"
    assert decision.scope_claims is None
    assert len(gateway.decisions) == 1


def test_gateway_without_scope_keys_denies_external(scope_token):
    gw = SecurityGateway(rules=())
    decision = gw.decide_external(
        EgressRequest(destination=HOST, protocol="tcp", port=443, payload_bytes=512),
        scope_token,
        project_id=PROJECT_A,
        permit_jti=None,
        now=NOW,
    )
    assert decision.allowed is False
    assert decision.reason == "SCOPE-INVALID"


# --- Worker flow --------------------------------------------------------------


def test_worker_accepts_external_target_scope(scope_token):
    scope = parse_target_scope(external_target(scope_token))
    assert isinstance(scope, ExternalTargetScope)
    assert scope.check["check"] == "banner-grab"
    assert scope.scope_token == scope_token


def test_malformed_external_scope_refused_at_parse(scope_token):
    """An external scope without the check or the signed token is malformed."""
    bare = json.dumps({"kind": "external-target", "host": "10.0.0.5", "ports": [80]}, sort_keys=True)
    with pytest.raises(ScopeError, match="SCOPE-MALFORMED"):
        parse_target_scope(bare)


def test_external_run_passes_gateway_and_sends(gateway, scope_token, transport, owner_key):
    outcome = run_with(scope_token, gateway=gateway, transport=transport, owner_key=owner_key)
    assert outcome.result["matched"] is True
    assert len(transport.sent) == 1  # exactly one decision-approved send
    assert outcome.result["scope_jti"] == str(SCOPE_JTI)
    assert outcome.result["egress"] == "allowed"


def test_external_run_denied_out_of_scope_sends_nothing(gateway, scope_token, transport, owner_key):
    outcome = run_with(
        scope_token,
        gateway=gateway,
        transport=transport,
        check=external_check(port=8080),  # outside the signed scope
        owner_key=owner_key,
    )
    assert transport.sent == []  # nothing left the lab (rule 6)
    assert outcome.result["egress"] == "denied"
    assert outcome.result["reason"] == "SCOPE-OUT-OF-SCOPE"


def test_external_run_refused_without_gateway(scope_token, transport):
    """Offline-first default (#94): no wired gateway, no external run."""
    with pytest.raises(ScopeError, match="SCOPE-GATEWAY-REQUIRED"):
        run_with(scope_token, gateway=None, transport=transport)


def test_evidence_records_verified_scope(gateway, scope_token, transport, owner_key):
    """The signed evidence carries the verified scope's identity (ADR-0019)."""
    signer = EvidenceSigner.generate()
    outcome = run_with(scope_token, gateway=gateway, transport=transport, owner_key=owner_key, signer=signer)
    verifier = EvidenceVerifier(signer._public_key, signer.kid)
    assert verifier.verify(outcome.record) is True
    # the result bytes are exactly what the record hashes, and they carry
    # the verified scope: scope id, decision id, authorizer, doc hash
    result_bytes = json.dumps(outcome.result, sort_keys=True).encode("utf-8")
    import hashlib

    assert outcome.record.result_hash == hashlib.sha256(result_bytes).hexdigest()
    assert outcome.result["doc_hash"] == DOC_SHA
    assert outcome.result["authorizer"] == "affan80"
    assert outcome.result["decision_id"]
    assert outcome.result["scope_jti"] == str(SCOPE_JTI)
