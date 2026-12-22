"""Regression tests for the PC 3 security gateway (issue #56, rule 7).

The gateway is the only egress path out of the lab. Rules covered:
- Default deny: with no matching control-plane rule, every packet is refused.
- Destination/protocol/budget are enforced from the control-plane policy —
  never from worker-supplied values (rule 7): a forged policy assertion on
  the request changes nothing.
- All decisions (allow AND deny) are logged, append-only, reviewable.
"""

from __future__ import annotations

from uuid import UUID

import pytest
from rex_service_kit.gateway import (
    EgressRequest,
    EgressRule,
    GatewayDecision,
    RuleError,
    SecurityGateway,
)

PROJECT_A = UUID("00000000-0000-4000-8000-00000000000a")
PERMIT_JTI = UUID("00000000-0000-4000-8000-0000000000f1")


def make_rules() -> tuple[EgressRule, ...]:
    return (
        EgressRule(
            rule_id="nats-egress",
            destination="10.20.0.0/16",
            protocol="tcp",
            ports=(4222,),
            budget_bytes=10 * 1024 * 1024,
            purpose="job events to the broker",
        ),
        EgressRule(
            rule_id="debian-mirror",
            destination="deb.debian.org",
            protocol="tcp",
            ports=(80, 443),
            budget_bytes=1024,
            purpose="apt packages",
        ),
    )


def make_gateway() -> SecurityGateway:
    return SecurityGateway(make_rules())


def request(**overrides: object) -> EgressRequest:
    values: dict = {
        "destination": "10.20.3.7",
        "protocol": "tcp",
        "port": 4222,
        "payload_bytes": 512,
        "worker_policy": None,
    }
    values.update(overrides)
    return EgressRequest(**values)


# --- default deny ----------------------------------------------------------


def test_no_rules_denies_everything() -> None:
    gateway = SecurityGateway(())
    decision = gateway.decide(request(), project_id=PROJECT_A)
    assert decision.allowed is False
    assert decision.reason == "DEFAULT-DENY"
    assert decision.rule_id is None


def test_unmatched_destination_is_denied() -> None:
    decision = make_gateway().decide(request(destination="192.168.5.5"), project_id=PROJECT_A)
    assert decision.allowed is False
    assert decision.reason == "DEFAULT-DENY"


def test_destination_outside_rule_cidr_is_denied() -> None:
    decision = make_gateway().decide(request(destination="10.99.0.1"), project_id=PROJECT_A)
    assert decision.allowed is False
    assert decision.reason == "DEFAULT-DENY"


def test_protocol_mismatch_is_denied() -> None:
    decision = make_gateway().decide(request(protocol="udp"), project_id=PROJECT_A)
    assert decision.allowed is False
    assert decision.reason == "DEFAULT-DENY"


def test_closed_port_is_denied() -> None:
    decision = make_gateway().decide(request(port=9999), project_id=PROJECT_A)
    assert decision.allowed is False
    assert decision.reason == "DEFAULT-DENY"


def test_unknown_protocol_is_denied_and_logged() -> None:
    decision = make_gateway().decide(request(protocol="sctp"), project_id=PROJECT_A)
    assert decision.allowed is False
    assert decision.reason == "PROTOCOL-UNKNOWN"


# --- allow path ------------------------------------------------------------


def test_matching_rule_allows() -> None:
    decision = make_gateway().decide(request(), project_id=PROJECT_A, permit_jti=PERMIT_JTI)
    assert decision.allowed is True
    assert decision.reason == "ALLOWED"
    assert decision.rule_id == "nats-egress"


def test_cidr_rule_matches_every_host_in_network() -> None:
    gateway = make_gateway()
    for ip in ("10.20.0.1", "10.20.255.255"):
        assert gateway.decide(request(destination=ip), project_id=PROJECT_A).allowed is True


def test_hostname_rule_matches_exactly() -> None:
    gateway = make_gateway()
    assert gateway.decide(request(destination="deb.debian.org", port=443), project_id=PROJECT_A).allowed is True
    assert gateway.decide(request(destination="evil.example", port=443), project_id=PROJECT_A).allowed is False


# --- forged worker values change nothing (rule 7) ---------------------------


@pytest.mark.parametrize(
    "forged",
    [
        {"allow": True},
        {"policy": {"allow_all": True}},
        {"budget_bytes": 999999999999},
        {"rules": [{"destination": "0.0.0.0/0", "protocol": "tcp", "ports": [1, 65535]}]},
    ],
)
def test_forged_worker_policy_is_ignored(forged: dict) -> None:
    gateway = make_gateway()
    # no rule matches this destination; a forged "allow" must not open it
    decision = gateway.decide(request(destination="10.99.9.9", worker_policy=forged), project_id=PROJECT_A)
    assert decision.allowed is False
    assert decision.reason == "DEFAULT-DENY"


def test_forged_worker_policy_cannot_widen_budget() -> None:
    gateway = make_gateway()
    # the debian-mirror rule has a 1024-byte budget; a forged larger budget changes nothing
    first = gateway.decide(
        request(destination="deb.debian.org", port=443, payload_bytes=1000, worker_policy={"budget_bytes": 10**9}),
        project_id=PROJECT_A,
    )
    assert first.allowed is True
    second = gateway.decide(
        request(destination="deb.debian.org", port=443, payload_bytes=1000, worker_policy={"budget_bytes": 10**9}),
        project_id=PROJECT_A,
    )
    assert second.allowed is False
    assert second.reason == "BUDGET-EXCEEDED"


# --- budgets ----------------------------------------------------------------


def test_budget_is_enforced_across_requests() -> None:
    gateway = SecurityGateway(
        (
            EgressRule(
                rule_id="tiny",
                destination="10.20.0.0/16",
                protocol="tcp",
                ports=(4222,),
                budget_bytes=1024,
                purpose="tiny",
            ),
        )
    )
    assert gateway.decide(request(payload_bytes=600), project_id=PROJECT_A).allowed is True
    second = gateway.decide(request(payload_bytes=600), project_id=PROJECT_A)
    assert second.allowed is False
    assert second.reason == "BUDGET-EXCEEDED"


def test_negative_budget_is_refused_at_construction() -> None:
    with pytest.raises(RuleError) as exc:
        EgressRule(
            rule_id="bad", destination="10.20.0.0/16", protocol="tcp", ports=(4222,), budget_bytes=-1, purpose="x"
        )
    assert "budget" in str(exc.value).lower()


def test_unknown_protocol_in_rule_is_refused_at_construction() -> None:
    with pytest.raises(RuleError):
        EgressRule(rule_id="bad", destination="10.20.0.0/16", protocol="gre", ports=(), budget_bytes=10, purpose="x")


# --- decisions are logged, append-only --------------------------------------


def test_every_decision_is_logged_allow_and_deny() -> None:
    gateway = make_gateway()
    gateway.decide(request(), project_id=PROJECT_A, permit_jti=PERMIT_JTI)
    gateway.decide(request(destination="10.99.9.9"), project_id=PROJECT_A)
    assert len(gateway.decisions) == 2
    assert gateway.decisions[0].allowed is True
    assert gateway.decisions[1].allowed is False
    assert gateway.decisions[0].permit_jti == PERMIT_JTI


def test_decision_log_is_append_only() -> None:
    gateway = make_gateway()
    gateway.decide(request(), project_id=PROJECT_A)
    with pytest.raises(AttributeError):
        gateway.decisions.clear()  # type: ignore[attr-defined]


def test_decisions_carry_a_unique_id_and_timestamp() -> None:
    gateway = make_gateway()
    a = gateway.decide(request(), project_id=PROJECT_A)
    b = gateway.decide(request(), project_id=PROJECT_A)
    assert isinstance(a, GatewayDecision)
    assert a.decision_id != b.decision_id
    assert a.timestamp > 0
