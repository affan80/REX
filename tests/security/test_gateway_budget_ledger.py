"""Regression tests for persistent gateway budget accounting (issue #272).

The gateway's budgets used to live in per-process dicts: a restart reset the
budget and N replicas multiplied it. The fix routes every budget charge
through a ``BudgetLedger`` — an atomic compare-and-add primitive. The default
stays in-memory (identical behavior for standalone kernels); a SQLite-backed
ledger survives restarts and aggregates replicas that share the same store.
"""

from __future__ import annotations

from uuid import UUID

import pytest
from rex_shared_config.budgets import InMemoryBudgetLedger, SqliteBudgetLedger
from rex_service_kit.gateway import EgressRequest, EgressRule, SecurityGateway
from rex_service_kit.permits import generate_signing_key, public_key_to_verifier_key
from rex_service_kit.target_scope import TargetScopeClaims, issue_target_scope

PROJECT_A = UUID("00000000-0000-4000-8000-00000000000a")
SCOPE_JTI = UUID("00000000-0000-4000-8000-000000005c0e")
NOW = 1_800_000_000


def small_rule() -> tuple[EgressRule, ...]:
    return (
        EgressRule(
            rule_id="debian-mirror",
            destination="deb.debian.org",
            protocol="tcp",
            ports=(443,),
            budget_bytes=1000,
            purpose="apt packages",
        ),
    )


def request(payload_bytes: int = 600) -> EgressRequest:
    return EgressRequest(
        destination="deb.debian.org",
        protocol="tcp",
        port=443,
        payload_bytes=payload_bytes,
        worker_policy=None,
    )


def sqlite_gateway(path: str) -> SecurityGateway:
    return SecurityGateway(small_rule(), budget_ledger=SqliteBudgetLedger(path))


def make_scope_claims(**overrides) -> TargetScopeClaims:
    values: dict = dict(
        scope_jti=SCOPE_JTI,
        project_id=PROJECT_A,
        authorizer="affan80",
        hosts=("example.com",),
        protocols={"tcp": (443,)},
        not_before=NOW - 3600,
        not_after=NOW + 3600,
        budget_bytes=1000,
        doc_hash="ab" * 32,
        key_epoch=1,
    )
    values.update(overrides)
    return TargetScopeClaims(**values)


def external_request(payload_bytes: int = 600) -> EgressRequest:
    return EgressRequest(
        destination="example.com",
        protocol="tcp",
        port=443,
        payload_bytes=payload_bytes,
        worker_policy=None,
    )


# --- restart persistence -----------------------------------------------------


def test_rule_budget_survives_gateway_restart(tmp_path) -> None:
    store = str(tmp_path / "budgets.sqlite")
    first = sqlite_gateway(store)
    assert first.decide(request(600), project_id=PROJECT_A).allowed is True
    assert first.decide(request(600), project_id=PROJECT_A).allowed is False  # 1200 > 1000

    # A fresh gateway process (same pinned rules, same store) must NOT
    # re-grant the budget — the whole point of issue #272.
    second = sqlite_gateway(store)
    decision = second.decide(request(600), project_id=PROJECT_A)
    assert decision.allowed is False
    assert decision.reason == "BUDGET-EXCEEDED"


def test_scope_budget_survives_gateway_restart(tmp_path) -> None:
    store = str(tmp_path / "scope-budgets.sqlite")
    owner_key = generate_signing_key(key_epoch=1)
    token = issue_target_scope(owner_key, make_scope_claims())
    verifier = public_key_to_verifier_key(owner_key)

    first = SecurityGateway((), scope_verifier_keys=(verifier,), budget_ledger=SqliteBudgetLedger(store))
    assert first.decide_external(external_request(600), token, project_id=PROJECT_A, now=NOW).allowed is True
    assert first.decide_external(external_request(600), token, project_id=PROJECT_A, now=NOW).allowed is False

    # Restart with the same pinned keys: the scope budget must still be spent.
    second = SecurityGateway((), scope_verifier_keys=(verifier,), budget_ledger=SqliteBudgetLedger(store))
    decision = second.decide_external(external_request(600), token, project_id=PROJECT_A, now=NOW)
    assert decision.allowed is False
    assert decision.reason == "SCOPE-BUDGET-EXCEEDED"


# --- replica aggregation -----------------------------------------------------


def test_replicas_sharing_one_store_aggregate(tmp_path) -> None:
    store = str(tmp_path / "shared.sqlite")
    replica_a = sqlite_gateway(store)
    replica_b = sqlite_gateway(store)
    # Two replicas alternating requests share ONE budget of 1000, not two.
    assert replica_a.decide(request(600), project_id=PROJECT_A).allowed is True
    assert replica_b.decide(request(400), project_id=PROJECT_A).allowed is True
    assert replica_a.decide(request(10), project_id=PROJECT_A).allowed is False
    assert replica_b.decide(request(10), project_id=PROJECT_A).allowed is False


def test_replicas_with_separate_stores_do_not_aggregate(tmp_path) -> None:
    # Documents the deployment requirement: per-replica stores mean the
    # effective budget is N x the signed budget (issue #272 impact).
    replica_a = sqlite_gateway(str(tmp_path / "a.sqlite"))
    replica_b = sqlite_gateway(str(tmp_path / "b.sqlite"))
    assert replica_a.decide(request(600), project_id=PROJECT_A).allowed is True
    assert replica_b.decide(request(600), project_id=PROJECT_A).allowed is True


# --- atomicity: denied requests consume nothing ------------------------------


def test_denied_request_does_not_consume_budget(tmp_path) -> None:
    store = str(tmp_path / "atomic.sqlite")
    gateway = sqlite_gateway(store)
    assert gateway.decide(request(600), project_id=PROJECT_A).allowed is True
    over = gateway.decide(request(600), project_id=PROJECT_A)
    assert over.allowed is False and over.reason == "BUDGET-EXCEEDED"
    # The denied 600 bytes must not have been charged: 600 + 10 still fits.
    assert gateway.decide(request(10), project_id=PROJECT_A).allowed is True


def test_denied_scope_request_does_not_consume_budget(tmp_path) -> None:
    store = str(tmp_path / "scope-atomic.sqlite")
    owner_key = generate_signing_key(key_epoch=1)
    token = issue_target_scope(owner_key, make_scope_claims())
    gateway = SecurityGateway(
        (), scope_verifier_keys=(public_key_to_verifier_key(owner_key),), budget_ledger=SqliteBudgetLedger(store)
    )
    assert gateway.decide_external(external_request(600), token, project_id=PROJECT_A, now=NOW).allowed is True
    denied = gateway.decide_external(external_request(600), token, project_id=PROJECT_A, now=NOW)
    assert denied.allowed is False and denied.reason == "SCOPE-BUDGET-EXCEEDED"
    assert gateway.decide_external(external_request(10), token, project_id=PROJECT_A, now=NOW).allowed is True


# --- append-only event trail --------------------------------------------------


def test_every_allowed_charge_is_recorded_in_the_event_trail(tmp_path) -> None:
    store = str(tmp_path / "trail.sqlite")
    gateway = sqlite_gateway(store)
    gateway.decide(request(600), project_id=PROJECT_A)
    gateway.decide(request(100), project_id=PROJECT_A)
    ledger = SqliteBudgetLedger(store)
    events = ledger.events()
    assert len(events) == 2
    assert events[0]["key"] == "rule:debian-mirror"
    assert events[0]["delta"] == 600
    assert events[1]["delta"] == 100
    assert ledger.used("rule:debian-mirror") == 700


def test_exact_budget_boundary_is_allowed(tmp_path) -> None:
    store = str(tmp_path / "boundary.sqlite")
    gateway = sqlite_gateway(store)
    assert gateway.decide(request(1000), project_id=PROJECT_A).allowed is True
    assert gateway.decide(request(1), project_id=PROJECT_A).allowed is False


# --- in-memory default --------------------------------------------------------


def test_in_memory_ledger_is_atomic_under_concurrency() -> None:
    import threading

    ledger = InMemoryBudgetLedger()
    results: list[bool] = []
    barrier = threading.Barrier(8)

    def worker() -> None:
        barrier.wait()
        charge = ledger.try_charge("k", 100, 400)
        results.append(charge.allowed)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    # Exactly 4 of 8 concurrent charges fit the 400-byte budget.
    assert results.count(True) == 4
    assert ledger.used("k") == 400


def test_gateway_default_ledger_is_in_memory() -> None:
    gateway = SecurityGateway(small_rule())
    assert isinstance(gateway.budget_ledger, InMemoryBudgetLedger)


@pytest.mark.parametrize("delta", [0, -1])
def test_ledger_rejects_non_positive_delta(delta: int) -> None:
    ledger = InMemoryBudgetLedger()
    with pytest.raises(ValueError):
        ledger.try_charge("k", delta, 100)


def test_sqlite_ledger_rejects_negative_delta(tmp_path) -> None:
    ledger = SqliteBudgetLedger(str(tmp_path / "neg.sqlite"))
    with pytest.raises(ValueError):
        ledger.try_charge("k", -1, 100)


# --- refunds (reservation reconciliation primitive, used by #255) -------------


def test_refund_releases_reserved_budget() -> None:
    ledger = InMemoryBudgetLedger()
    assert ledger.try_charge("k", 600, 1000).allowed is True
    assert ledger.refund("k", 500) == 100
    # The freed room is spendable again.
    assert ledger.try_charge("k", 500, 1000).allowed is True
    assert ledger.used("k") == 600


def test_refund_floors_at_zero() -> None:
    ledger = InMemoryBudgetLedger()
    assert ledger.try_charge("k", 100, 1000).allowed is True
    assert ledger.refund("k", 999) == 0
    assert ledger.used("k") == 0


def test_refund_unknown_key_is_a_noop() -> None:
    ledger = InMemoryBudgetLedger()
    assert ledger.refund("missing", 100) == 0
    assert ledger.used("missing") == 0


def test_refund_rejects_non_positive_delta() -> None:
    ledger = InMemoryBudgetLedger()
    with pytest.raises(ValueError):
        ledger.refund("k", 0)


def test_sqlite_refund_survives_restart_and_is_audited(tmp_path) -> None:
    store = str(tmp_path / "refund.sqlite")
    first = SqliteBudgetLedger(store)
    assert first.try_charge("scope:x", 800, 1000).allowed is True
    assert first.refund("scope:x", 600) == 200

    # A restarted ledger sees the same reconciled total.
    second = SqliteBudgetLedger(store)
    assert second.used("scope:x") == 200
    kinds = [event["kind"] for event in second.events()]
    assert kinds == ["charge", "refund"]
    assert second.events()[1]["delta"] == 600
