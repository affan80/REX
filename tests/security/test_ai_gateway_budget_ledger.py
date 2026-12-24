"""Regression tests for durable AI-gateway token budgets (issue #255).

The per-project token budgets used to live in a per-process dict with a
sliding 86400 s window anchored at first spend: a restart reset all spend,
N replicas each enforced their own budget, and the daily window drifted.
The fix moves spend accounting into the shared atomic ``BudgetLedger``
(#272), keyed by ``(project, UTC day)`` with an atomic increment *before*
the provider call and a reconciliation refund after.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from uuid import UUID

import pytest
from rex_ai_gateway.gateway import AIGateway, AIGatewayError, ProjectBudget
from rex_shared_config.budgets import InMemoryBudgetLedger, SqliteBudgetLedger

PROJECT_A = UUID("00000000-0000-4000-8000-00000000000a")
PROJECT_B = UUID("00000000-0000-4000-8000-00000000000b")


class CountingProvider:
    """A fake AI provider that reports the ledger total while it is called."""

    def __init__(self, ledger=None):
        self.ledger = ledger
        self.calls = 0
        self.reserved_at_call_time: list[int] = []

    async def complete(self, request):
        self.calls += 1
        if self.ledger is not None:
            day = datetime.now(UTC).strftime("%Y%m%d")
            self.reserved_at_call_time.append(self.ledger.used(f"project:{request.project_id}:{day}"))
        from rex_ai_gateway.gateway import AIResponse

        return AIResponse(
            text="test response",
            model=request.model,
            prompt_tokens=100,
            completion_tokens=50,
            response_hash="abc123",
        )


def messages() -> list[dict[str, str]]:
    return [{"role": "user", "content": "test", "source": "cve_description"}]


def _run(coro):
    return asyncio.run(coro)


def make_gateway(ledger, **kwargs) -> AIGateway:
    return AIGateway(CountingProvider(ledger), token_ledger=ledger, **kwargs)


# --- restart persistence ------------------------------------------------------


def test_token_spend_survives_gateway_restart(tmp_path) -> None:
    store = str(tmp_path / "tokens.sqlite")
    first = make_gateway(SqliteBudgetLedger(store))
    _run(first.send(PROJECT_A, messages()))  # 150 tokens spent

    # A restarted gateway (same store) must still see the spent budget.
    second = AIGateway(CountingProvider(), token_ledger=SqliteBudgetLedger(store))
    day = datetime.now(UTC).strftime("%Y%m%d")
    assert second._token_ledger.used(f"project:{PROJECT_A}:{day}") == 150


def test_exhausted_budget_refuses_after_restart(tmp_path) -> None:
    store = str(tmp_path / "tokens-exhausted.sqlite")
    first = make_gateway(
        SqliteBudgetLedger(store), budgets={PROJECT_A: ProjectBudget(project_id=PROJECT_A, max_tokens_per_day=200)}
    )
    _run(first.send(PROJECT_A, messages(), max_tokens=200))  # reserve 200, spend 150

    # Restart: 150 used of 200; a call reserving more than 50 is refused.
    second = AIGateway(
        CountingProvider(),
        token_ledger=SqliteBudgetLedger(store),
        budgets={PROJECT_A: ProjectBudget(project_id=PROJECT_A, max_tokens_per_day=200)},
    )
    with pytest.raises(AIGatewayError, match="budget"):
        _run(second.send(PROJECT_A, messages(), max_tokens=100))
    # A call that still fits (reserving 50) succeeds.
    response = _run(second.send(PROJECT_A, messages(), max_tokens=50))
    assert response.text == "test response"


# --- replica aggregation ------------------------------------------------------


def test_replicas_sharing_one_store_aggregate(tmp_path) -> None:
    store = str(tmp_path / "replica-tokens.sqlite")
    budgets = {PROJECT_A: ProjectBudget(project_id=PROJECT_A, max_tokens_per_day=400)}
    replica_a = AIGateway(CountingProvider(), token_ledger=SqliteBudgetLedger(store), budgets=dict(budgets))
    replica_b = AIGateway(CountingProvider(), token_ledger=SqliteBudgetLedger(store), budgets=dict(budgets))
    _run(replica_a.send(PROJECT_A, messages(), max_tokens=250))  # spends 150
    _run(replica_b.send(PROJECT_A, messages(), max_tokens=250))  # spends 150 → 300 used
    # Both replicas share the same 400/day budget: reserving 150 more exceeds it.
    with pytest.raises(AIGatewayError, match="budget"):
        _run(replica_a.send(PROJECT_A, messages(), max_tokens=150))
    # A reservation that fits the remaining 100 succeeds.
    _run(replica_b.send(PROJECT_A, messages(), max_tokens=100))


def test_replicas_with_separate_stores_do_not_aggregate(tmp_path) -> None:
    # Documents the deployment requirement (issue #255 impact).
    budgets = {PROJECT_A: ProjectBudget(project_id=PROJECT_A, max_tokens_per_day=200)}
    replica_a = AIGateway(
        CountingProvider(), token_ledger=SqliteBudgetLedger(str(tmp_path / "a.sqlite")), budgets=dict(budgets)
    )
    replica_b = AIGateway(
        CountingProvider(), token_ledger=SqliteBudgetLedger(str(tmp_path / "b.sqlite")), budgets=dict(budgets)
    )
    assert _run(replica_a.send(PROJECT_A, messages(), max_tokens=200))
    assert _run(replica_b.send(PROJECT_A, messages(), max_tokens=200))


# --- fixed UTC-day window (no sliding reset) ----------------------------------


def test_budget_does_not_reset_mid_day_by_elapsed_time(tmp_path) -> None:
    # The old sliding window reset 86400 s after first spend. With the fixed
    # UTC-day window, 23 hours of elapsed time within the same day resets nothing.
    ledger = SqliteBudgetLedger(str(tmp_path / "fixed-day.sqlite"))
    day = datetime.now(UTC).strftime("%Y%m%d")
    ledger.try_charge(f"project:{PROJECT_A}:{day}", 90_000, 100_000)
    gateway = AIGateway(CountingProvider(), token_ledger=ledger)
    # 90_000 used; a call reserving 20_000 exceeds the 100_000 day budget even
    # though "23 hours" have passed since the first spend.
    with pytest.raises(AIGatewayError, match="budget"):
        _run(gateway.send(PROJECT_A, messages(), max_tokens=20_000))


def test_new_utc_day_grants_a_fresh_window(tmp_path) -> None:
    store = str(tmp_path / "new-day.sqlite")
    first = AIGateway(
        CountingProvider(),
        token_ledger=SqliteBudgetLedger(store),
        budgets={PROJECT_A: ProjectBudget(project_id=PROJECT_A, max_tokens_per_day=200)},
        _today=lambda: datetime.now(UTC) - timedelta(days=1),
    )
    _run(first.send(PROJECT_A, messages(), max_tokens=200))  # yesterday: exhausted

    second = AIGateway(
        CountingProvider(),
        token_ledger=SqliteBudgetLedger(store),
        budgets={PROJECT_A: ProjectBudget(project_id=PROJECT_A, max_tokens_per_day=200)},
    )
    response = _run(second.send(PROJECT_A, messages(), max_tokens=200))
    assert response.text == "test response"


# --- reservation before the provider call + reconciliation ---------------------


def test_reservation_is_charged_before_provider_call(tmp_path) -> None:
    ledger = SqliteBudgetLedger(str(tmp_path / "reserve.sqlite"))
    provider = CountingProvider(ledger)
    gateway = AIGateway(
        provider, token_ledger=ledger, budgets={PROJECT_A: ProjectBudget(project_id=PROJECT_A, max_tokens_per_day=1000)}
    )
    _run(gateway.send(PROJECT_A, messages(), max_tokens=500))
    # When the provider ran, the reservation (500) was already charged —
    # before, not after, the provider call.
    assert provider.reserved_at_call_time == [500]


def test_unused_reservation_is_refunded_after_response(tmp_path) -> None:
    store = str(tmp_path / "refund.sqlite")
    gateway = make_gateway(
        SqliteBudgetLedger(store), budgets={PROJECT_A: ProjectBudget(project_id=PROJECT_A, max_tokens_per_day=1000)}
    )
    _run(gateway.send(PROJECT_A, messages(), max_tokens=500))  # actual usage 150
    day = datetime.now(UTC).strftime("%Y%m%d")
    ledger = SqliteBudgetLedger(store)
    assert ledger.used(f"project:{PROJECT_A}:{day}") == 150  # 500 reserved − 350 refunded


def test_provider_failure_refunds_the_reservation(tmp_path) -> None:
    class FailingProvider:
        async def complete(self, request):
            raise RuntimeError("provider down")

    store = str(tmp_path / "fail.sqlite")
    ledger = SqliteBudgetLedger(store)
    gateway = AIGateway(
        FailingProvider(),
        token_ledger=ledger,
        budgets={PROJECT_A: ProjectBudget(project_id=PROJECT_A, max_tokens_per_day=1000)},
    )
    with pytest.raises(RuntimeError):
        _run(gateway.send(PROJECT_A, messages(), max_tokens=500))
    day = datetime.now(UTC).strftime("%Y%m%d")
    assert SqliteBudgetLedger(store).used(f"project:{PROJECT_A}:{day}") == 0
    # The next call can still use the full budget.
    ok = AIGateway(
        CountingProvider(),
        token_ledger=SqliteBudgetLedger(store),
        budgets={PROJECT_A: ProjectBudget(project_id=PROJECT_A, max_tokens_per_day=1000)},
    )
    response = _run(ok.send(PROJECT_A, messages(), max_tokens=500))
    assert response.text == "test response"


def test_overage_beyond_reservation_is_recorded(tmp_path) -> None:
    class OverlyGenerousProvider:
        async def complete(self, request):
            from rex_ai_gateway.gateway import AIResponse

            return AIResponse(
                text="big",
                model=request.model,
                prompt_tokens=400,
                completion_tokens=400,
                response_hash="abc123",
            )

    store = str(tmp_path / "overage.sqlite")
    ledger = SqliteBudgetLedger(store)
    gateway = AIGateway(
        OverlyGenerousProvider(),
        token_ledger=ledger,
        budgets={PROJECT_A: ProjectBudget(project_id=PROJECT_A, max_tokens_per_day=1000)},
    )
    # Provider returned 800 tokens although max_tokens reserved 500: the
    # overage (300) is recorded; the day total reflects reality (800).
    _run(gateway.send(PROJECT_A, messages(), max_tokens=500))
    day = datetime.now(UTC).strftime("%Y%m%d")
    assert SqliteBudgetLedger(store).used(f"project:{PROJECT_A}:{day}") == 800
    # The trail shows the reservation charge and the overage charge (no
    # refund: the provider returned more than the reservation covered).
    kinds = [event["kind"] for event in SqliteBudgetLedger(store).events()]
    assert kinds == ["charge", "charge"]
    deltas = [event["delta"] for event in SqliteBudgetLedger(store).events()]
    assert deltas == [500, 300]


# --- existing criterion-5 semantics preserved ----------------------------------


def test_default_ledger_is_in_memory() -> None:
    gateway = AIGateway(CountingProvider())
    assert isinstance(gateway._token_ledger, InMemoryBudgetLedger)


def test_budget_is_per_project() -> None:
    gateway = make_gateway(
        InMemoryBudgetLedger(), budgets={PROJECT_A: ProjectBudget(project_id=PROJECT_A, max_tokens_per_day=200)}
    )
    # Project A: reserving 500 exceeds its 200/day budget.
    with pytest.raises(AIGatewayError, match="budget"):
        _run(gateway.send(PROJECT_A, messages(), max_tokens=500))
    # Project B has the default budget and succeeds.
    response = _run(gateway.send(PROJECT_B, messages(), max_tokens=500))
    assert response.text == "test response"


def test_exhaustion_refuses_even_with_exact_reservation(tmp_path) -> None:
    store = str(tmp_path / "exact.sqlite")
    gateway = make_gateway(
        SqliteBudgetLedger(store), budgets={PROJECT_A: ProjectBudget(project_id=PROJECT_A, max_tokens_per_day=200)}
    )
    _run(gateway.send(PROJECT_A, messages(), max_tokens=200))  # 150 actual
    # used=150 of 200: a reservation of 50 fits exactly; another does not.
    _run(gateway.send(PROJECT_A, messages(), max_tokens=50))
    with pytest.raises(AIGatewayError, match="budget"):
        _run(gateway.send(PROJECT_A, messages(), max_tokens=1))
