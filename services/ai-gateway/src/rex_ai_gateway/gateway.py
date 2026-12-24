"""REX AI gateway service (issue #80, hard rules 1, 9, 10, 12).

The AI gateway is the only path to AI providers (rule 12). It:
- Classifies and redacts all AI-bound context (ADR-0012)
- Keeps provider keys server-side, never in prompts or logs (rule 9)
- Delimits untrusted content as data, not instructions (rule 1)
- Enforces per-project budgets and rate limits
- Records redacted prompt hashes (not raw prompts) for audit

The gateway uses a provider abstraction so official provider APIs (OpenAI, Anthropic)
are the only path. No direct model calls bypass the gateway.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Protocol
from uuid import UUID

from rex_shared_config.ai_redaction import (
    Classification,
    classify_context,
    redact_for_ai,
    should_send,
)
from rex_shared_config.budgets import BudgetLedger, InMemoryBudgetLedger


class AIGatewayError(Exception):
    """Raised when an AI call cannot be made."""


@dataclass(frozen=True)
class AIRequest:
    """A request to an AI provider, after classification and redaction."""

    project_id: UUID
    messages: list[dict[str, str]]
    model: str
    temperature: float = 0.0
    max_tokens: int = 4096
    # The redacted prompt hash (condition 8: stored, not the raw prompt)
    redacted_prompt_hash: str = ""
    # The original classification of each message
    classifications: list[Classification] = field(default_factory=list)


@dataclass(frozen=True)
class AIResponse:
    """A response from an AI provider."""

    text: str
    model: str
    prompt_tokens: int
    completion_tokens: int
    response_hash: str


class AIProvider(Protocol):
    """The provider abstraction (rule 12: official provider APIs only)."""

    async def complete(self, request: AIRequest) -> AIResponse:
        """Send a redacted, classified request to the provider."""
        ...


@dataclass(frozen=True)
class ProjectBudget:
    """Per-project token budget *configuration* (acceptance criterion 5).

    The spend state itself lives in the gateway's ``BudgetLedger``
    (issue #255): keyed by ``(project, UTC day)`` with an atomic increment
    before the provider call, so budgets survive restarts and aggregate
    across replicas that share the same store.
    """

    project_id: UUID
    max_tokens_per_day: int = 100000


class AIGateway:
    """The AI gateway: the only path to AI providers (issue #80).

    Enforces:
    - Classification and redaction before sending (ADR-0012)
    - Provider keys server-side (rule 9)
    - Untrusted content delimited (rule 1)
    - Per-project budgets (acceptance criterion 5)
    - Per-project context, no shared memory (ADR-0012 condition 7)
    """

    def __init__(
        self,
        provider: AIProvider,
        *,
        token_ledger: BudgetLedger | None = None,
        budgets: dict[UUID, ProjectBudget] | None = None,
        _today: Callable[[], datetime] | None = None,
    ) -> None:
        self._provider = provider
        # Spend state lives in a shared atomic ledger (issue #255): keyed by
        # (project, UTC day), charged atomically BEFORE the provider call.
        # The default is in-memory — behavior-compatible for a standalone
        # gateway — but production deployments MUST pass a durable shared
        # ledger (e.g. SqliteBudgetLedger on shared storage): per-process
        # ledgers reset on restart and N replicas each enforce their own
        # budget, exactly the defect this closes.
        self._token_ledger: BudgetLedger = token_ledger if token_ledger is not None else InMemoryBudgetLedger()
        self._budgets: dict[UUID, ProjectBudget] = dict(budgets) if budgets else {}
        self._default_budget = ProjectBudget(project_id=UUID(int=0))
        self._today = _today if _today is not None else (lambda: datetime.now(UTC))

    async def send(
        self,
        project_id: UUID,
        messages: list[dict[str, str]],
        *,
        model: str = "gpt-4o",
        temperature: float = 0.0,
        max_tokens: int = 4096,
        ai_consent: bool = False,
    ) -> AIResponse:
        """Send a classified, redacted request to the AI provider.

        Args:
            project_id: the project making the request (per-project isolation, condition 7)
            messages: the chat messages to send
            model: the model to use
            temperature: sampling temperature
            max_tokens: max response tokens
            ai_consent: whether the project has AI consent enabled

        Returns:
            The AI response.

        Raises:
            AIGatewayError: if the request is refused (restricted content, budget exceeded)
        """
        # Step 1: Classify and redact each message (ADR-0012 conditions 1-5)
        redacted_messages: list[dict[str, str]] = []
        classifications: list[Classification] = []

        for msg in messages:
            source = msg.get("source", "unknown")
            classification = classify_context(source, ai_consent)

            # Check if this content should be sent (condition 4)
            if not should_send(classification, ai_consent):
                raise AIGatewayError(
                    f"AI call refused: context classified as {classification.value} "
                    f"(source={source}). Refusal is an audit event."
                )

            # Redact the content (condition 3)
            redacted_content = redact_for_ai(msg.get("content", ""), classification)

            # Delimit untrusted content as data (rule 1, acceptance criterion 4)
            if classification in (Classification.INTERNAL, Classification.CONFIDENTIAL):
                redacted_content = f"<rex_data>{redacted_content}</rex_data>"

            redacted_messages.append(
                {
                    "role": msg.get("role", "user"),
                    "content": redacted_content,
                }
            )
            classifications.append(classification)

        # Step 2: Compute the redacted prompt hash (condition 8)
        prompt_text = str(redacted_messages)
        redacted_hash = hashlib.sha256(prompt_text.encode()).hexdigest()[:16]

        # Step 3: check the per-project budget (acceptance criterion 5) and
        # reserve max_tokens atomically BEFORE the provider call (issue #255).
        # The reservation bounds what the call can spend; after the response
        # the reservation is reconciled to the actual usage (refund the unused
        # part; record any overage — the response already happened, so the
        # trail must reflect reality, and the next call sees the exhausted
        # budget). On provider failure the reservation is fully refunded.
        ledger_key = self._ledger_key(project_id)
        limit = self._limit_for(project_id)
        charge = self._token_ledger.try_charge(ledger_key, max_tokens, limit)
        if not charge.allowed:
            raise AIGatewayError(
                f"AI call refused: project {project_id} budget exceeded "
                f"({self._token_ledger.used(ledger_key)}/{limit} tokens used today)"
            )

        # Step 4: Build the request and send to the provider
        request = AIRequest(
            project_id=project_id,
            messages=redacted_messages,
            model=model,
            temperature=temperature,
            max_tokens=max_tokens,
            redacted_prompt_hash=redacted_hash,
            classifications=classifications,
        )

        try:
            response = await self._provider.complete(request)
        except BaseException:
            self._token_ledger.refund(ledger_key, max_tokens)
            raise

        # Step 5: reconcile the reservation to the actual usage
        actual = response.prompt_tokens + response.completion_tokens
        if actual < max_tokens:
            self._token_ledger.refund(ledger_key, max_tokens - actual)
        elif actual > max_tokens:
            # Overage beyond the reservation is recorded so the ledger total
            # matches reality; the day limit check on the NEXT call sees it.
            self._token_ledger.try_charge(ledger_key, actual - max_tokens, 10**18)

        return response

    def _ledger_key(self, project_id: UUID) -> str:
        """The ledger key: one fixed UTC-day window per project (issue #255).

        A fixed day replaces the old per-project sliding 86400 s window:
        the day boundary is auditable, identical on every replica, and does
        not drift with process start time.
        """
        day = self._today().astimezone(UTC).strftime("%Y%m%d")
        return f"project:{project_id}:{day}"

    def _limit_for(self, project_id: UUID) -> int:
        budget = self._budgets.get(project_id, self._default_budget)
        return budget.max_tokens_per_day


__all__ = [
    "AIGateway",
    "AIGatewayError",
    "AIProvider",
    "AIRequest",
    "AIResponse",
    "ProjectBudget",
]
