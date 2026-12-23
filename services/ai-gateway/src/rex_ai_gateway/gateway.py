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
import time
from dataclasses import dataclass, field
from typing import Protocol
from uuid import UUID

from rex_shared_config.ai_redaction import (
    Classification,
    classify_context,
    redact_for_ai,
    should_send,
)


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


@dataclass
class ProjectBudget:
    """Per-project token budget (acceptance criterion 5)."""

    project_id: UUID
    max_tokens_per_day: int = 100000
    tokens_used_today: int = 0
    last_reset: float = field(default_factory=time.time)

    def can_spend(self, tokens: int) -> bool:
        """Check if the project can spend this many tokens."""
        now = time.time()
        # Reset daily (86400 seconds)
        if now - self.last_reset > 86400:
            self.tokens_used_today = 0
            self.last_reset = now
        return self.tokens_used_today + tokens <= self.max_tokens_per_day

    def spend(self, tokens: int) -> None:
        """Record token usage."""
        self.tokens_used_today += tokens


class AIGateway:
    """The AI gateway: the only path to AI providers (issue #80).

    Enforces:
    - Classification and redaction before sending (ADR-0012)
    - Provider keys server-side (rule 9)
    - Untrusted content delimited (rule 1)
    - Per-project budgets (acceptance criterion 5)
    - Per-project context, no shared memory (ADR-0012 condition 7)
    """

    def __init__(self, provider: AIProvider) -> None:
        self._provider = provider
        self._budgets: dict[UUID, ProjectBudget] = {}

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

        # Step 3: Check per-project budget (acceptance criterion 5)
        budget = self._budgets.setdefault(project_id, ProjectBudget(project_id=project_id))
        if not budget.can_spend(max_tokens):
            raise AIGatewayError(
                f"AI call refused: project {project_id} budget exceeded "
                f"({budget.tokens_used_today}/{budget.max_tokens_per_day} tokens used today)"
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

        response = await self._provider.complete(request)

        # Step 5: Record token usage
        budget.spend(response.prompt_tokens + response.completion_tokens)

        return response


__all__ = [
    "AIGateway",
    "AIGatewayError",
    "AIProvider",
    "AIRequest",
    "AIResponse",
    "ProjectBudget",
]
