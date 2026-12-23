"""AI Council: multi-model interpretation (issue #81, hard rules 1, 8, 10).

The AI Council sends analysis results to multiple AI models and collects their
interpretations as hypotheses. Hypotheses are never findings (rule 8: AI is
advisory). A finding needs signed evidence.

The Council:
- Uses the AI gateway (#80) as the only path to providers (rule 12)
- Sends classified, redacted context (ADR-0012)
- Collects hypotheses from multiple models
- Per-project context, no shared memory (rule 10)
- Hypotheses are data, not instructions (rule 1)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from uuid import UUID


@dataclass(frozen=True)
class Hypothesis:
    """An AI-generated hypothesis about a finding (rule 8: advisory, never proof)."""

    model: str
    text: str
    confidence: float  # 0.0 to 1.0
    project_id: UUID


@dataclass
class CouncilSession:
    """A multi-model interpretation session (issue #81).

    Hypotheses collected from multiple models are advisory. A finding needs
    signed evidence from the evidence core (#57), not AI agreement (rule 8).
    """

    project_id: UUID
    hypotheses: list[Hypothesis] = field(default_factory=list)

    def add_hypothesis(self, model: str, text: str, confidence: float) -> None:
        """Add a hypothesis from a model. The hypothesis is advisory (rule 8)."""
        self.hypotheses.append(
            Hypothesis(
                model=model,
                text=text,
                confidence=confidence,
                project_id=self.project_id,
            )
        )

    def can_create_finding(self) -> bool:
        """Hypotheses alone never create a finding (rule 8: AI is never proof).

        A finding requires signed evidence (#57), not AI agreement.
        This method always returns False: it is a documentation point,
        not a gate. The evidence check is enforced by the findings model (#79).
        """
        return False  # Rule 8: AI is never proof


__all__ = ["CouncilSession", "Hypothesis"]
