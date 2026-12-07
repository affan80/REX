"""Documentation guardrails for the REX security review (issue #99)."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
THREAT_MODEL = ROOT / "docs/security/threat-model.md"
SECURITY_REVIEW = ROOT / "docs/security/security-review.md"


def test_threat_model_does_not_claim_security_tests_do_not_exist() -> None:
    threat_model = THREAT_MODEL.read_text(encoding="utf-8")
    assert "none exists yet in `tests/security/`" not in threat_model
    assert "Current implementation inventory" in threat_model


def test_accepted_risks_are_development_only() -> None:
    review = SECURITY_REVIEW.read_text(encoding="utf-8").lower()
    assert "accepted development-stage risks" in review
    assert "production readiness remains blocked" in review
    assert "not accepted for production" in review


def test_review_separates_verified_controls_from_unimplemented_controls() -> None:
    review = SECURITY_REVIEW.read_text(encoding="utf-8")
    assert "## 3. Verified repository controls" in review
    assert "## Unimplemented architectural controls" in review
    assert "## 7. Review limitations" in review
    assert "Daybreak" in review
