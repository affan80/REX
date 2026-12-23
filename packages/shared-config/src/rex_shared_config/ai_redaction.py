"""AI data classification and redaction for the AI gateway (ADR-0012, issue #80).

Four-level classification scheme (closed enum, condition 1):
  public      — already-public information; sent unredacted
  internal    — REX-internal; sent after by-key redaction
  confidential — customer analysis data; sent after full redaction, if AI-consent on
  restricted  — PII, secrets, keys; NEVER sent (refused, condition 5)

The redactor extends the existing log redactor with AI-specific patterns:
email, phone, credit-card, IP addresses, user/project paths, URLs with userinfo.

Fail closed (condition 5): if classification fails, default to restricted and refuse.
"""

from __future__ import annotations

import re
from enum import StrEnum

from rex_shared_config.redaction import redact_event


class Classification(StrEnum):
    """Four-level classification scheme (ADR-0012 condition 1). Closed enum."""

    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    RESTRICTED = "restricted"


# AI-specific redaction patterns (condition 3)
_EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")
_PHONE_RE = re.compile(r"\b\d{3}[-.]?\d{3}[-.]?\d{4}\b")
_CREDIT_CARD_RE = re.compile(r"\b\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b")
_IPV4_RE = re.compile(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b")
_IPV6_RE = re.compile(r"\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b")
_USER_PATH_RE = re.compile(r"/(?:home|Users)/[a-zA-Z0-9_-]+")
_URL_USERINFO_RE = re.compile(r"https?://[^:]+:[^@]+@")


def redact_for_ai(text: str, classification: Classification) -> str:
    """Redact text based on its classification level (ADR-0012 condition 3, 4).

    A pure function with no I/O and no model dependency (condition 3).

    Args:
        text: the text to redact
        classification: the classification level

    Returns:
        The redacted text, or empty string if classification is restricted.
    """
    if classification == Classification.PUBLIC:
        # No redaction (condition 4)
        return text

    if classification == Classification.RESTRICTED:
        # Never sent (condition 4) — return empty to signal refusal
        return ""

    # Internal and confidential: apply secret-shape patterns (by-key + by-shape)
    # Reuse the existing log redactor's patterns by calling redact_event on a dict
    result = redact_event({"data": text})
    redacted = result.get("data", text)
    if not isinstance(redacted, str):
        redacted = str(redacted)

    if classification == Classification.INTERNAL:
        # Internal: by-key + by-shape (secret patterns only)
        return redacted

    # Confidential: full redaction (secret patterns + PII patterns)
    redacted = _EMAIL_RE.sub("[REDACTED]", redacted)
    redacted = _PHONE_RE.sub("[REDACTED]", redacted)
    redacted = _CREDIT_CARD_RE.sub("[REDACTED]", redacted)
    redacted = _IPV4_RE.sub("[REDACTED]", redacted)
    redacted = _IPV6_RE.sub("[REDACTED]", redacted)
    redacted = _USER_PATH_RE.sub("/home/[REDACTED]", redacted)
    redacted = _URL_USERINFO_RE.sub("https://[REDACTED]@", redacted)

    return redacted


def classify_context(source: str, ai_consent: bool = False) -> Classification:
    """Classify a chunk of AI-bound context (ADR-0012 conditions 1, 5).

    The label is set from the context's source, never from the model's output (condition 9).

    Args:
        source: where the context came from (e.g. "tool_output", "cve_description", "unknown")
        ai_consent: whether the project has AI consent enabled

    Returns:
        The classification level. Defaults to RESTRICTED if source is unknown (fail closed, condition 5).
    """
    # Known public sources
    if source in ("cve_description", "official_docs", "rex_readme"):
        return Classification.PUBLIC

    # Known internal sources
    if source in ("job_id", "operation_name", "tool_name", "rex_internal"):
        return Classification.INTERNAL

    # Known confidential sources (customer analysis data, not PII)
    if source in ("tool_output", "decompiled_string", "yara_hit", "finding_description"):
        return Classification.CONFIDENTIAL

    # Unknown source: fail closed (condition 5)
    return Classification.RESTRICTED


def should_send(classification: Classification, ai_consent: bool = False) -> bool:
    """Whether content at this classification level should be sent (condition 4).

    Args:
        classification: the classification level
        ai_consent: whether the project has AI consent enabled

    Returns:
        True if the content may be sent; False if it must be refused.
    """
    if classification == Classification.RESTRICTED:
        return False  # Never sent (condition 4)
    if classification == Classification.CONFIDENTIAL:
        return ai_consent  # Only with AI consent
    return True  # public and internal are always sent


__all__ = [
    "Classification",
    "classify_context",
    "redact_for_ai",
    "should_send",
]
