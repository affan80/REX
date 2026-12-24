"""Shared REX settings and structured, redacted logging."""

from rex_shared_config.logging import configure_logging, get_logger
from rex_shared_config.redaction import REDACTED, redact_event, redact_value, scrub_text
from rex_shared_config.settings import RexSettings, validation_errors

__all__ = [
    "REDACTED",
    "RexSettings",
    "configure_logging",
    "get_logger",
    "redact_event",
    "redact_value",
    "scrub_text",
    "validation_errors",
]
