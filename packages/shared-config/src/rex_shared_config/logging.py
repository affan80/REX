"""Structured JSON logging with OpenTelemetry trace ids and secret redaction (issue #42).

One pipeline serves both ``structlog`` loggers and the standard library ``logging`` module, so a
third-party library's log lines are formatted, enriched and redacted exactly like ours. Output is one
JSON object per line with a UTC ``timestamp``, ``level``, ``service``, the ``event`` text and, inside
an OpenTelemetry span, its ``trace_id`` and ``span_id``.

Every event is redacted value by value before it is rendered (see ``redaction``).
"""

from __future__ import annotations

import json
import logging
import sys
from typing import TextIO

import structlog
from opentelemetry import trace
from structlog.typing import EventDict, Processor, WrappedLogger

from rex_shared_config.redaction import REDACTED, UNLOGGABLE, redact_event

_HANDLER_MARK = "_rex_handler"
_LEVELS = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}


def _redact(_logger: WrappedLogger, _method: str, event_dict: EventDict) -> EventDict:
    return redact_event(event_dict)


def _add_trace_ids(_logger: WrappedLogger, _method: str, event_dict: EventDict) -> EventDict:
    context = trace.get_current_span().get_span_context()
    if context.is_valid:
        event_dict["trace_id"] = format(context.trace_id, "032x")
        event_dict["span_id"] = format(context.span_id, "016x")
    return event_dict


def _add_service(service_name: str) -> Processor:
    def add(_logger: WrappedLogger, _method: str, event_dict: EventDict) -> EventDict:
        event_dict.setdefault("service", service_name)
        return event_dict

    return add


def _render(_logger: WrappedLogger, _method: str, event_dict: EventDict) -> str:
    """Serialise to one JSON line.

    The event was redacted value by value before it got here. The finished line is deliberately NOT
    scrubbed again with regular expressions: a pattern that rewrites escaped JSON can corrupt the
    line and even leave part of a secret behind.
    """
    try:
        return json.dumps(event_dict, default=lambda o: UNLOGGABLE, ensure_ascii=False)
    except Exception:
        return json.dumps({"event": UNLOGGABLE, "level": str(event_dict.get("level", "error"))})


def configure_logging(service_name: str, level: str = "INFO", stream: TextIO | None = None) -> None:
    """Send all logging, ours and third-party, through the redacting JSON pipeline.

    Safe to call again: the previous REX handler is replaced, so lines are never duplicated.
    """
    if not isinstance(level, str) or level.upper() not in _LEVELS:
        raise ValueError(f"log level must be one of {sorted(_LEVELS)}")
    level = level.upper()

    shared: list[Processor] = [
        structlog.contextvars.merge_contextvars,
        structlog.stdlib.add_log_level,
        structlog.processors.TimeStamper(fmt="iso", utc=True),
        _add_service(service_name),
        _add_trace_ids,
        structlog.processors.StackInfoRenderer(),
        structlog.processors.format_exc_info,
    ]
    structlog.configure(
        processors=[*shared, _redact, structlog.stdlib.ProcessorFormatter.wrap_for_formatter],
        logger_factory=structlog.stdlib.LoggerFactory(),
        wrapper_class=structlog.stdlib.BoundLogger,
        cache_logger_on_first_use=False,
    )
    formatter = structlog.stdlib.ProcessorFormatter(
        foreign_pre_chain=[*shared, structlog.stdlib.ExtraAdder()],
        processors=[structlog.stdlib.ProcessorFormatter.remove_processors_meta, _redact, _render],
    )
    handler = logging.StreamHandler(stream if stream is not None else sys.stdout)
    handler.setFormatter(formatter)
    setattr(handler, _HANDLER_MARK, True)

    root = logging.getLogger()
    for existing in [h for h in root.handlers if getattr(h, _HANDLER_MARK, False)]:
        root.removeHandler(existing)
    root.addHandler(handler)
    root.setLevel(level)


def get_logger(name: str | None = None) -> structlog.stdlib.BoundLogger:
    """A logger that writes through the pipeline set up by ``configure_logging``."""
    return structlog.get_logger(name)


__all__ = ["REDACTED", "configure_logging", "get_logger"]
