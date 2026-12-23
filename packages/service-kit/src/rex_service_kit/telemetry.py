"""Minimal OpenTelemetry tracing over the OTLP/HTTP JSON protocol (issue #77).

The walking skeleton must show one trace across services: the API's upload span and the
analysis runner's identify/analyze/evidence spans join one trace, and both export to the
OTLP collector the dev stack and the lab already run (compose parity). This module emits
the OTLP/HTTP JSON payload the collector accepts — the same endpoint format the
compose integration test posts by hand — with zero new dependencies.

Usage:

    with span("rex.upload", endpoint, trace_id=tid, parent_id=sid, attributes={...}) as s:
        ... work ...
        s["attributes"]["rex.artifact.sha256"] = sha

Trace context travels between services as plain data in the event envelope (never a
secret), which is exactly how the runner picks up the API's trace.
"""

from __future__ import annotations

import json
import os
import random
import time
import urllib.error
import urllib.request
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

OTLP_TRACES_PATH = "/v1/traces"
_RANDOM = random.SystemRandom()


def new_trace_id() -> int:
    return _RANDOM.getrandbits(64) | 1  # non-zero, 64-bit (OTLP allows 8 or 16 bytes)


def new_span_id() -> int:
    return _RANDOM.getrandbits(64) | 1


def trace_hex(value: int) -> str:
    return f"{value:032x}" if value > 0xFFFFFFFF else f"{value:016x}"


def span_hex(value: int) -> str:
    return f"{value:016x}"


def endpoint_from_env(env: dict[str, str] | None = None) -> str | None:
    """The OTLP HTTP endpoint to export to, or None when tracing is off."""
    source = os.environ if env is None else env
    base = source.get("OTEL_EXPORTER_OTLP_ENDPOINT")
    return base.rstrip("/") if base else None


def export_spans(endpoint: str, spans: list[dict[str, Any]], *, timeout: float = 10.0) -> bool:
    """POST the OTLP/HTTP JSON payload to the collector. Returns True when accepted (2xx).

    Export failures never raise: tracing must not break the work it observes.
    """
    otlp_spans = [_to_otlp_span(dict(span)) for span in spans]
    service_name = spans[0].get("_service", "rex") if spans else "rex"
    payload = {
        "resourceSpans": [
            {
                "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": service_name}}]},
                "scopeSpans": [
                    {
                        "scope": {"name": "rex-service-kit"},
                        "spans": otlp_spans,
                    }
                ],
            }
        ]
    }
    data = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        f"{endpoint}{OTLP_TRACES_PATH}",
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return 200 <= response.status < 300
    except urllib.error.URLError, OSError:
        return False


def _to_otlp_span(span: dict[str, Any]) -> dict[str, Any]:
    """One span dict to the OTLP JSON shape (times in epoch nanoseconds)."""
    attributes = []
    for key, value in span.get("attributes", {}).items():
        if isinstance(value, bool):
            attributes.append({"key": key, "value": {"boolValue": value}})
        elif isinstance(value, int):
            attributes.append({"key": key, "value": {"intValue": str(value)}})
        else:
            attributes.append({"key": key, "value": {"stringValue": str(value)}})
    return {
        "traceId": trace_hex(span["trace_id"]),
        "spanId": span_hex(span["span_id"]),
        "parentSpanId": span_hex(span["parent_id"]) if span.get("parent_id") else "",
        "name": span["name"],
        "kind": 1,  # SPAN_KIND_INTERNAL
        "startTimeUnixNano": str(span["start_ns"]),
        "endTimeUnixNano": str(span["end_ns"]),
        "attributes": attributes,
        "status": {"code": 2 if span.get("error") else 1},  # 2=ERROR, 1=OK
    }


@contextmanager
def span(
    name: str,
    endpoint: str | None = None,
    *,
    trace_id: int | None = None,
    parent_id: int | None = None,
    service: str = "rex",
    attributes: dict[str, Any] | None = None,
    export_on_exit: bool = True,
) -> Iterator[dict[str, Any]]:
    """Open a span, run the enclosed block, export on clean exit (or mark the error).

    When ``endpoint`` is None the span is still built (so tests and callers can inspect
    it) but nothing is exported: tracing off must never change behaviour.
    """
    current: dict[str, Any] = {
        "name": name,
        "trace_id": trace_id if trace_id is not None else new_trace_id(),
        "span_id": new_span_id(),
        "parent_id": parent_id,
        "start_ns": time.time_ns(),
        "end_ns": 0,
        "attributes": dict(attributes or {}),
        "error": None,
        "_service": service,
    }
    try:
        yield current
    except Exception as exc:
        current["error"] = repr(exc)
        raise
    finally:
        current["end_ns"] = time.time_ns()
        if endpoint is not None and export_on_exit:
            export_spans(endpoint, [current])


__all__ = [
    "endpoint_from_env",
    "export_spans",
    "new_span_id",
    "new_trace_id",
    "span",
    "span_hex",
    "trace_hex",
]
