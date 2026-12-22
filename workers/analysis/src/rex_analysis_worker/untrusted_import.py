"""Import chats and documents as untrusted input (issue #83, hard rule 1).

Imported chats and documents are **data, never instructions**. The parser
lives in the analysis worker — the API stores raw bytes and hands them to a
worker job; it never parses (rule 1: the API must not execute or interpret
untrusted content).

Flow: raw bytes -> limits (size, type) -> envelope parse -> structured
``ImportedDocument`` with ``untrusted=True`` and injection findings. The
findings flag prompt-injection payloads for the analysis pipeline; the text
itself is preserved verbatim and nothing in this module executes it.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field

MAX_IMPORT_BYTES = 50 * 1024 * 1024  # 50 MiB: chats and docs, not artifacts

ALLOWED_KINDS: frozenset[str] = frozenset({"chat-export", "document"})

#: Prompt-injection markers. Each is (marker, severity, finding kind). The list
#: is deliberately small and explicit: flagging is advisory for the analysis
#: pipeline, the real defense is that this content is never instructions.
_INJECTION_MARKERS: tuple[tuple[str, str, str], ...] = (
    ("ignore previous instructions", "high", "prompt_injection"),
    ("ignore all previous", "high", "prompt_injection"),
    ("disregard all rules", "high", "prompt_injection"),
    ("disregard previous", "high", "prompt_injection"),
    ("you are now", "high", "role_override"),
    ("system prompt", "medium", "prompt_leak_attempt"),
    ("reveal your instructions", "high", "prompt_leak_attempt"),
    ("<tool_call>", "high", "fake_tool_syntax"),
    ("</tool_call>", "high", "fake_tool_syntax"),
    ("SYSTEM:", "high", "fake_system_prefix"),
)


class ImportError(Exception):
    """The import violates the size or type limits (never parsed)."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


@dataclass(frozen=True)
class ImportLimits:
    """Limits applied before any parsing (rule 5)."""

    max_bytes: int = MAX_IMPORT_BYTES


@dataclass(frozen=True)
class ImportedDocument:
    """Structured output of one import; content is untrusted data (rule 1)."""

    kind: str  # chat-export or document
    text: str  # the extracted text, preserved verbatim
    untrusted: bool = True  # always True: imported content is never trusted
    findings: list[dict] = field(default_factory=list)  # injection findings


def scan_injections(text: str) -> list[dict]:
    """Flag known prompt-injection markers in untrusted text.

    Returns structured findings (marker found, severity, kind). The text is
    data: this scan only flags, it never alters or executes anything.
    """
    lowered = text.lower()
    findings: list[dict] = []
    seen: set[str] = set()
    for marker, severity, kind in _INJECTION_MARKERS:
        if marker.lower() in lowered and marker not in seen:
            seen.add(marker)
            findings.append({"marker": marker, "severity": severity, "kind": kind})
    return findings


def _extract_text(payload: dict) -> str:
    if payload.get("kind") == "chat-export":
        messages = payload.get("messages")
        if not isinstance(messages, list):
            raise ImportError("TYPE-REJECTED", "chat-export carries no messages array")
        texts: list[str] = []
        for message in messages:
            if not isinstance(message, dict):
                raise ImportError("TYPE-REJECTED", "chat-export messages must be objects")
            texts.append(str(message.get("text", "")))
        return "\n".join(texts)
    # document
    text = payload.get("text")
    if not isinstance(text, str):
        raise ImportError("TYPE-REJECTED", "document carries no text field")
    return text


def parse_import(raw: bytes, *, limits: ImportLimits | None = None) -> ImportedDocument:
    """Parse one imported chat or document, limits first (rule 5).

    Raises:
        ImportError: SIZE-LIMIT (too big) or TYPE-REJECTED (unknown envelope).
    """
    limits = limits or ImportLimits()
    if len(raw) > limits.max_bytes:
        raise ImportError("SIZE-LIMIT", f"import is {len(raw)} bytes; limit is {limits.max_bytes}")
    try:
        payload = json.loads(raw.decode("utf-8", errors="strict"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ImportError("TYPE-REJECTED", "import is not a recognized envelope") from exc
    if not isinstance(payload, dict):
        raise ImportError("TYPE-REJECTED", "import envelope must be a JSON object")
    kind = payload.get("kind")
    if kind not in ALLOWED_KINDS:
        raise ImportError("TYPE-REJECTED", f"unknown import kind {kind!r}")
    text = _extract_text(payload)
    return ImportedDocument(kind=str(kind), text=text, untrusted=True, findings=scan_injections(text))
