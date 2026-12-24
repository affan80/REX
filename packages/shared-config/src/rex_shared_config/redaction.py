"""Secret redaction for logs (hard rule 9, issue #42).

Two layers work together:

* **By key.** A value stored under a sensitive key (``password``, ``api_key``, ``Authorization``,
  ``authToken``, ``otp`` and so on) is hidden whatever it looks like, numbers included. Counters
  that merely mention a secret (``tokens_used``, ``max_tokens``) are kept.
* **By shape.** Text is scanned for things that look like credentials wherever they appear:
  JWTs, ``Bearer`` credentials, GitHub, AWS, Slack, Google and ``sk-`` style keys, PEM and PGP
  private key blocks, passwords inside URLs, and ``password=...`` style pairs.

``redact_event`` walks the whole event (dicts, lists, namedtuples, dataclasses, pydantic models).
Redaction cannot know every secret format: a secret of an unknown shape in free text, a bare
40-character cloud key, ``password is hunter2`` in prose or a secret containing whitespace can still
get through, which is why the rule stays "do not log secrets".

Every pattern is bounded so that hostile input cannot make logging slow, and failure is safe: a
value that cannot be inspected or printed is replaced, never logged as is.
"""

from __future__ import annotations

import dataclasses
import re
import unicodedata
from collections.abc import Mapping
from typing import Any

from pydantic import BaseModel, SecretBytes, SecretStr

REDACTED = "[REDACTED]"
UNLOGGABLE = "[UNLOGGABLE]"
TRUNCATED = "[TRUNCATED]"
CYCLE = "[CYCLE]"
MAX_DEPTH = 20

# --- by key ------------------------------------------------------------------------------------------

_WORDS = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+")
_INVISIBLE = dict.fromkeys(map(ord, "​‌‍⁠﻿­"))
_SENSITIVE_WORDS = {
    "password",
    "passwd",
    "passphrase",
    "passcode",
    "pass",
    "pwd",
    "secret",
    "secrets",
    "token",
    "tokens",
    "authorization",
    "cookie",
    "cookies",
    "credential",
    "credentials",
    "creds",
    "jwt",
    "bearer",
    "apikey",
    "privatekey",
    "otp",
    "pin",
    "sid",
    "sessionid",
    "dsn",
    "accountkey",
}
_SENSITIVE_PAIRS = {
    ("api", "key"),
    ("private", "key"),
    ("secret", "key"),
    ("access", "key"),
    ("signing", "key"),
    ("encryption", "key"),
    ("auth", "token"),
    ("session", "id"),
    ("connection", "string"),
    ("database", "url"),
    ("account", "key"),
}
# A secret's name plus one of these means a number about the secret, not the secret: tokens_used, max_tokens.
_COUNTER_WORDS = {
    "used",
    "count",
    "counts",
    "limit",
    "limits",
    "max",
    "min",
    "total",
    "remaining",
    "usage",
    "budget",
    "size",
    "length",
    "len",
    "ttl",
    "age",
    "expires",
    "expiry",
    "number",
    "num",
    "rate",
}


def _words(key: str) -> list[str]:
    key = unicodedata.normalize("NFKC", key).translate(_INVISIBLE)
    return [w.lower() for w in _WORDS.findall(key)]


def is_sensitive_key(key: object) -> bool:
    """True if a field name suggests a secret: ``db_password``, ``X-Api-Key``, ``authToken``, ``SECRET_KEY``..."""
    if not isinstance(key, str):
        return False
    words = _words(key)
    if any(w in _SENSITIVE_WORDS for w in words):
        return True
    return any(pair in _SENSITIVE_PAIRS for pair in zip(words, words[1:], strict=False))


def is_counter_key(key: object) -> bool:
    return isinstance(key, str) and any(w in _COUNTER_WORDS for w in _words(key))


# --- by shape ----------------------------------------------------------------------------------------

_PEM = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|(?=\")|\Z)",
    re.DOTALL,
)
# Segment lengths are bounded and the match must start at a token boundary, so the scan stays linear.
_JWT = re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{4,4096}\.[A-Za-z0-9_-]{4,4096}\.[A-Za-z0-9_-]{0,4096}")
# PASETO v4 tokens (issue #249): a permit is a replayable credential until it expires,
# so a leaked token must not survive scrubbing — before this, only JWTs were caught.
# Shape: v4.public.<base64url payload>[.<base64url footer>] (the runner signs permits
# with a kid footer). Bounded repetition keeps the scan linear; prose like "permits are
# v4.public tokens" has no payload after the dot and is left alone.
_PASETO = re.compile(r"\bv4\.(?:public|local)\.[A-Za-z0-9_-]{8,4096}(?:\.[A-Za-z0-9_-]{1,4096})?")
_URL_USERINFO = re.compile(
    r"(?<![A-Za-z0-9+.-])(?P<scheme>[A-Za-z][A-Za-z0-9+.-]{0,31}://)(?P<user>[^\s/:@\"']+):(?P<password>[^\s/\"']+)@"
)
_PREFIXED = re.compile(
    r"(?:\bgh[pousr]_[A-Za-z0-9]{20,}"
    r"|\bgithub_pat_[A-Za-z0-9_]{20,}"
    r"|\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[0-9A-Z]{16}\b"
    r"|\bsk-(?:ant-)?[A-Za-z0-9_-]{16,}"
    r"|\bxox[abprs]-[A-Za-z0-9-]{10,}"
    r"|\bAIza[0-9A-Za-z_-]{35}"
    r"|\bglpat-[A-Za-z0-9_-]{16,}"
    r"|\bnpm_[A-Za-z0-9]{30,}"
    r"|\bpypi-[A-Za-z0-9_-]{30,}"
    r"|\bhf_[A-Za-z0-9]{30,}"
    r"|\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,})"
)
_SCHEME = re.compile(r"\b(?P<scheme>Bearer|Basic)\s+(?P<value>[A-Za-z0-9._~+/=-]{8,})", re.IGNORECASE)
# key = value, key: value, key => value and "key": "value", in any case. An unquoted value runs to the next
# whitespace or &, so a secret that contains , ; ) or a quote is hidden whole. Bounded repetition keeps it linear.
_PAIR = re.compile(
    r"(?<![A-Za-z0-9])"
    r"(?P<key>(?:[A-Za-z0-9]{1,20}[_.-]){0,3}"
    r"(?:password|passwd|passphrase|passcode|pwd|pass|secret|token|apikey|api[_-]?key|credential|creds|authorization|auth"
    r"|accountkey|sharedaccesskey|sig)s?"
    r"(?:[_.-][A-Za-z0-9]{1,20}){0,3})"
    r"(?![A-Za-z0-9])"
    r"(?P<mid>[\"']?\s*(?:=>|:=|[=:])\s*)"
    r"(?P<value>\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'|\"[^\"]*\Z|'[^']*\Z|[^\s&]+)",
    re.IGNORECASE,
)
_KEYWORDS_ONLY_WITH_LETTERS = {"pass", "sig"}  # "pass=3" is a counter; "Pass=hunter2" is not
_NOT_A_SECRET = re.compile(r"null|true|false|None|True|False")
_NUMBER = re.compile(r"-?\d[\d.eE+-]*")


def _scheme(match: re.Match[str]) -> str:
    value = match["value"]
    # "Bearer authentication" is prose. A credential has a digit or a symbol, or is long.
    if value.isalpha() and len(value) < 20:
        return match.group(0)
    return f"{match['scheme']} {REDACTED}"


def _pair(match: re.Match[str]) -> str:
    key, value = match["key"], match["value"]
    if value[:1] in "\"'":
        return f"{key}{match['mid']}{value[0]}{REDACTED}{value[0]}"
    if _NOT_A_SECRET.fullmatch(value) or value.startswith("[REDACTED"):
        return match.group(0)
    if _NUMBER.fullmatch(value) and (is_counter_key(key) or key.lower() in _KEYWORDS_ONLY_WITH_LETTERS):
        return match.group(0)
    return f"{key}{match['mid']}{REDACTED}"


def scrub_text(text: str) -> str:
    """Replace anything in ``text`` that looks like a credential."""
    text = _PEM.sub(REDACTED, text)
    text = _JWT.sub(REDACTED, text)
    text = _PASETO.sub(REDACTED, text)
    text = _URL_USERINFO.sub(lambda m: f"{m['scheme']}{m['user']}:{REDACTED}@", text)
    text = _PREFIXED.sub(REDACTED, text)
    text = _SCHEME.sub(_scheme, text)
    return _PAIR.sub(_pair, text)


# --- walking an event --------------------------------------------------------------------------------

_NUMBERS = (int, float)


def _safe_text(value: object) -> str:
    try:
        return scrub_text(str(value))
    except Exception:
        return UNLOGGABLE


def _fields(value: Any) -> Mapping[str, Any] | None:
    """Field names and values of a namedtuple, dataclass or pydantic model; None for anything else."""
    if isinstance(value, tuple) and hasattr(value, "_fields"):
        return dict(zip(value._fields, value, strict=True))
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {f.name: getattr(value, f.name, None) for f in dataclasses.fields(value)}
    if isinstance(value, BaseModel):
        return dict(value)
    return None


def redact_value(
    value: Any,
    *,
    sensitive: bool = False,
    counter: bool = False,
    _depth: int = 0,
    _seen: frozenset[int] = frozenset(),
) -> Any:
    """A copy of ``value`` that is safe to log. ``sensitive`` says the key it sits under names a secret."""
    if isinstance(value, SecretStr | SecretBytes):
        return REDACTED
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, _NUMBERS):
        return REDACTED if sensitive and not counter else value
    if sensitive:
        return REDACTED
    if isinstance(value, str):
        return scrub_text(value)
    if isinstance(value, bytes | bytearray):
        return scrub_text(bytes(value).decode("utf-8", errors="replace"))
    if _depth >= MAX_DEPTH:
        return TRUNCATED
    if id(value) in _seen:
        return CYCLE
    seen = _seen | {id(value)}
    mapping = value if isinstance(value, Mapping) else _fields(value)
    if mapping is not None:
        return {
            _safe_text(k): redact_value(
                v, sensitive=is_sensitive_key(k), counter=is_counter_key(k), _depth=_depth + 1, _seen=seen
            )
            for k, v in mapping.items()
        }
    if isinstance(value, list | tuple | set | frozenset):
        return [redact_value(v, _depth=_depth + 1, _seen=seen) for v in value]
    return _safe_text(value)


def redact_event(event_dict: Mapping[str, Any]) -> dict[str, Any]:
    """Redact every field of a log event. One bad field never stops the others, and never leaks."""
    out: dict[str, Any] = {}
    for key, value in event_dict.items():
        name = _safe_text(key)
        try:
            out[name] = redact_value(value, sensitive=is_sensitive_key(key), counter=is_counter_key(key))
        except Exception:
            out[name] = REDACTED if is_sensitive_key(key) else UNLOGGABLE
    return out
