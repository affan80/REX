"""Keyset (cursor) pagination helpers. A cursor is opaque to callers and strictly validated on the way in."""

from __future__ import annotations

import base64
import binascii
import json
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from rex_service_kit.errors import ApiException

DEFAULT_LIMIT = 50
MAX_LIMIT = 100
_MAX_CURSOR_CHARS = 512
_MAX_KEY_PARTS = 8


@dataclass(frozen=True)
class Page[T]:
    items: list[T]
    next_cursor: str | None


def encode_cursor(key: Sequence[str | int]) -> str:
    raw = json.dumps(list(key), separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def decode_cursor(cursor: str) -> list[str | int]:
    bad = ApiException(400, "invalid_cursor", "The cursor is not valid.")
    if not cursor or len(cursor) > _MAX_CURSOR_CHARS:
        raise bad
    try:
        value = json.loads(base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4)))
    except binascii.Error, ValueError:
        raise bad from None
    scalar = (
        all(isinstance(part, str | int) and not isinstance(part, bool) for part in value)
        if isinstance(value, list)
        else False
    )
    if not isinstance(value, list) or not value or len(value) > _MAX_KEY_PARTS or not scalar:
        raise bad
    return value


def parse_limit(limit: int | None) -> int:
    if limit is None:
        return DEFAULT_LIMIT
    if limit < 1:
        raise ApiException(400, "invalid_limit", "The limit must be at least 1.")
    return min(limit, MAX_LIMIT)


def page_of[T](rows: Sequence[T], limit: int, key: Callable[[T], Sequence[str | int]]) -> Page[T]:
    """`rows` were fetched with `LIMIT limit + 1`; the extra row only says that another page exists."""
    items = list(rows[:limit])
    more = len(rows) > limit
    return Page(items, encode_cursor(key(items[-1])) if more and items else None)
