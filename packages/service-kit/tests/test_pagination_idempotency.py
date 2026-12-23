"""Keyset pagination helpers and the Idempotency-Key interface."""

from __future__ import annotations

import asyncio

import pytest
from rex_service_kit import ApiException
from rex_service_kit.idempotency import Conflict, InMemoryIdempotencyStore, Replay, Started, parse_idempotency_key
from rex_service_kit.pagination import MAX_LIMIT, decode_cursor, encode_cursor, page_of, parse_limit


def test_a_cursor_round_trips_and_is_opaque() -> None:
    cursor = encode_cursor(["2026-12-05T00:00:00Z", "00000000-0000-4000-8000-000000000001"])
    assert decode_cursor(cursor) == ["2026-12-05T00:00:00Z", "00000000-0000-4000-8000-000000000001"]
    assert "2026" not in cursor


@pytest.mark.parametrize("bad", ["", "!!!", "e30", "W10", "x" * 5000, "WzEsIHt9XQ"])
def test_a_bad_cursor_is_a_400_not_a_crash(bad: str) -> None:
    with pytest.raises(ApiException) as caught:
        decode_cursor(bad)
    assert (caught.value.status_code, caught.value.code) == (400, "invalid_cursor")


def test_limits_are_bounded() -> None:
    assert parse_limit(None) == 50
    assert parse_limit(MAX_LIMIT + 1) == MAX_LIMIT
    with pytest.raises(ApiException):
        parse_limit(0)


def test_a_page_fetches_one_extra_row_to_know_there_is_more() -> None:
    rows = [{"id": i} for i in range(4)]
    page = page_of(rows, limit=3, key=lambda row: [row["id"]])
    assert [row["id"] for row in page.items] == [0, 1, 2]
    assert page.next_cursor is not None and decode_cursor(page.next_cursor) == [2]
    assert page_of(rows[:3], limit=3, key=lambda row: [row["id"]]).next_cursor is None


def test_idempotency_key_format() -> None:
    assert parse_idempotency_key("abc-123_DEF") == "abc-123_DEF"
    assert parse_idempotency_key(None) is None
    for bad in ["", "a" * 256, "has space", "new\nline"]:
        with pytest.raises(ApiException) as caught:
            parse_idempotency_key(bad)
        assert caught.value.code == "invalid_idempotency_key"


def test_same_key_and_request_replays_and_a_different_request_conflicts() -> None:
    async def go() -> None:
        store = InMemoryIdempotencyStore()
        assert isinstance(await store.begin("proj-1", "k", "hash-a"), Started)
        await store.complete("proj-1", "k", 201, b'{"id":1}')
        replay = await store.begin("proj-1", "k", "hash-a")
        assert isinstance(replay, Replay) and replay.status_code == 201 and replay.body == b'{"id":1}'
        assert isinstance(await store.begin("proj-1", "k", "hash-b"), Conflict)

    asyncio.run(go())


def test_keys_are_scoped_per_project() -> None:
    async def go() -> None:
        store = InMemoryIdempotencyStore()
        await store.begin("proj-1", "k", "h")
        await store.complete("proj-1", "k", 200, b"one")
        assert isinstance(await store.begin("proj-2", "k", "h"), Started)

    asyncio.run(go())
