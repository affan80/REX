"""Cursor pagination helpers."""

from __future__ import annotations

from collections.abc import Callable, Iterator

from rex_sdk.client import Note, RexClient


def paginate(fetch_page: Callable[[str | None], object]) -> Iterator[Note]:
    """Yield notes from successive pages; reject a cursor that fails to advance."""
    cursor: str | None = None
    while True:
        page = fetch_page(cursor)
        items = getattr(page, "items", None)
        next_cursor = getattr(page, "next_cursor", None)
        if not isinstance(items, tuple):
            raise TypeError("fetch_page must return a NotePage")
        yield from items
        if next_cursor is None:
            return
        if next_cursor == cursor:
            raise ValueError("the pagination cursor did not advance")
        cursor = next_cursor


def iter_notes(client: RexClient, project_id: str, *, limit: int = 100) -> Iterator[Note]:
    """Iterate all notes for a project."""
    yield from paginate(lambda cursor: client.notes_list(project_id, limit=limit, cursor=cursor))
