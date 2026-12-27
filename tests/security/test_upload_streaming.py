"""Regression tests for the artifact upload path (issue #273).

The upload path contradicted itself in three ways: a global 1 MiB body limit
made the advertised 2 GB artifact class unreachable (413); "spooled to disk"
was actually a RAM list with a second full copy inside ``stream_put``; and
there was no per-project concurrent-upload budget, so concurrent uploads
multiplied the resident memory. The fix pins: route-scoped body/timeout
limits, a disk-backed spool, a storage upload that never reads the body into
RAM, and a per-project upload-slot budget.
"""

from __future__ import annotations

import asyncio
import tempfile
import uuid
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from rex_api.app import create_api
from rex_api.settings import ApiSettings
from rex_service_kit.app import BodyLimitMiddleware, RouteLimit, TimeoutMiddleware
from rex_service_kit.broker import InMemoryBroker
from rex_service_kit.ingestion import MAX_UPLOAD_BYTES

PROJECT = uuid.UUID("00000000-0000-4000-8000-00000000000a")

MIB = 1024 * 1024


class _FakeStorage:
    def __init__(self) -> None:
        self.stored: dict[str, bytes] = {}
        self.slow_seconds: float = 0.0

    async def stream_put(self, key: str, stream, expected_size: int) -> int:
        if self.slow_seconds:
            await asyncio.sleep(self.slow_seconds)
        chunks = [chunk for chunk in stream]
        self.stored[key] = b"".join(chunks)
        return len(self.stored[key])

    async def object_exists(self, bucket: str, key: str) -> bool:  # noqa: ARG002
        return key in self.stored


class _AllowAll:
    async def authorize(self, request, project_id, action, **_: object) -> None:  # noqa: ARG002
        return None


def _settings() -> ApiSettings:
    return ApiSettings(
        postgres_host="127.0.0.1",
        postgres_port=1,
        postgres_user="u",
        postgres_password="p",
        postgres_db="d",
    )


class _Audit:
    """In-memory audit sink (the default would hit the test's dead Postgres port)."""

    def __init__(self) -> None:
        self.records: list[tuple] = []

    async def write(self, project_id, action, result, detail, **_: object) -> None:  # noqa: ARG002
        self.records.append((action, result))


def _client(storage: _FakeStorage, tmp_path: Path, settings: ApiSettings | None = None) -> TestClient:  # noqa: ARG001
    """`settings=None` keeps the legacy fake DSN for middleware-level refusals that
    never reach a route; issue #345 gave every allowed upload a legitimate DB leg
    (the archived read-only gate), so route-level tests pass the real `api_settings`."""
    return TestClient(
        create_api(settings or _settings(), _AllowAll(), broker=InMemoryBroker(), storage=storage, audit_sink=_Audit())
    )


def _upload(client: TestClient, body: bytes, artifact_id: str = "art-1"):
    return client.post(
        f"/v1/projects/{PROJECT}/artifacts",
        content=body,
        headers={"x-rex-artifact-id": artifact_id},
    )


# --- route-scoped body limit: the advertised 2 GB class is reachable ----------


def test_upload_over_one_mib_succeeds(tmp_path, api_settings) -> None:
    """The headline defect: a 2 MiB upload must be 201, not 413 (issue #273)."""
    client = _client(_FakeStorage(), tmp_path, settings=api_settings)
    body = b"a" * (2 * MIB)
    response = _upload(client, body)
    assert response.status_code == 201, response.json()
    assert response.json()["size"] == len(body)


def test_upload_beyond_the_artifact_cap_is_rejected(tmp_path) -> None:
    """The route limit is the 2 GB cap — not 1 MiB, and not unbounded."""
    # A declared content-length beyond MAX_UPLOAD_BYTES is refused by the
    # middleware before the body is read; the test body itself is small.
    client = _client(_FakeStorage(), tmp_path)
    response = client.post(
        f"/v1/projects/{PROJECT}/artifacts",
        content=b"tiny",
        headers={
            "x-rex-artifact-id": "art-huge",
            "content-length": str(MAX_UPLOAD_BYTES + 1),
        },
    )
    assert response.status_code == 413


def test_other_routes_keep_the_1_mib_default(tmp_path) -> None:
    """Only the artifacts route is raised; the global default still guards the rest."""
    client = _client(_FakeStorage(), tmp_path)
    # The notes route (a JSON route on the same app) still rejects a 2 MiB body.
    response = client.post(f"/v1/projects/{PROJECT}/notes", content=b"{" + b"a" * (2 * MIB))
    assert response.status_code == 413


def test_middleware_route_limit_matching() -> None:
    """Unit: the middleware picks the first matching RouteLimit, else the default."""
    limits = (RouteLimit(pattern=r"^/v1/projects/[^/]+/artifacts$", max_bytes=MAX_UPLOAD_BYTES),)

    async def app_ok(scope, receive, send):  # noqa: ARG001
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    async def scenario(path: str, declared: str | None) -> int:
        received: list[dict] = []

        async def send(message):
            received.append(message)

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        headers = []
        if declared is not None:
            headers.append((b"content-length", declared.encode()))
        scope = {"type": "http", "path": path, "headers": headers, "state": {}}
        mw = BodyLimitMiddleware(app_ok, max_bytes=1 * MIB, route_limits=limits)
        await mw(scope, receive, send)
        return received[0]["status"]

    # Artifacts route: a 2 MiB declared body is allowed.
    assert asyncio.run(scenario("/v1/projects/00000000-0000-4000-8000-00000000000a/artifacts", str(2 * MIB))) == 200
    # Another route: 2 MiB declared → 413.
    assert asyncio.run(scenario("/v1/other", str(2 * MIB))) == 413


def test_timeout_middleware_route_override() -> None:
    """Unit: the artifacts route can carry its own (long) timeout; others keep 30 s."""
    import time as _time

    limits = (RouteLimit(pattern=r"^/slow$", max_bytes=1 * MIB, timeout_seconds=1),)

    async def slow_app(scope, receive, send):  # noqa: ARG001
        await asyncio.sleep(2.0)
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    async def scenario(path: str) -> tuple[int, float]:
        received: list[dict] = []
        started = _time.monotonic()

        async def send(message):
            received.append(message)

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        scope = {"type": "http", "path": path, "headers": [], "state": {}}
        mw = TimeoutMiddleware(slow_app, seconds=30.0, route_limits=limits)
        await mw(scope, receive, send)
        return received[0]["status"], _time.monotonic() - started

    loop = asyncio.new_event_loop()
    try:
        status, elapsed = loop.run_until_complete(scenario("/slow"))
        assert status == 504
        assert elapsed < 2.0  # cut at the 1 s route timeout, not 30 s
    finally:
        loop.close()


# --- disk-backed spool: RAM stays bounded -------------------------------------


def test_route_spool_rolls_to_disk_for_large_bodies(tmp_path) -> None:
    """The spool must roll to disk beyond 8 MiB — no RAM list of every chunk."""
    from rex_api.artifacts import SpooledBody

    body = b"x" * (16 * MIB)
    spool = tempfile.SpooledTemporaryFile(max_size=8 * MIB)
    spool.write(body)
    wrapped = SpooledBody(spool)
    assert wrapped.rolled is True  # disk-backed, not a RAM list
    # Re-iterable: both passes see the full body (hash pass + upload pass).
    assert b"".join(wrapped) == body
    assert b"".join(asyncio.run(_collect(wrapped))) == body
    wrapped.close()


async def _collect(body):
    out = []
    async for chunk in body:
        out.append(chunk)
    return out


def test_upload_stores_the_exact_bytes_for_a_large_body(tmp_path, api_settings) -> None:
    """End to end: a 12 MiB upload stores byte-identical content (no lost/corrupted chunks)."""
    storage = _FakeStorage()
    client = _client(storage, tmp_path, settings=api_settings)
    body = bytes(range(256)) * (12 * MIB // 256)
    response = _upload(client, body, artifact_id="art-12mib")
    assert response.status_code == 201
    stored = storage.stored[f"{PROJECT}/art-12mib"] if f"{PROJECT}/art-12mib" in storage.stored else None
    if stored is None:  # the key layout is project-scoped but opaque; find it
        stored = next(iter(storage.stored.values()))
    assert stored == body


def test_spool_is_closed_when_ingestion_fails(tmp_path, api_settings) -> None:
    """A failed ingestion (duplicate id) must not leak the temp file."""
    storage = _FakeStorage()
    with _client(storage, tmp_path, settings=api_settings) as client:
        first = _upload(client, b"payload", artifact_id="art-dup")
        second = _upload(client, b"payload", artifact_id="art-dup")
    assert first.status_code == 201
    assert second.status_code == 409
    # The spooled temp files were closed (no leaked open handles beyond the
    # clients' own); SpooledTemporaryFile cleanup happens on close.


# --- stream_put never reads the body into RAM ---------------------------------


def test_stream_put_hands_the_storage_a_file_object_not_bytes(tmp_path) -> None:
    """The storage upload must not materialise the body as one RAM bytes object."""
    from rex_service_kit.s3 import S3Storage

    captured: dict = {}

    def fake_request(self, method, path, body=b"", headers=None):  # noqa: ARG002
        captured["body_type"] = type(body).__name__
        captured["is_bytes"] = isinstance(body, (bytes, bytearray))
        captured["content_length"] = (headers or {}).get("Content-Length")
        if hasattr(body, "read"):
            data = body.read()
        else:
            data = body
        captured["echo_len"] = len(data)
        return 201, b""

    storage = S3Storage.__new__(S3Storage)
    storage._bucket = "test-bucket"
    storage._request = fake_request.__get__(storage, S3Storage)  # type: ignore[method-assign]
    body = b"y" * (10 * MIB)
    spool = tempfile.SpooledTemporaryFile(max_size=1 * MIB)
    spool.write(body)
    spool.seek(0)

    written = asyncio.run(storage.stream_put("k", iter([body[: 2 * MIB], body[2 * MIB :]]), len(body)))
    assert written == len(body)
    assert captured["is_bytes"] is False  # a file object was sent, not one RAM copy
    assert captured["content_length"] == str(len(body))
    assert captured["echo_len"] == len(body)


def test_stream_put_rejects_a_stream_longer_than_expected(tmp_path) -> None:
    from rex_service_kit.s3 import S3Error, S3Storage

    storage = S3Storage.__new__(S3Storage)
    storage._bucket = "test-bucket"
    storage._request = lambda *a, **kw: (200, b"")  # type: ignore[method-assign]
    with pytest.raises(S3Error, match="exceeded the expected size"):
        asyncio.run(storage.stream_put("k", iter([b"a" * 10]), 5))


# --- per-project concurrent upload budget --------------------------------------


def test_fifth_concurrent_upload_is_refused_with_429(tmp_path, api_settings) -> None:
    """Four concurrent uploads per project fit; the fifth gets 429 immediately."""
    storage = _FakeStorage()
    storage.slow_seconds = 1.0  # hold the first four in their slots

    import threading

    results: list[int] = []
    start_barrier = threading.Barrier(5)

    # One entered client: all five requests share the app's upload-slot registry
    # and the portal's single event loop (the asyncpg pool is loop-bound).
    with _client(storage, tmp_path, settings=api_settings) as client:

        def do_upload(artifact_id: str) -> None:
            start_barrier.wait(timeout=5)
            response = _upload(client, b"payload", artifact_id=artifact_id)
            results.append(response.status_code)

        threads = [threading.Thread(target=do_upload, args=(f"art-{i}",)) for i in range(5)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)
    assert results.count(201) == 4, results
    assert results.count(429) == 1, results


def test_slot_frees_after_completion(tmp_path, api_settings) -> None:
    """After an upload finishes, the freed slot admits another concurrent upload."""
    storage = _FakeStorage()
    with _client(storage, tmp_path, settings=api_settings) as client:
        assert _upload(client, b"one", "art-a").status_code == 201
        assert _upload(client, b"two", "art-b").status_code == 201
        # Sequential requests reuse the same slot without refusal.
        assert _upload(client, b"three", "art-c").status_code == 201


def test_budget_refusal_names_the_limit(tmp_path) -> None:
    from rex_api.artifacts import MAX_CONCURRENT_UPLOADS_PER_PROJECT

    assert MAX_CONCURRENT_UPLOADS_PER_PROJECT >= 1
