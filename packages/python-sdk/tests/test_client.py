from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

import pytest

PROJECT = "00000000-0000-4000-8000-000000000001"
NOTE = {
    "id": "00000000-0000-4000-8000-000000000002",
    "project_id": PROJECT,
    "body": "hello",
    "created_at": "2026-12-05T00:00:00Z",
}


class Handler(BaseHTTPRequestHandler):
    response_status = 200
    response_body: Any = NOTE
    seen: list[dict[str, Any]] = []

    def do_GET(self) -> None:
        self._respond()

    def do_POST(self) -> None:
        self._respond()

    def _respond(self) -> None:
        length = int(self.headers.get("content-length", "0"))
        body = self.rfile.read(length).decode() if length else ""
        self.seen.append(
            {
                "method": self.command,
                "path": self.path,
                "headers": dict(self.headers.items()),
                "body": body,
            }
        )
        payload = json.dumps(self.response_body).encode()
        self.send_response(self.response_status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, format: str, *args: object) -> None:
        return


@pytest.fixture
def server():
    Handler.seen = []
    Handler.response_status = 200
    Handler.response_body = NOTE
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{httpd.server_port}"
    httpd.shutdown()
    thread.join()
    httpd.server_close()


def test_request_metadata_and_typed_response(server: str) -> None:
    from rex_sdk import API_VERSION, SDK_VERSION, RexClient

    client = RexClient(server, authenticate=lambda: {"Authorization": "Bearer test-token"})
    note = client.notes_create(PROJECT, "hello", idempotency_key="key-1")
    assert note.body == "hello"
    seen = Handler.seen[-1]
    assert seen["method"] == "POST"
    assert seen["path"] == f"/v1/projects/{PROJECT}/notes"
    assert seen["headers"]["Authorization"] == "Bearer test-token"
    assert seen["headers"]["Idempotency-Key"] == "key-1"
    assert seen["headers"]["User-Agent"] == f"rex-python-sdk/{SDK_VERSION} (api {API_VERSION})"
    request_id = next(value for key, value in seen["headers"].items() if key.lower() == "x-request-id")
    assert len(request_id) == 36


def test_path_parameters_are_encoded(server: str) -> None:
    from rex_sdk import RexClient

    client = RexClient(server)
    client.notes_read("project/a", "note?x=1")
    assert Handler.seen[-1]["path"] == "/v1/projects/project%2Fa/notes/note%3Fx%3D1"


def test_list_query_and_pagination(server: str) -> None:
    from rex_sdk import RexClient

    Handler.response_body = {"items": [NOTE], "next_cursor": None}
    client = RexClient(server)
    page = client.notes_list(PROJECT, limit=10)
    assert page.items[0].id == NOTE["id"]
    assert page.next_cursor is None
    assert urlsplit(Handler.seen[-1]["path"]).query == "limit=10"


def test_api_error_uses_contract_and_request_id(server: str) -> None:
    from rex_sdk import RexApiError, RexClient

    Handler.response_status = 404
    Handler.response_body = {"code": "not_found", "message": "No such note.", "request_id": None}
    with pytest.raises(RexApiError) as caught:
        RexClient(server).notes_read(PROJECT, "missing")
    assert caught.value.status == 404
    assert caught.value.code == "not_found"
    assert caught.value.message == "No such note."


def test_untrusted_error_body_is_not_echoed(server: str) -> None:
    from rex_sdk import RexApiError, RexClient

    Handler.response_status = 502
    Handler.response_body = {"proxy": "private-hostname-and-secret"}
    with pytest.raises(RexApiError) as caught:
        RexClient(server).notes_read(PROJECT, "missing")
    assert caught.value.code == "http_error"
    assert "private-hostname" not in str(caught.value)


def test_redirect_is_refused(server: str) -> None:
    from rex_sdk import RexApiError, RexClient

    class RedirectHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:1/redirect-target")
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            return

    redirect_server = ThreadingHTTPServer(("127.0.0.1", 0), RedirectHandler)
    thread = threading.Thread(target=redirect_server.serve_forever, daemon=True)
    thread.start()
    try:
        with pytest.raises(RexApiError) as caught:
            RexClient(f"http://127.0.0.1:{redirect_server.server_port}").notes_read(PROJECT, "n")
        assert caught.value.code == "redirect_refused"
    finally:
        redirect_server.shutdown()
        thread.join()
        redirect_server.server_close()


def test_plain_http_and_url_credentials_are_rejected() -> None:
    from rex_sdk import RexClient

    with pytest.raises(ValueError, match="https"):
        RexClient("http://rex.example.com")
    with pytest.raises(ValueError, match="credentials"):
        RexClient("https://user:password@rex.example.com")


def test_api_major_matches_sdk_major() -> None:
    from rex_sdk import API_VERSION, SDK_VERSION

    assert int(SDK_VERSION.split(".")[0]) == int(API_VERSION.split(".")[0])


def test_sdk_version_and_api_contract_are_in_sync() -> None:
    import tomllib
    from pathlib import Path

    from rex_sdk import API_VERSION, SDK_VERSION

    package_root = Path(__file__).resolve().parents[1]
    repository_root = package_root.parents[1]
    package = tomllib.loads((package_root / "pyproject.toml").read_text())
    api = json.loads((repository_root / "docs/api/openapi.json").read_text())
    assert package["project"]["version"] == SDK_VERSION
    assert api["info"]["version"] == API_VERSION
    assert SDK_VERSION.split(".")[0] == API_VERSION.split(".")[0]
