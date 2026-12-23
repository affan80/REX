"""Safe synchronous HTTP transport for the generated REX API operations.

This module sends requests only. It never parses, executes, extracts, or inspects uploaded artifacts.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from rex_contracts.common.api_error import ApiError

from rex_sdk.version import API_VERSION, SDK_VERSION

_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
_USER_AGENT = f"rex-python-sdk/{SDK_VERSION} (api {API_VERSION})"


@dataclass(frozen=True, slots=True)
class Note:
    id: str
    project_id: str
    body: str
    created_at: str

    @classmethod
    def from_payload(cls, payload: object) -> Note:
        if not isinstance(payload, dict):
            raise ValueError("The API returned an invalid note.")
        try:
            values = {key: payload[key] for key in ("id", "project_id", "body", "created_at")}
        except KeyError as exc:
            raise ValueError("The API returned an invalid note.") from exc
        if not all(isinstance(value, str) for value in values.values()):
            raise ValueError("The API returned an invalid note.")
        return cls(**values)


@dataclass(frozen=True, slots=True)
class NotePage:
    items: tuple[Note, ...]
    next_cursor: str | None

    @classmethod
    def from_payload(cls, payload: object) -> NotePage:
        if not isinstance(payload, dict) or not isinstance(payload.get("items"), list):
            raise ValueError("The API returned an invalid note page.")
        cursor = payload.get("next_cursor")
        if cursor is not None and not isinstance(cursor, str):
            raise ValueError("The API returned an invalid note page.")
        return cls(tuple(Note.from_payload(item) for item in payload["items"]), cursor)


class RexApiError(Exception):
    """A safe API error; arbitrary response bodies are never exposed."""

    def __init__(self, status: int, code: str, message: str, request_id: str | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.status = status
        self.code = code
        self.request_id = request_id


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> None:
        return None


class RexClient:
    """REX API v1 client. Authentication is supplied by the caller; no identity scheme is assumed."""

    def __init__(
        self,
        base_url: str,
        *,
        authenticate: Callable[[], Mapping[str, str]] | None = None,
        timeout: float = 30.0,
        allow_insecure_http: bool = False,
    ) -> None:
        parsed = urlsplit(base_url)
        if parsed.username or parsed.password:
            raise ValueError("base_url must not contain credentials; use authenticate")
        if parsed.scheme != "https" and not (
            parsed.scheme == "http" and (parsed.hostname in _LOCAL_HOSTS or allow_insecure_http)
        ):
            raise ValueError("base_url must use https (plain http is allowed only for localhost)")
        if not parsed.hostname or parsed.query or parsed.fragment:
            raise ValueError("base_url must be an absolute URL without query or fragment")
        if timeout <= 0:
            raise ValueError("timeout must be positive")
        self._origin = f"{parsed.scheme}://{parsed.netloc}"
        self._base_path = parsed.path.rstrip("/")
        self._authenticate = authenticate
        self._timeout = timeout
        self._opener = urllib.request.build_opener(_NoRedirect())

    def _request(
        self,
        method: str,
        path: str,
        *,
        query: Mapping[str, object] | None = None,
        body: Mapping[str, object] | None = None,
        idempotency_key: str | None = None,
    ) -> object:
        url = self._origin + self._base_path + path
        if query:
            encoded = urllib.parse.urlencode([(key, value) for key, value in query.items() if value is not None])
            if encoded:
                url += "?" + encoded
        request_id = str(uuid.uuid4())
        headers = {
            "Accept": "application/json",
            "User-Agent": _USER_AGENT,
            "X-Request-ID": request_id,
        }
        if self._authenticate is not None:
            headers.update(dict(self._authenticate()))
        if idempotency_key:
            headers["Idempotency-Key"] = idempotency_key
        data = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body, separators=(",", ":")).encode("utf-8")
        request = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with self._opener.open(request, timeout=self._timeout) as response:
                raw = response.read()
                return json.loads(raw) if raw else None
        except urllib.error.HTTPError as exc:
            response_id = exc.headers.get("X-Request-ID", request_id)
            if 300 <= exc.code < 400:
                raise RexApiError(
                    exc.code, "redirect_refused", "The server answered with a redirect.", response_id
                ) from None
            raw = exc.read(8192)
            try:
                error = ApiError.model_validate_json(raw)
                raise RexApiError(exc.code, error.code, error.message, response_id) from None
            except ValueError, TypeError:
                raise RexApiError(
                    exc.code, "http_error", f"The server answered HTTP {exc.code}.", response_id
                ) from None
        except TimeoutError as exc:
            raise RexApiError(0, "timeout", "The request took too long.", request_id) from exc
        except urllib.error.URLError as exc:
            if isinstance(exc.reason, TimeoutError):
                raise RexApiError(0, "timeout", "The request took too long.", request_id) from None
            raise RexApiError(0, "network_error", "The request could not be sent.", request_id) from None

    def notes_list(self, project_id: str, *, limit: int = 50, cursor: str | None = None) -> NotePage:
        if not 1 <= limit <= 100:
            raise ValueError("limit must be between 1 and 100")
        project = urllib.parse.quote(project_id, safe="")
        payload = self._request("GET", f"/v1/projects/{project}/notes", query={"limit": limit, "cursor": cursor})
        return NotePage.from_payload(payload)

    def notes_create(self, project_id: str, body: str, *, idempotency_key: str | None = None) -> Note:
        project = urllib.parse.quote(project_id, safe="")
        payload = self._request(
            "POST", f"/v1/projects/{project}/notes", body={"body": body}, idempotency_key=idempotency_key
        )
        return Note.from_payload(payload)

    def notes_read(self, project_id: str, note_id: str) -> Note:
        project = urllib.parse.quote(project_id, safe="")
        note = urllib.parse.quote(note_id, safe="")
        payload = self._request("GET", f"/v1/projects/{project}/notes/{note}")
        return Note.from_payload(payload)
