"""The authz-conformance API (issue #93, gate: Phase 4 interfaces).

A real API process (uvicorn) whose only difference from production is the
authorizer: a **dev bearer-token identity stand-in** (the OIDC identity, #3,
is not wired into the API yet) implementing the same ``ProjectAuthorizer``
interface the production policy engine will. This isolates exactly what the
gate must prove: that every interface — raw API, Python SDK, TypeScript SDK,
Go CLI — sees **identical** authorization outcomes from one enforcement
point, with no client-specific bypass (including browser-originated headers).

Identity semantics (the contract every client must observe):

- ``Authorization: Bearer <known token>`` bound to a project → allowed for
  that project's resources, denied (403 ``forbidden``) for any other;
- missing header, wrong scheme, or unknown token → 401 ``unauthorized``
  (the request never reaches a resource);
- the authorizer reads the ``Authorization`` header only: Origin/Referer
  and cookies change nothing (the web app, like any client, goes through
  the same enforcement point).

Booted by ``tests/integration/test_authz_conformance.py`` via
``uvicorn --factory _authz_conformance_api:create --app-dir tests/integration``;
the token→project binding comes from ``REX_CONF_TOKENS`` (JSON).
"""

from __future__ import annotations

import json
import os
from uuid import UUID

from fastapi import FastAPI, Request
from rex_api.app import create_api
from rex_api.settings import ApiSettings
from rex_service_kit import ApiException
from rex_shared_config import configure_logging


class TokenAuthorizer:
    """Dev identity stand-in: bearer tokens bound to exactly one project.

    Implements the ``ProjectAuthorizer`` protocol (deny by default, rule 3):
    anything that is not a known bearer token for *this* project is refused
    with the same status and error-code contract every client maps.
    """

    def __init__(self, tokens: dict[str, str]) -> None:
        self._projects = {token: UUID(project) for token, project in tokens.items()}

    async def authorize(self, request: Request, project_id: UUID, action: str) -> None:  # noqa: ARG002
        header = request.headers.get("authorization", "")
        scheme, _, token = header.partition(" ")
        if scheme.lower() != "bearer" or not token or token not in self._projects:
            raise ApiException(401, "unauthorized", "Sign in to REX to use the API.")
        if self._projects[token] != project_id:
            raise ApiException(403, "forbidden", "You are not allowed to do that.")


def create_api_with(tokens: dict[str, str]) -> FastAPI:
    """Build the app with an explicit token binding (the in-process tests)."""
    settings = ApiSettings()
    configure_logging(settings.service_name, settings.log_level)
    return create_api(settings, TokenAuthorizer(tokens))


def create() -> FastAPI:
    """The uvicorn factory: the real API app with the dev token authorizer."""
    tokens = json.loads(os.environ.get("REX_CONF_TOKENS", "{}"))
    return create_api_with(tokens)
