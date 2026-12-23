"""The authz-conformance API (issue #93, gate: Phase 4 interfaces).

A real API process (uvicorn) whose only difference from production is the
authorizer: a **dev bearer-token identity stand-in** (the OIDC identity, #3,
is not wired into the API yet) implementing the same ``ProjectAuthorizer``
interface the production policy engine will. This isolates exactly what the
gate must prove: that every interface — raw API, Python SDK, TypeScript SDK,
Go CLI — sees **identical** authorization outcomes from one enforcement
point, with no client-specific bypass (including browser-originated headers).

The stand-in itself is production code now (`rex_api.authorization.DevTokenAuthorizer`,
issue #262): one enforcement point, shared by the conformance gate and any dev
deployment that sets ``REX_DEV_TOKEN_BINDINGS``.

Booted by ``tests/integration/test_authz_conformance.py`` via
``uvicorn --factory _authz_conformance_api:create --app-dir tests/integration``;
the token→project binding comes from ``REX_CONF_TOKENS`` (JSON).
"""

from __future__ import annotations

import json
import os

from fastapi import FastAPI
from rex_api.app import create_api
from rex_api.authorization import DevTokenAuthorizer
from rex_api.settings import ApiSettings
from rex_shared_config import configure_logging


def create_api_with(tokens: dict[str, str]) -> FastAPI:
    """Build the app with an explicit token binding (the in-process tests)."""
    settings = ApiSettings()
    configure_logging(settings.service_name, settings.log_level)
    return create_api(settings, DevTokenAuthorizer(tokens))


def create() -> FastAPI:
    """The uvicorn factory: the real API app with the dev token authorizer."""
    tokens = json.loads(os.environ.get("REX_CONF_TOKENS", "{}"))
    return create_api_with(tokens)
