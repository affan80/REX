"""Entrypoint: `uvicorn --factory rex_api.main:create`.

When the broker and storage settings are present (REX_NATS_URL, REX_S3_ENDPOINT, ...), the
artifacts/evidence routes join (#77): the real NatsBroker and the real S3Storage are built
from the environment. Without them the API serves health/readiness and notes only.
"""

from __future__ import annotations

import os

from fastapi import FastAPI
from rex_shared_config import configure_logging

from rex_api.app import create_api
from rex_api.authorization import DevTokenAuthorizer
from rex_api.settings import ApiSettings


def create() -> FastAPI:
    settings = ApiSettings()
    configure_logging(settings.service_name, settings.log_level)
    nats_url = os.environ.get("REX_NATS_URL")
    s3_endpoint = os.environ.get("REX_S3_ENDPOINT")
    broker = storage = None
    if nats_url and s3_endpoint:
        from rex_service_kit.nats_broker import NatsBroker
        from rex_service_kit.s3 import S3Storage

        # The broker connects lazily on first use: the factory runs before uvicorn's loop exists.
        broker = NatsBroker(
            nats_url,
            os.environ.get("REX_NATS_USER", "rex"),
            os.environ.get("REX_NATS_PASSWORD", ""),
        )
        storage = S3Storage(
            s3_endpoint,
            os.environ.get("REX_S3_ACCESS_KEY", ""),
            os.environ.get("REX_S3_SECRET_KEY", ""),
        )
    # Identity (#3) is not wired yet; a dev deployment may set REX_DEV_TOKEN_BINDINGS
    # (JSON token -> project uuid) to run with the dev token authorizer (issue #262).
    # Without it the API denies every project request (DenyAll) — the safe default.
    authorizer = DevTokenAuthorizer.from_env()
    return create_api(
        settings,
        authorizer,
        broker=broker,
        storage=storage,
        otel_endpoint=os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT"),
    )
