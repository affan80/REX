"""Entrypoint: `uvicorn --factory rex_api.main:create`."""

from __future__ import annotations

from fastapi import FastAPI
from rex_shared_config import configure_logging

from rex_api.app import create_api
from rex_api.settings import ApiSettings


def create() -> FastAPI:
    settings = ApiSettings()
    configure_logging(settings.service_name, settings.log_level)
    return create_api(settings)
