"""REX service kit: the shared baseline for Python services (ADR-0004)."""

from rex_service_kit.app import create_app
from rex_service_kit.db import project_scope
from rex_service_kit.errors import ApiException
from rex_service_kit.openapi import error_responses

__all__ = ["ApiException", "create_app", "error_responses", "project_scope"]
