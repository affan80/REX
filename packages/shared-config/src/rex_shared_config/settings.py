"""Typed settings from environment variables and secret files (issue #42).

Services subclass ``RexSettings`` and add their own fields. Values are read, in order of priority,
from the arguments, from ``REX_*`` environment variables, and from secret files: a directory
(``REX_SECRETS_DIR``) with one file per field, named like the field (the layout Docker and
Kubernetes secrets use). Secret fields are ``SecretStr``, which never prints its value, and
validation errors never echo an input value.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Literal

from pydantic import ValidationError, field_validator
from pydantic_settings import BaseSettings, PydanticBaseSettingsSource, SecretsSettingsSource, SettingsConfigDict

SECRETS_DIR_VARIABLE = "REX_SECRETS_DIR"


def validation_errors(error: ValidationError) -> list[dict[str, object]]:
    """The errors of a failed validation without the input values: safe to log.

    ``ValidationError.errors()`` includes each rejected input, which for a secret field is the
    secret itself. ``hide_input_in_errors`` only changes ``str(error)``, so use this helper
    whenever the errors are logged or returned.
    """
    return [dict(item) for item in error.errors(include_input=False, include_url=False, include_context=False)]


class RexSettings(BaseSettings):
    """Base class for every REX service's settings."""

    model_config = SettingsConfigDict(
        env_prefix="REX_",
        extra="ignore",
        frozen=True,
        hide_input_in_errors=True,
    )

    environment: Literal["dev", "test", "prod"] = "dev"
    service_name: str = "rex"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"

    @field_validator("log_level", mode="before")
    @classmethod
    def _upper_case_level(cls, value: object) -> object:
        return value.upper() if isinstance(value, str) else value

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        sources: tuple[PydanticBaseSettingsSource, ...] = (init_settings, env_settings)
        directory = os.environ.get(SECRETS_DIR_VARIABLE)
        if directory:
            if not Path(directory).is_dir():
                raise ValueError(f"{SECRETS_DIR_VARIABLE} is set but is not a directory")
            sources += (SecretsSettingsSource(settings_cls, secrets_dir=directory, env_prefix=""),)
        return sources
