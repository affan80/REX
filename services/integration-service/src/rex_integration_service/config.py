"""Per-project integration configuration and the secret vault (issue #92).

A config says *what* may be called for a project and *which vault entry*
authenticates the call — never the secret itself (ADR-0015: secrets are
referenced, stored in the vault, resolved at dispatch time and used only
for the outbound call's auth header).
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Protocol

KINDS: frozenset[str] = frozenset({"webhook", "ticketing"})


class ConfigError(Exception):
    """The integration config is malformed."""


@dataclass(frozen=True)
class IntegrationConfig:
    """One outbound integration for one project (rule 10)."""

    project_id: object  # UUID of the owning project
    kind: str  # webhook or ticketing
    endpoint: str  # the outbound URL; the gateway sees its host/port
    secret_ref: str  # vault reference, not a value

    def __post_init__(self) -> None:
        if self.kind not in KINDS:
            raise ConfigError(f"unknown integration kind {self.kind!r}")
        if not self.endpoint.startswith("https://"):
            raise ConfigError("integration endpoints must be https")
        if not self.secret_ref:
            raise ConfigError("an integration carries a secret_ref, never a secret value")


class Vault(Protocol):
    """Resolves secret references to values at dispatch time (ADR-0015)."""

    def resolve(self, ref: str) -> str: ...


class EnvVault:
    """Dev vault: references name environment variables (no secrets in code)."""

    def __init__(self, values: dict[str, str] | None = None) -> None:
        self._values = values or {}

    def resolve(self, ref: str) -> str:
        if ref in self._values:
            return self._values[ref]
        value = os.environ.get(ref, "")
        if not value:
            raise KeyError(ref)
        return value
