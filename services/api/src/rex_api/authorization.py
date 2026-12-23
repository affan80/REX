"""Who may touch a project. Identity (#3) and the policy engine (#7) are undecided, so this is an interface.

Deny by default (hard rule 3): without a configured authorizer every project request is refused.
"""

from __future__ import annotations

from typing import Protocol
from uuid import UUID

from fastapi import Request
from rex_service_kit import ApiException


class ProjectAuthorizer(Protocol):
    async def authorize(self, request: Request, project_id: UUID, action: str) -> None:
        """Return if allowed; raise `ApiException(403, ...)` otherwise."""


class DenyAll:
    async def authorize(self, request: Request, project_id: UUID, action: str) -> None:
        raise ApiException(403, "forbidden", "You are not allowed to do that.")
