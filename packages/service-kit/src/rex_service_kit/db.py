"""Per-request project scope for row-level security (hard rule 10, ADR-0004).

Project tables are FORCEd under row-level security with a policy on `current_setting('rex.project_id')`. This
helper is the only code that sets that value. It uses `set_config(..., true)`, which is local to the current
transaction, so the scope can never leak to the next request on a pooled connection. The value is bound as a
parameter and must be a `UUID` object, never a string, so caller input cannot reach the SQL text.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

SCOPE_SETTING = "rex.project_id"


@asynccontextmanager
async def project_scope(connection: AsyncConnection, project_id: UUID) -> AsyncIterator[AsyncConnection]:
    """Run the enclosed statements of the open transaction as `project_id`."""
    if not isinstance(project_id, UUID):
        raise TypeError("project_id must be a UUID")
    if not connection.in_transaction():
        raise RuntimeError("a project scope needs an open transaction: the scope lasts only until it ends")
    await connection.execute(
        text("SELECT set_config(:name, :value, true)"), {"name": SCOPE_SETTING, "value": str(project_id)}
    )
    yield connection
