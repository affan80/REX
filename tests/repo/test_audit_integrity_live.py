"""Live audit-integrity legs on the real database (issues #246, #264, #270) — CI only.

These run with REX_STACK_TESTS=1 (the dev stack's Postgres). They prove what the
assessment exploited can no longer happen:

- #246: TRUNCATE on api.audit_log is refused (the UPDATE/DELETE triggers already were).
- #270: api.audit_log is FORCE RLS — a least-privilege role sees only its project's rows;
  a rex_auditor member reads all projects.
- #264: the runner's evidence write succeeds for a least-privilege role (rex.project_id
  set per project) and appends the permit-issuance audit records in the same transaction.
"""

from __future__ import annotations

import asyncio
import secrets

import asyncpg
import pytest
from rex_migrations import DatabaseSettings, connect, discover, upgrade
from rex_scheduler.runner import EvidenceRow, group_evidence_rows

REPO_PATH = __import__("pathlib").Path(__file__).resolve().parents[2]
PROJECT_A = "00000000-0000-4000-8000-0000000000d1"
PROJECT_B = "00000000-0000-4000-8000-0000000000d2"


async def _owner(database: dict[str, str]) -> asyncpg.Connection:

    settings = DatabaseSettings(**{k.removeprefix("REX_").lower(): v for k, v in database.items()})
    connection = await connect(settings)
    await upgrade(connection, discover(REPO_PATH))
    return connection


async def _least_privilege(database: dict[str, str]) -> asyncpg.Connection:
    login, password = f"audit_{secrets.token_hex(4)}", secrets.token_hex(12)
    owner = await _owner(database)
    try:
        await owner.execute(f"CREATE ROLE {login} LOGIN PASSWORD '{password}' NOSUPERUSER NOBYPASSRLS")
        await owner.execute(f"GRANT rex_api TO {login}")
    finally:
        await owner.close()
    return await asyncpg.connect(
        host=database["REX_POSTGRES_HOST"],
        port=int(database["REX_POSTGRES_PORT"]),
        user=login,
        password=password,
        database=database["REX_POSTGRES_DB"],
    )


def test_truncate_on_the_audit_log_is_refused(database) -> None:  # noqa: ANN001
    async def live() -> None:
        connection = await _least_privilege(database)
        try:
            await connection.execute("SELECT set_config('rex.project_id', $1, false)", PROJECT_A)
            await connection.execute(
                "INSERT INTO api.audit_log (actor, action, project_id, result) VALUES ('t', 't.check', $1::uuid, 'success')",
                PROJECT_A,
            )
            before = await connection.fetchval("SELECT count(*) FROM api.audit_log")
            assert before > 0
            with pytest.raises(asyncpg.PostgresError):
                await connection.execute("TRUNCATE api.audit_log")
            after = await connection.fetchval("SELECT count(*) FROM api.audit_log")
            assert after == before, "TRUNCATE must not touch the audit trail"
        finally:
            await connection.close()

    asyncio.run(live())


def test_the_audit_log_is_force_rls_and_hides_cross_project_rows(database) -> None:  # noqa: ANN001
    async def live() -> None:
        connection = await _least_privilege(database)
        try:
            for project in (PROJECT_A, PROJECT_B):
                await connection.execute("SELECT set_config('rex.project_id', $1, false)", project)
                await connection.execute(
                    "INSERT INTO api.audit_log (actor, action, project_id, result) VALUES ('t', 't.check', $1::uuid, 'success')",
                    project,
                )
            # no scope set: the least-privilege role sees only the project-less rows
            await connection.execute("SELECT set_config('rex.project_id', '', true)")
            visible = await connection.fetchval(
                "SELECT count(*) FROM api.audit_log WHERE project_id = $1::uuid", PROJECT_A
            )
            assert visible == 0, "a cross-project audit read must see nothing"
            # inside the scope: exactly that project's rows
            await connection.execute("SELECT set_config('rex.project_id', $1, false)", PROJECT_A)
            scoped = await connection.fetchval(
                "SELECT count(*) FROM api.audit_log WHERE project_id = $1::uuid", PROJECT_A
            )
            assert scoped == 1
        finally:
            await connection.close()

    asyncio.run(live())


def test_an_auditor_role_reads_the_whole_trail_read_only(database) -> None:  # noqa: ANN001
    async def live() -> None:
        login, password = f"auditor_{secrets.token_hex(4)}", secrets.token_hex(12)
        owner = await _owner(database)
        try:
            await owner.execute(f"CREATE ROLE {login} LOGIN PASSWORD '{password}' NOSUPERUSER NOBYPASSRLS")
            await owner.execute(f"GRANT rex_auditor TO {login}")
            # The trail is seeded by the owner: the auditor is a SELECT-only reader
            # (0008 grants rex_auditor SELECT alone), so the write path stays with
            # the roles that own the audit contract.
            for project in (PROJECT_A, PROJECT_B):
                await owner.execute("SELECT set_config('rex.project_id', $1, false)", project)
                await owner.execute(
                    "INSERT INTO api.audit_log (actor, action, project_id, result) VALUES ('t', 't.check', $1::uuid, 'success')",
                    project,
                )
        finally:
            await owner.close()
        auditor = await asyncpg.connect(
            host=database["REX_POSTGRES_HOST"],
            port=int(database["REX_POSTGRES_PORT"]),
            user=login,
            password=password,
            database=database["REX_POSTGRES_DB"],
        )
        try:
            # Cross-project read without any project scope: the auditor_read policy.
            total = await auditor.fetchval(
                "SELECT count(*) FROM api.audit_log WHERE project_id IN ($1::uuid, $2::uuid)", PROJECT_A, PROJECT_B
            )
            assert total == 2, "the auditor reads every project's trail"
            # Read-only by grant: every write shape is refused.
            with pytest.raises(asyncpg.PostgresError):
                await auditor.execute(
                    "INSERT INTO api.audit_log (actor, action, project_id, result) VALUES ('t', 't.check', $1::uuid, 'success')",
                    PROJECT_A,
                )
            with pytest.raises(asyncpg.PostgresError):
                await auditor.execute("DELETE FROM api.audit_log")
        finally:
            await auditor.close()

    asyncio.run(live())


def test_the_runner_writes_evidence_and_audit_under_least_privilege(database) -> None:  # noqa: ANN001
    """#264 end to end: group_evidence_rows + per-project scope through the real INSERTs."""

    async def live() -> None:
        connection = await _least_privilege(database)
        rows = [
            EvidenceRow(
                evidence_id="11111111-1111-4111-8111-111111111111",
                project_id=PROJECT_A,
                permit_jti="22222222-2222-4222-8222-222222222222",
                artifact_sha256="a" * 64,
                tool_name="rex-identify",
                result_hash="b" * 64,
                signed_at=1,
                signature=b"\x00" * 64,
                signer_kid="rex-evidence-epoch-1",
            )
        ]
        try:
            for project_id, project_rows in group_evidence_rows(rows).items():
                async with connection.transaction():
                    await connection.execute("SELECT set_config('rex.project_id', $1, false)", project_id)
                    for row in project_rows:
                        await connection.execute(
                            "INSERT INTO api.evidence (evidence_id, project_id, permit_jti, artifact_sha256, "
                            "tool_name, result_hash, signed_at, signature, signer_kid) "
                            "VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
                            row.evidence_id,
                            row.project_id,
                            row.permit_jti,
                            row.artifact_sha256,
                            row.tool_name,
                            row.result_hash,
                            row.signed_at,
                            row.signature,
                            row.signer_kid,
                        )
                        await connection.execute(
                            "INSERT INTO api.audit_log (actor, action, project_id, result, detail) "
                            "VALUES ($1, 'permit.issue', $2::uuid, 'success', $3::jsonb)",
                            "rex-analysis",
                            row.project_id,
                            f'{{"permit_jti": "{row.permit_jti}"}}',
                        )
            assert (
                await connection.fetchval("SELECT count(*) FROM api.evidence WHERE project_id = $1::uuid", PROJECT_A)
                == 1
            )
            assert (
                await connection.fetchval(
                    "SELECT count(*) FROM api.audit_log WHERE action = 'permit.issue' AND project_id = $1::uuid",
                    PROJECT_A,
                )
                == 1
            )
        finally:
            await connection.close()

    asyncio.run(live())
