"""The migration grant matrix: every RLS table is usable by the documented app role (#265).

The assessment (#265) proved migrations 0001-0005 granted `rex_api` only on `api.notes`:
a correctly-provisioned login role (a member of `rex_api`, no BYPASSRLS — what
docs/operations/k3s-install.md prescribes) got "permission denied" 500s on the evidence
routes. The static leg pins the invariant locally: for every table the migrations put
under FORCE ROW LEVEL SECURITY, some migration grants the `rex_api` group role the
privileges its code paths use. The live leg runs against the real database in CI.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
MIGRATIONS = REPO / "database" / "migrations" / "api"
GRANT_RE = re.compile(
    r"GRANT\s+(?P<privs>[A-Z,\s]+?)\s+ON\s+(?:(?:TABLE\s+)?)(?P<target>[\w.]+|\w+\.\*)\s+TO\s+rex_api", re.IGNORECASE
)


def all_up_sql() -> dict[Path, str]:
    return {path: path.read_text(encoding="utf-8") for path in sorted(MIGRATIONS.glob("*.up.sql"))}


def rls_tables() -> set[str]:
    tables: set[str] = set()
    for sql in all_up_sql().values():
        for match in re.finditer(r"ALTER TABLE (api\.\w+) FORCE ROW LEVEL SECURITY", sql):
            tables.add(match.group(1))
    return tables


def granted_targets() -> dict[str, str]:
    grants: dict[str, str] = {}
    for sql in all_up_sql().values():
        for match in GRANT_RE.finditer(sql):
            grants[match.group("target")] = " ".join(match.group("privs").split()).upper()
    return grants


def test_every_rls_table_is_granted_to_rex_api() -> None:
    grants = granted_targets()
    missing = {table for table in rls_tables() if table not in grants}
    assert not missing, (
        f"tables under FORCE RLS with no GRANT to rex_api (the documented app role gets 500s): {sorted(missing)}"
    )


def test_the_grant_matrix_covers_every_operation_the_code_uses() -> None:
    grants = granted_targets()
    assert "SELECT, INSERT" in grants.get("api.evidence", ""), "evidence: append-only writes + reads"
    assert "SELECT, INSERT, UPDATE" in grants.get("api.findings", ""), "findings: status transitions"
    assert "SELECT, INSERT, UPDATE" in grants.get("api.project_memory", ""), "project memory: upserts"
    assert "SELECT, INSERT" in grants.get("api.audit_log", ""), "audit log: append-only writes + reads"


def test_the_down_migration_revokes_what_the_up_migration_grants() -> None:
    up = (MIGRATIONS / "0006_grants.up.sql").read_text(encoding="utf-8")
    down = (MIGRATIONS / "0006_grants.down.sql").read_text(encoding="utf-8")
    up_grants = re.findall(r"GRANT ([A-Z,\s]+?) ON ((?:TABLE )?[\w.]+|\w+\.\*) TO rex_api", up, re.IGNORECASE)
    for privs, target in up_grants:
        target_name = target.removeprefix("TABLE ")
        assert re.search(rf"REVOKE {privs.strip()} ON {target_name} FROM rex_api", down, re.IGNORECASE), (
            f"the down migration must revoke {privs.strip()} on {target_name}"
        )


# --- the live leg (CI: real Postgres from the dev stack) ------------------------------------


def test_the_documented_login_role_can_use_every_granted_table(database) -> None:  # noqa: ANN001
    """The k3s install doc's role — a member of rex_api, no BYPASSRLS — can read and write
    every table the routes touch, with rex.project_id set (RLS still scopes the rows)."""
    import asyncio
    import secrets

    import asyncpg

    async def live() -> None:
        login, password = f"grants_{secrets.token_hex(4)}", secrets.token_hex(12)
        owner = asyncpg.connect(
            host=database["REX_POSTGRES_HOST"],
            port=int(database["REX_POSTGRES_PORT"]),
            user=database["REX_POSTGRES_USER"],
            password=database["REX_POSTGRES_PASSWORD"],
            database=database["REX_POSTGRES_DB"],
        )
        connection = None
        try:
            owner_conn = await owner
            from rex_migrations import DatabaseSettings, connect, discover, upgrade

            owner_settings = DatabaseSettings(**{k.removeprefix("REX_").lower(): v for k, v in database.items()})
            migration_connection = await connect(owner_settings)
            try:
                await upgrade(migration_connection, discover(REPO))
            finally:
                await migration_connection.close()

            await owner_conn.execute(f"CREATE ROLE {login} LOGIN PASSWORD '{password}' NOSUPERUSER NOBYPASSRLS")
            await owner_conn.execute(f"GRANT rex_api TO {login}")
            bypassed = await owner_conn.fetchval("SELECT rolbypassrls FROM pg_roles WHERE rolname = $1", login)
            assert bypassed is False

            connection = await asyncpg.connect(
                host=database["REX_POSTGRES_HOST"],
                port=int(database["REX_POSTGRES_PORT"]),
                user=login,
                password=password,
                database=database["REX_POSTGRES_DB"],
            )
            project = "00000000-0000-4000-8000-0000000000c3"
            await connection.execute("SELECT set_config('rex.project_id', $1, false)", project)
            # evidence: insert + select
            await connection.execute(
                "INSERT INTO api.evidence (evidence_id, project_id, permit_jti, artifact_sha256, tool_name, "
                "result_hash, signed_at, signature, signer_kid) VALUES (gen_random_uuid(), $1::uuid, "
                "gen_random_uuid(), $2, 'live', $3, 1, '\\x00'::bytea, 'kid')",
                project,
                "a" * 64,
                "b" * 64,
            )
            evidence_rows = await connection.fetchval(
                "SELECT count(*) FROM api.evidence WHERE project_id = $1::uuid", project
            )
            assert evidence_rows == 1
            # findings: insert + update (the status transition the findings service uses)
            await connection.execute(
                "INSERT INTO api.findings (finding_id, project_id, artifact_sha256, title, description, severity) "
                "VALUES (gen_random_uuid(), $1::uuid, $2, 't', 'd', 'low')",
                project,
                "a" * 64,
            )
            await connection.execute(
                "UPDATE api.findings SET status = 'confirmed' WHERE project_id = $1::uuid", project
            )
            assert (
                await connection.fetchval("SELECT count(*) FROM api.findings WHERE project_id = $1::uuid", project) == 1
            )
            # project memory: insert + select
            await connection.execute(
                "INSERT INTO api.project_memory (project_id, doc_id, title, content) VALUES ($1::uuid, 'd1', 'T', 'C')",
                project,
            )
            assert (
                await connection.fetchval(
                    "SELECT count(*) FROM api.project_memory WHERE project_id = $1::uuid", project
                )
                == 1
            )
            # audit log: insert + select
            await connection.execute(
                "INSERT INTO api.audit_log (actor, action, project_id, result) VALUES ('live', 'live.check', $1::uuid, 'success')",
                project,
            )
            assert (
                await connection.fetchval("SELECT count(*) FROM api.audit_log WHERE project_id = $1::uuid", project)
                == 1
            )
        finally:
            if connection is not None:
                await connection.close()
            await owner.close()

    asyncio.run(live())
