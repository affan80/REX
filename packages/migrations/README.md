# migrations

`rex-migrate`, the database migration runner (issue #134): one Postgres schema and one migration history per bounded context, plain SQL files under `database/migrations/<context>/`. The conventions (layout, expand then contract, the lint) are in [`database/README.md`](../../database/README.md).

## Command line

```bash
just migrate                                  # apply everything pending (reads the dev stack's .env)
just migrate status                           # applied versions per context
just migrate down --context api --to 0        # roll one context back; 0 removes its schema
just migrate check                            # the layout rules only, no database
just db-reset                                 # roll everything back and apply again; this machine only
```

Settings are `REX_POSTGRES_HOST` (default `127.0.0.1`), `REX_POSTGRES_PORT` (`15432`), `REX_POSTGRES_USER` (`rex`), `REX_POSTGRES_DB` (`rex`) and `REX_POSTGRES_PASSWORD`, read through `RexSettings` (environment variables or secret files). The password is never printed. Exit codes: 0 done; 1 a layout problem or a failed migration; 2 a usage, settings or connection error, or `reset` against another machine.

## From Python

```python
from rex_migrations import DatabaseSettings, connect, discover, upgrade

plan = discover(repo_root)  # Plan(contexts, problems); a context with a problem is left out
connection = await connect(DatabaseSettings())
applied = await upgrade(connection, plan)
```

`downgrade(connection, plan, context, to)` and `status(connection, plan)` complete the set. Failures raise `MigrationError` with a `code`: `MIG-FAILED` (the file and the Postgres error; the migration's transaction is rolled back), `MIG-DRIFT`, `MIG-UNKNOWN`, `MIG-CONTEXT`, `MIG-TARGET`.

## Tests

`packages/migrations/tests`: layout rules without a database, and the runner and command line against a throwaway Postgres + pgvector from the dev stack's Compose file (`REX_STACK_TESTS=1`; each test gets its own database).
