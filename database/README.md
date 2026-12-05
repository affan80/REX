# Database

Relational schema assets: `migrations`, `schemas`, `seed`. Seed data is synthetic only. Every table that holds project data carries the project, so queries can be isolated per project (hard rule 10).

The rules for working here are in [CONTRIBUTING.md](../CONTRIBUTING.md). The stack is decided in [ADR-0004](../docs/adr/0004-service-stack-baseline.md): Postgres 18 with pgvector, plain SQL migrations, and the `rex-migrate` runner (`packages/migrations`).

## One schema and one history per context

Each bounded context (a service or worker's own data, such as `api`) owns one Postgres schema with the same name and one migration history. Parallel work on two contexts never shares a linear history, so it never conflicts.

```text
database/migrations/
  api/
    0001_init.up.sql      0001_init.down.sql
    0002_add_size.up.sql  0002_add_size.down.sql
  scheduler/
    0001_init.up.sql      0001_init.down.sql
```

- A context name is a lowercase identifier (`^[a-z][a-z0-9_]*$`), not `public` and not `pg_*`.
- Files are `NNNN_<lowercase_name>.up.sql` and `.down.sql`. Versions run 0001, 0002, ... with no gap. Every up has a down.
- The runner creates the schema and its history table, `<context>.rex_migrations`. Migrations qualify every name with the schema (`api.items`, not `items`). pgvector's type is `public.vector`.
- An applied migration is never edited. The runner refuses to run if an applied file's checksum changed (`MIG-DRIFT`) or an applied version is no longer on disk (`MIG-UNKNOWN`). A change is a new migration.

## How migrations run

`just migrate` applies what is pending. `just migrate status`, `just migrate down --context api --to N` and `just migrate check` do the rest; `just db-reset` rolls every context back to nothing and applies everything again. `reset` refuses any host but this machine.

- Each migration runs in its own transaction with `lock_timeout = 5s` and `statement_timeout = 5min`. A migration that would queue behind a long lock fails fast instead of stalling the application, and a failed migration leaves nothing behind.
- A file that starts with `-- rex:no-transaction` runs outside a transaction (with the same timeouts). It must hold exactly one statement, written to be safe to run again (`CREATE INDEX CONCURRENTLY IF NOT EXISTS`, `DROP INDEX CONCURRENTLY IF EXISTS`). `CONCURRENTLY` anywhere else is an error (`MIG-NOTX`). If such a migration fails, Postgres can leave an `INVALID` index: drop it, then run again.
- One runner at a time per context (a Postgres advisory lock).
- Rolling a context back to 0 drops its history table and then its schema without `CASCADE`. A down file that leaves an object behind therefore fails instead of hiding it. The real migrations are applied, rolled back to nothing and applied again on a fresh Postgres + pgvector in the test suite (`packages/migrations/tests/test_real_tree.py`).

## Expand, then contract

The application keeps running while a migration runs, and the old and new versions of a service run side by side during a deploy. So a change is split across releases and never breaks the version that is still running:

1. **Expand** (one release): add, never remove or rename. New tables; new columns that are nullable or have a default; new indexes `CONCURRENTLY` in their own `-- rex:no-transaction` file; new constraints as `NOT VALID`, validated in a later migration.
2. **Migrate**: the new code writes both shapes and backfills in small batches from the application or a worker, not in one long migration.
3. **Contract** (a later release, once nothing reads the old shape): drop the old column, table or index.

Never expand and contract in one release. A rename is an expand (add the new name), a migrate (copy, write both) and a contract (drop the old name).

## The migration lint

`just guards` (and the `Repository guards` CI job) runs `scripts/check_migrations.py`: the layout rules above, then [squawk](https://squawkhq.com/) with `.squawk.toml` (Postgres 18) on every up and down file. squawk flags changes that lock or break a running application: a plain `CREATE INDEX` on an existing table, `SET NOT NULL`, renames, drops, 32-bit integer columns, and more. Two of its rules are off because the runner covers them (it sets both timeouts). Down files may drop the tables and columns their up file created; every other rule applies to them too.

When squawk is wrong about a specific statement, say why in the pull request; do not turn the rule off globally.
