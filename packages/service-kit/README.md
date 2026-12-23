# rex-service-kit

The shared baseline for REX Python services ([ADR-0004](../../docs/adr/0004-service-stack-baseline.md)).

| Module | What it gives a service |
|---|---|
| `create_app(title, version, ...)` | FastAPI app with a request id (`X-Request-ID`, a UUID; anything else is replaced), body size limit (declared and streamed), request timeout, `/healthz`, `/readyz` (runs your checks; fails as soon as shutdown starts) and OpenAPI |
| `ApiException`, error handlers | Every error is the contracts `ApiError` body with the request id. Validation errors never echo input; unhandled errors are a generic 500 |
| `project_scope(connection, project_id)` | Sets `rex.project_id` for the open transaction, for row-level security (hard rule 10) |
| `pagination` | Keyset cursors (opaque, strictly validated), bounded limits, `page_of` |
| `idempotency` | `Idempotency-Key` parsing and the store interface, with an in-memory store for tests |

## Project scope

Project tables must `ENABLE` and `FORCE ROW LEVEL SECURITY` with a policy on
`nullif(current_setting('rex.project_id', true), '')::uuid`. The application role must not own the tables and must not
have `BYPASSRLS`. `project_scope` uses transaction-local `set_config`, takes only a `UUID` object, and needs an open
transaction. Without a scope the policy matches no rows. Tests: `tests/security/test_project_isolation.py` (real
Postgres, `REX_STACK_TESTS=1`).

```python
async with engine.begin() as conn, project_scope(conn, project_id):
    rows = await conn.execute(text("SELECT ... FROM notes"))
```

## Not here yet

Identity (#3), the message broker (#5) and object storage (#4) are undecided; the kit leaves interfaces only. The
idempotency store has no database implementation until a service needs one.
