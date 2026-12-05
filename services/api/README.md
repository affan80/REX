# rex-api

The reference service for [ADR-0004](../../docs/adr/0004-service-stack-baseline.md): small but real, and the template
the scaffolder (#134 step 6) copies. It uses [`rex-service-kit`](../../packages/service-kit/README.md).

| Piece | Where |
|---|---|
| App factory, engine, readiness (`SELECT 1`), pool shutdown | `src/rex_api/app.py` |
| Project-scoped example resource (`notes`: create, read, keyset-paged list) | `src/rex_api/notes.py` |
| Authorization interface, **deny by default** | `src/rex_api/authorization.py` |
| Settings from `REX_*` variables (password is a `SecretStr`) | `src/rex_api/settings.py` |
| Table, row-level-security policy, `rex_api` group role | `database/migrations/api/0001_notes.*.sql` |
| Image | `Dockerfile` (build from the repository root) |

Endpoints: `GET /healthz`, `GET /readyz`, `GET /openapi.json`, and under `/v1/projects/{project_id}/notes`:
`POST`, `GET` (with `limit` and `cursor`) and `GET /{note_id}`. Errors are the contracts `ApiError`.

## Isolation and access

Each request runs in one transaction with `rex.project_id` set (`project_scope`); the table is `FORCE`d under
row-level security, so a project cannot read or write another project's rows even if this code has a bug. The login
role must be a member of `rex_api`, must not own the table and must not have `BYPASSRLS`.

Identity (#3) and the policy engine (#7) are not decided, so `ProjectAuthorizer` is an interface and the default
refuses every project request. `create_api(settings, authorizer)` takes the real one when it exists. Until then the
service cannot be reached by a caller, which is the safe state.

## Run

```bash
just migrate                                   # as the table owner
REX_POSTGRES_USER=... REX_POSTGRES_PASSWORD=... uv run uvicorn --factory rex_api.main:create
docker build -f services/api/Dockerfile -t rex-api .
```

## Image

Multi-stage; both base images are pinned by digest (Python 3.15.2 slim, uv 0.13.12); dependencies come from
`uv.lock` (`--locked`, no dev tools, not editable); runs as uid 10001 with no login shell; `HEALTHCHECK` calls
`/healthz` (no database, so an outage makes the pod not ready, not dead). Licences: Python PSF-2.0, uv
Apache-2.0 OR MIT, Debian slim as for any Debian image. `compose.yaml` images are checked by `check_licenses.py`;
a Dockerfile base image is reviewed by hand, here.

## Performance budget

| Request | Budget | Measured (2026-12-05, local dev stack, Apple silicon) |
|---|---|---|
| `GET /v1/projects/{id}/notes?limit=50`, project of 1,000 notes, 3 rounds of 60 sequential requests, best round | p95 under 150 ms | p95 8.0 ms (best of 3 rounds) |

Measured in-process through the ASGI transport against the real Postgres, so it excludes network and the HTTP
server. `test_listing_stays_within_the_performance_budget` fails the run if the best round's p95 reaches the budget (a busy machine only adds time, a real regression slows every round). The budget is a
regression guard, not a promise for production; production numbers come from the load tests (`tests/performance`).
