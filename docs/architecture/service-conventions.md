# Service conventions

How a REX Python service, worker or package is built. The stack is decided in
[ADR-0004](../adr/0004-service-stack-baseline.md); this page says how the pieces fit. The reference implementation is
[`services/api`](../../services/api/README.md), built on [`packages/service-kit`](../../packages/service-kit/README.md).

```mermaid
flowchart LR
    caller([Caller]) --> mw
    subgraph svc["A service (services/&lt;name&gt;)"]
        mw["Request id, body limit, time limit"] --> route["Route handler"]
        route --> authz{"Authorizer<br/>deny by default"}
        authz -- refused --> err["ApiError body"]
        authz -- allowed --> tx["One transaction<br/>project_scope sets rex.project_id"]
    end
    tx --> pg[("Postgres<br/>one schema per context<br/>row-level security, FORCEd")]
    route -. "any failure" .-> err
    mig["database/migrations/&lt;context&gt;/<br/>NNNN_name.up.sql + .down.sql"] -- "rex-migrate, as the table owner" --> pg
```

## Rules

1. **Errors are `ApiError`.** Raise `ApiException(status, code, message)`; the kit turns every failure, including
   validation, unknown routes and unhandled errors, into the contracts body with the request id. Bodies never echo
   input, stack traces or paths.
2. **Project scope is the database's job** (hard rule 10). Every project query runs inside
   `project_scope(connection, project_id)`; tables are `ENABLE` and `FORCE ROW LEVEL SECURITY` with a policy on
   `current_setting('rex.project_id')`. The login role is a member of the context's group role, owns nothing and has
   no `BYPASSRLS`. No scope means no rows, never all rows.
3. **Deny by default** (hard rule 3). A service refuses project requests until an authorizer is configured; identity
   (#3) and the policy engine (#7) are not decided, so the interface is all there is.
4. **One schema and one migration history per bounded context** under `database/migrations/<context>/`. Expand first,
   contract later, never both in one release. Every up has a down; squawk lints both. Rules: [database/README.md](../../database/README.md).
5. **Pagination is keyset.** Cursors are opaque and strictly validated; limits are bounded (default 50, max 100).
6. **Limits everywhere.** Request body (1 MiB by default), request time (30 s), readiness checks (2 s each), database
   pool (5 + 5).
7. **Health is two endpoints.** `/healthz` needs nothing and says the process is alive; `/readyz` runs the checks and
   fails as soon as shutdown starts, so traffic drains before the pool closes.
8. **Settings come from `REX_*` variables** through `rex-shared-config`; secrets are `SecretStr` and never logged.
9. **Images** are multi-stage, non-root, pinned by digest, with a healthcheck; dependencies come from `uv.lock`.
10. **Services do not import each other.** Shared types live only in `packages/contracts`; `just lint` enforces the
    import boundaries.
11. **Tests use real behaviour:** in-process HTTP through httpx's ASGI transport, and the real dev stack for anything
    that touches Postgres (`REX_STACK_TESTS=1`).
12. **Internal traffic is mTLS** ([ADR-0014](../adr/0014-service-mtls-pki.md)). Every internal listener that carries
    REX traffic requires mutual TLS in production: the NATS client listener uses `verify_and_map`; service-to-service
    HTTP uses TLS with client-certificate verification. There is no plaintext or password-only fallback in production.
    The dev stack may use password auth on localhost (the dev stack is not production); production mTLS is enforced by
    the K3s deployment ([#97](https://github.com/affan80/REX/issues/97)). TLS minimum version is 1.2 (TLS 1.3
    preferred). Services reload their certificates when they change, without a full restart. Plaintext, wrong-cert,
    no-client-cert and wrong-identity connections are rejected at the TLS handshake; `tests/security/test_mtls.py`
    proves each rejection.

## Adding a service, worker or package

```bash
just new service scheduler     # services/scheduler: app, settings, tests, README, CHANGELOG, Dockerfile
just new worker analysis       # workers/analysis
just new package plugin-kit    # packages/plugin-kit
just lint typecheck test
```

`scripts/new_service.py` writes the folder, regenerates the workspace member line and `uv.lock`, and edits no other
shared file. A test scaffolds one of each kind and runs lint, type-check and tests on them
(`tests/repo/test_new_service.py`). The service Dockerfile is copied from the reference service, so the pinned base
images change in one place. The scaffold has no database code: copy the migration and `project_scope` use from
`services/api` when the service has project data.

## Performance budgets

Every service documents a budget in its README and measures it (the reference: list 50 notes, p95 under 150 ms). A
budget is a regression guard; production numbers come from `tests/performance`.
