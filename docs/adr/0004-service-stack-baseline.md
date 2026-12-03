---
status: accepted
date: 2026-12-03
decision-makers: affan80 (plan approved by the owner on 2026-12-03 in #134; accepted under the owner's standing instruction; the owner can reverse it with a superseding ADR)
issue: "#134"
---

# Build Python services on FastAPI, uvicorn, asyncpg with SQLAlchemy Core, and plain-SQL migrations per bounded context

## Context and Problem Statement

About ten services, workers and packages are about to be built in parallel (#134). Without one baseline, each would pick its own web framework, database layer, migration scheme, error format and test approach, and every later review would argue the same points again. This ADR fixes the Python service stack once. `packages/service-kit` and the reference service `services/api` implement it.

Identity (#3), object storage (#4) and the message broker (#5) are still open. They are not decided here; the kit leaves interfaces for them.

## Decision Drivers

* **Hard rule 14:** every runtime dependency is on the licence allowlist (`docs/security/dependency-licenses.md`) and pinned in the lockfile. LGPL linked dependencies are not allowed.
* **Hard rule 10:** per-project isolation must be enforced by the database (row-level security), not only by application code. The stack must let a request set its project scope inside a transaction.
* **Hard rules 3 and 1:** deny by default; input is untrusted, so validation is strict.
* **Parallel work:** migrations of different bounded contexts must never share one linear history.
* **Tests use real behaviour:** database code is tested against real Postgres (the dev stack, #43), not mocks.
* **Pinned toolchain:** Python 3.15. Every compiled dependency must ship wheels for 3.15 on Linux x64, Linux arm64 and macOS arm64.
* **Sole maintainer:** mainstream, well-documented, few moving parts.

## Considered Options

* **Web framework:** FastAPI; Litestar; plain Starlette
* **ASGI server:** uvicorn; Granian; Hypercorn
* **Database driver:** asyncpg; psycopg 3
* **Data access:** SQLAlchemy 2 Core (async); SQLAlchemy ORM; raw asyncpg
* **Migrations:** plain SQL files per context with a small runner, linted by squawk; Alembic
* **HTTP client:** httpx; aiohttp
* **Tests:** pytest with the Compose dev stack; testcontainers

## Decision Outcome

Chosen stack, resolved against PyPI on 2026-12-03 for Python 3.15. The licences are from each project's PyPI metadata and are checked again in CI by `scripts/check_licenses.py`:

| Concern | Choice | Version | Licence |
|---|---|---|---|
| Web framework | FastAPI (on Starlette) | 0.165.1 (Starlette 1.10.0) | MIT (BSD-3-Clause) |
| ASGI server | uvicorn | 0.55.0 | BSD-3-Clause |
| Database driver | asyncpg | 0.32.0 | Apache-2.0 |
| Data access | SQLAlchemy Core, async, asyncpg dialect (no ORM) | 2.1.9 | MIT |
| Validation | pydantic v2 | 2.14.4 | MIT |
| Settings, structured redacted logging | `rex-shared-config` (#42, on pydantic-settings) | 2.16.4 | MIT |
| HTTP client | httpx | 0.29.0 | BSD-3-Clause |
| Telemetry | OpenTelemetry SDK, OTLP HTTP exporter; FastAPI, asyncpg and httpx instrumentation | 1.45.3; instrumentation 0.66b3 | Apache-2.0 |
| Migrations | SQL files `database/migrations/<context>/NNNN_<name>.up.sql` and `.down.sql`, applied by a REX runner on asyncpg | n/a | n/a |
| Migration lint | squawk | 2.74.0 | Apache-2.0 OR MIT |
| Import boundaries (#26 builds on it) | `scripts/workspace.py imports`: the standard library's `ast`, rules derived from the layout (#134). import-linter 2.17 was dropped: GitHub reports its engine grimp 3.20 as including BSD-2-Clause-Views, which is not on the allowlist | n/a | n/a |
| Tests | pytest; in-process HTTP tests through httpx's ASGI transport; database tests on the real dev stack (`REX_STACK_TESTS=1`) | as in the lockfile | MIT / BSD |

All compiled dependencies (asyncpg, pydantic-core, greenlet) resolve to binary wheels for Python 3.15 on `x86_64-manylinux_2_28`, `aarch64-manylinux_2_28` and `aarch64-apple-darwin` (`uv pip compile --only-binary :all:`), so neither CI nor the container image needs a compiler.

Conventions this decision fixes:
* **Errors:** every error response is the contracts `ApiError` body (#41); the kit maps exceptions to it.
* **Project scope:** each request's transaction runs `SET LOCAL rex.project_id = ...`. Project tables use `ENABLE` and `FORCE ROW LEVEL SECURITY` with a policy on `current_setting('rex.project_id')`. The application's database role does not own the tables and has no `BYPASSRLS`. A missing scope matches no rows; it never means "every project".
* **Migrations:** one Postgres schema and one migration history per bounded context. Expand first, then contract; never both in one release. Every `up` has a `down`, and squawk lints both.

### Consequences

* Good, because FastAPI, SQLAlchemy, pydantic and httpx are the most widely used options in their niches, so documentation and agent knowledge are plentiful.
* Good, because SQLAlchemy Core gives composable, typed SQL without an ORM's hidden queries, and runs on asyncpg (Apache-2.0) instead of psycopg (LGPL-3.0, not allowed).
* Good, because plain SQL migrations per context can be linted directly, reviewed as written, and applied in parallel histories.
* Bad, because the migration runner is REX code to maintain (small; tested against real Postgres).
* Bad, because the OpenTelemetry instrumentation packages are published only as betas (`0.66b3`). They are pinned exactly, and an upgrade is a deliberate change.
* Neutral, because FastAPI itself now depends on `opentelemetry-api`, which REX already uses.

### Confirmation

* `scripts/check_licenses.py` (CI) fails if any locked dependency's licence leaves the allowlist.
* `packages/service-kit` tests on real Postgres prove the project scope: a cross-project read returns nothing, a write into another project fails, and a missing scope sees no rows.
* The migration apply-then-rollback test runs on a fresh Postgres + pgvector, and squawk runs in `just guards`.
* `services/api` follows the kit, and the scaffolder (`scripts/new_service.py`) creates new services from it.

## Pros and Cons of the Options

### FastAPI (chosen) vs Litestar vs Starlette

* FastAPI: good, because it is what `docs/architecture/overview.md` already names, has the largest ecosystem, and generates OpenAPI from typed handlers. Bad, because it is pre-1.0 (0.x), so minor releases can break; pinned in the lockfile. Licence: MIT. Security: no impact on the hard rules beyond strict validation, which pydantic provides.
* Litestar: good, because it is fast and well designed. Bad, because its ecosystem is smaller and it would contradict the architecture overview. Licence: MIT.
* Starlette alone: good, because it is minimal. Bad, because validation and OpenAPI would be ours to build. Licence: BSD-3-Clause.

### uvicorn (chosen) vs Granian vs Hypercorn

* uvicorn: the reference ASGI server for FastAPI, with graceful shutdown and a pure-Python fallback. Licence: BSD-3-Clause.
* Granian: a Rust server with good throughput, but fewer users and a different operations model. Licence: BSD-3-Clause. Can be revisited if a measured performance budget needs it.
* Hypercorn: supports HTTP/2 and HTTP/3, which REX does not need between services today. Licence: MIT.

### asyncpg (chosen) vs psycopg 3

* asyncpg: fast, async-native, and binary wheels exist for Python 3.15. Licence: Apache-2.0.
* psycopg 3: excellent, but **LGPL-3.0-only**, which the licence policy does not allow as a linked dependency. Rejected for licence reasons alone.

### SQLAlchemy Core (chosen) vs SQLAlchemy ORM vs raw asyncpg

* Core: typed, composable SQL; the query that runs is the query written. Licence: MIT.
* ORM: lazy loading and unit-of-work hide queries and make the per-request scope easier to get wrong. Licence: MIT.
* Raw asyncpg: no query composition, so SQL strings get built by hand, which risks injection. Licence: Apache-2.0.

### Plain-SQL migrations with a runner (chosen) vs Alembic

* Plain SQL: one history per context; squawk lints the actual statements (lock-taking DDL, missing `CONCURRENTLY`, and so on); `down` files make the rollback test straightforward. Bad: the runner is ours.
* Alembic: mature, but it assumes one linear revision graph by default. Its Python migrations must be rendered to SQL before they can be linted, and autogenerate encourages unreviewed changes. Licence: MIT.

### httpx (chosen) vs aiohttp

* httpx: sync and async APIs, an ASGI transport for in-process tests, and the transport FastAPI's own test client uses. Licence: BSD-3-Clause.
* aiohttp: async only, and a second testing story. Licence: Apache-2.0.

### Compose dev stack (chosen) vs testcontainers

* Compose dev stack: already exists (#43) with Postgres + pgvector, Valkey and S3 storage, and CI starts it for stack tests.
* testcontainers: a second way to start the same databases, with its own image pins. Licence: Apache-2.0.

## More Information

Sources, checked 2026-12-03: the PyPI JSON metadata (`https://pypi.org/pypi/<name>/json`) for every package above (latest version, licence, `requires_python`); FastAPI's runtime requirements (`starlette>=1.6.0`, `pydantic>=2.9.0`, `opentelemetry-api>=1.44.0`, ...); and a resolution with `uv pip compile --python-version 3.15 --only-binary :all:` for the three platforms above. The pinned versions live in `uv.lock` from the pull requests that add each dependency. Revisit this ADR if FastAPI 1.0 changes its API substantially, if the OpenTelemetry instrumentation leaves beta, or if a measured performance budget is missed.
