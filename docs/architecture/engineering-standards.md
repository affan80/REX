# Engineering standards

How REX code is written, so that many people and agents produce one coherent code base. These are requirements, not suggestions: reviewers block on them, and [`CONTRIBUTING.md`](../../CONTRIBUTING.md) and the hard rules in [`CLAUDE.md`](../../CLAUDE.md) still come first.

The four goals, in the order they break ties:

1. **Secure by default.** The hard rules, deny by default, untrusted input everywhere.
2. **Readable.** The next person understands a change in one pass, without asking the author.
3. **Scalable.** Behaviour stays correct and affordable as data, projects, users and replicas grow.
4. **Fast enough, measured.** No guessing: budgets, measurements, and no needless work.

## 1. Use the latest documentation and releases

Before using any tool, library, protocol or API, read its **current official documentation** and check the **latest stable release**. Memory and old blog posts are not sources.

- **Versions:** `gh api repos/<owner>/<repo>/releases/latest`, `npm view <package> version license`, PyPI through `uv pip compile`, the project's own release page. Record the date you checked in the pull request.
- **Pin exactly.** Python in `pyproject.toml` (`==`), JavaScript in `package.json` (no ranges), actions to a commit SHA, container images by digest. Lockfiles are committed. Dependabot proposes updates after a cooldown.
- **Check the whole chain, not only the package you name.** A driver or framework can pull in a copyleft dependency (for example the default PostgreSQL driver for Python, psycopg, is LGPL-3.0 and is not allowed). `just guards` runs `scripts/check_licenses.py` over everything installed; run it before you adopt a library, not after.
- **Prefer** the mainstream, maintained, permissively licensed choice already used in the repository. A new dependency needs a reason: what it does that the standard library or an existing dependency does not.
- **Maintenance check for a new dependency:** a release in the last twelve months, more than one maintainer or a foundation behind it, no open critical advisory, a licence on the [allowlist](../security/dependency-licenses.md) (`just guards` enforces the licence).
- **When the documentation and an old habit disagree, the documentation wins.** Note deprecations you avoided.

## 2. Readability

- **Structure.** Python in a `src` layout, one concern per module, modules under about 400 lines, functions under about 40 statements, one level of abstraction per function. `ruff` enforces complexity and function size (`C901`, `PLR0912`, `PLR0913`, `PLR0915`); a review blocks on module size. A module's first lines say what it is for and what it must never do.
- **Names say what, comments say why.** No abbreviations that are not in the glossary. A comment that restates the code is deleted; a comment that records a constraint, a trade-off or a link to a rule or ADR is kept.
- **Types everywhere.** Full annotations, `from __future__ import annotations`, `mypy` clean. Data crossing a boundary (HTTP, queue, database, file) is a Pydantic model or a frozen dataclass, never a bare `dict`.
- **Errors are part of the design.** Typed exceptions with stable codes, mapped to the shared `ApiError` contract at the edge. No bare `except`, no swallowed errors, no error messages that include secrets, paths or internals.
- **Small public surface.** Export only what other code needs (`__all__`). Internal helpers start with `_`. No wildcard imports, no import-time side effects, no global mutable state.
- **Configuration comes from `RexSettings`**, logging from `rex_shared_config`, never from `print`, environment reads scattered through the code, or ad-hoc loggers.
- **Delete dead code.** No commented-out blocks, no unused parameters, no speculative generality ("we might need").
- **Every package and service has a `README.md`:** purpose, how to run and test it, a configuration table, endpoints or events it offers, its limits.

## 3. Scalability

Design every service as if it will run as many replicas, for many projects, with large inputs.

- **Stateless processes.** State lives in Postgres, the object store, Valkey or the broker. Nothing important in process memory. Configuration through the environment; graceful shutdown on SIGTERM; `/healthz` (alive) and `/readyz` (dependencies ready).
- **Stream, never buffer.** Uploads and downloads (up to 2 GB) are streamed in bounded chunks; memory use does not grow with input size. Any other unbounded input has a limit, enforced while reading.
- **Bounded everything.** Request size, page size, concurrency, queue depth, retries, output size. Every network or database call has a timeout. Backpressure beats queues that grow without limit.
- **Pagination by cursor (keyset)**, never `OFFSET` over large tables. List endpoints have a maximum page size.
- **Idempotency.** Mutating endpoints accept an `Idempotency-Key`; consumers ignore duplicate events by id; a non-idempotent action is never retried automatically (hard rule 11).
- **Database.** Every foreign key and every filtered or sorted column has an index. No N+1 queries (load related rows in one query). Short transactions. Migrations are backward compatible (expand, then contract) so old and new replicas run together. One Postgres schema and one migration history per bounded context, so teams never collide on a single linear history. Every table that holds project data carries the project and is protected by row-level security (hard rule 10).
- **Database performance.** Size the connection pool per replica so that `replicas x pool size` stays under Postgres `max_connections`; set statement and idle-in-transaction timeouts; run `EXPLAIN` on every new query that touches a large table and note the plan in the pull request; keep row-level security policies simple so the planner can use indexes (put the project column first in composite indexes).
- **Caches** are keyed by project and have an expiry and a size bound. Cache misses must be correct, only slower.
- **Events and APIs are versioned** ([`versioning.md`](versioning.md)); changes are additive within a major version.
- **Observability:** structured logs, OpenTelemetry traces across services, RED metrics (rate, errors, duration) per endpoint, no secrets or artifact content in telemetry.

## 4. Performance

- **Measure before optimising, and say what you measured.** A performance claim in a pull request comes with a number from a repeatable benchmark or test.
- **Budgets.** State the budget for each hot path in its README (for example: p95 latency of a read endpoint, upload throughput, memory ceiling). Tests or benchmarks guard the budgets that matter.
- **Choose the right complexity first:** the right data structure, a database query instead of a loop in Python, a stream instead of a list, work done once instead of per request.
- **Async I/O for I/O-bound services**; CPU-bound work goes to workers, never the request path.
- **Startup and CI are performance too:** fast import time, lazy loading of heavy modules, CI path filters and caches, no test that sleeps.

## 5. Security defaults

- Hard rules 1 to 14 apply to every line. Treat all external input as hostile: validate at the boundary with a strict schema (reject unknown fields), enforce limits while reading.
- **Deny by default.** A new endpoint or operation is unreachable until a policy allows it, per project and per operation (rule 3).
- **Crypto:** vetted libraries only; constant-time comparison; `secrets` for randomness; no custom schemes (rule 11).
- **No secrets** in code, tests, logs, prompts, images or error messages (rule 9). Test secrets are generated at run time.
- **Never execute or render untrusted content.** No `eval`, `pickle`, `yaml.load`, shell strings built from input, or HTML from artifact content.
- **Dependencies are an attack surface:** exact pins, hashes in lockfiles, licence and vulnerability scans, no install scripts that nobody reviewed.

## 6. Testing

- **Tests first.** A failing test, seen failing for the right reason, then the code. A security fix ships with a regression test that fails without it.
- **The pyramid:** many fast unit tests of pure logic; contract tests for schemas and events (`tests/contract`); integration tests against the real dev stack (`tests/integration`, real Postgres, Valkey and S3, not mocks); security tests named after the threat they cover (`tests/security`, each one mapped in the [threat model](../security/threat-model.md)).
- **Test behaviour, not source text.** Do not mock the thing under test. Fixtures that look like secrets or binaries are generated at run time.
- **Deterministic.** No `sleep`, no wall-clock or random dependence without injection, no test order dependence, no network except the dev stack.
- **Property-based tests** (Hypothesis) for parsers, limits and anything that takes arbitrary input.
- **Coverage is a signal, not a goal.** Read the report for untested branches that matter.

## 7. Where checks run

Development machines are small; CI is not.

- **Locally**, run the gate for the package you changed (`just lint`, `just typecheck` and `just test` for it) with the shared dev stack only when your tests need real Postgres, Valkey or S3. Do not build images or run the whole suite on every change.
- **In CI** the full stack, image builds, scans, SBOMs and integration tests run on every relevant pull request. A pull request is not ready until the aggregate check `CI passed` is green and no required job was skipped.
- **Keys and credentials in tests** are ephemeral: generated at test time, or by `just dev-env`, and labelled `dev-only`. A verifier refuses a dev-labelled key unless the environment is development. Production signing keys never exist in this repository or on a development machine.

## 8. Documentation

- A decision that was not obvious gets an [ADR](../adr/README.md) with options and sources.
- Docs change in the same pull request as the code. Diagrams are Mermaid, in the document they explain.
- Each package keeps a `CHANGELOG.md` and follows [`versioning.md`](versioning.md).

## 9. Review checklist

A reviewer asks, and the author answers in the pull request:

1. Does every acceptance criterion have a test or a read-back that proves it?
2. Could a hostile input, a forged identity or another project reach something it should not? Is there a regression test?
3. What happens at 100 times the data, 100 replicas, a slow dependency, a crash half-way? Where is it bounded?
4. Is it the simplest thing that works? What can be deleted?
5. Are names, types, errors and docs good enough that the next person does not need the author?
6. Were the latest official docs and releases checked (the pull request says on which date), and are versions pinned exactly?

## 10. Anti-patterns

Buffering a whole upload; `OFFSET` pagination over big tables; a loop of queries; a retry around a non-idempotent call; an unbounded queue or cache; a shared mutable global; a function that does I/O and business logic together; `dict` instead of a model at a boundary; broad `except Exception`; a test that passes when the feature is broken; a dependency added for one function.
