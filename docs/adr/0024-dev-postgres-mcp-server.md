---
# Dev Postgres MCP server (issue #122). Technical choice: tooling for the agent trust boundary.
# status: proposed | rejected | accepted | deprecated | superseded by ADR-NNNN
status: accepted
# date: YYYY-MM-DD when the decision is made
date: 2026-12-22
decision-makers: affan80
issue: "#122"
---

<!-- REX ADR template, based on MADR 4.0.0 (https://adr.github.io/madr/), licensed MIT OR CC0-1.0. -->

# Ship the dev database MCP server in-tree as a stdlib script, connected as a SELECT-only role

## Context and Problem Statement

Issue #122 asks for a read-only Postgres MCP server in `.mcp.json`, pointed at the local dev
database only. The owner split it out of #35 (PR #120) because the candidates known then were
unusable: the official `@modelcontextprotocol/server-postgres` is archived and unmaintained with
reported read-only bypasses, and the maintained alternatives were small, young projects whose
licence and security review could not be verified. CONTRIBUTING §3 forbids inventing a choice for
an open decision — so nothing shipped. The dev database exists since #43, and the agent policy
guard (issue #35) is in place to enforce whatever is chosen.

## Decision Drivers

* Hard rules 1, 9, 10: the agent trust boundary must not reach object storage, provider or worker
  credentials, and nothing in it may exfiltrate data — a DB server is credentials plus an SQL
  channel, so its read-only posture must be enforced by Postgres itself, not by a prompt.
* Rule 14 / the supply-chain stance of ADR-0015 and the release pipeline (issue #31): third-party
  executables enter the boundary only with a licence on the allowlist, an active maintainer, and
  a reviewed, pinned distribution.
* `scripts/check_agent_policy.py` must be able to fail closed on the configuration, the way it
  fails closed on plugins (issue #36) and secrets (MCP-SECRET).

## Considered Options

1. **The archived official server** (`@modelcontextprotocol/server-postgres`, npm) — unmaintained,
   read-only bypass reports. Rejected by the owner in #122.
2. **crystaldba/postgres-mcp** — MIT licence (allowlist ✓), actively developed, restricted mode
   runs queries in read-only transactions with resource caps. But every published PyPI release
   pins `pglast==7.2.0`, a version that does not exist on PyPI, so the package cannot be
   installed with `uvx` at all; the only working distribution is a third-party Docker image,
   which would put an unreviewable binary in the agent trust boundary and add a digest-bumping
   duty to a dev tool.
3. **An in-repo stdlib server** — roughly two hundred lines of reviewed Python (stdlib plus the
   already-pinned `asyncpg`) speaking the MCP stdio protocol; the read-only role is provisioned
   by the dev stack the repository already owns.

## Decision

Option 3: `scripts/dev_postgres_mcp.py` is the dev database MCP server.

* `scripts/dev_stack.py up` provisions (idempotently) the `rex_readonly` role: `LOGIN` with the
  generated `REX_POSTGRES_READONLY_PASSWORD`, `GRANT CONNECT`, `GRANT USAGE ON SCHEMA public`,
  `GRANT SELECT ON ALL TABLES`, and `ALTER DEFAULT PRIVILEGES ... GRANT SELECT ON TABLES` — no
  INSERT, UPDATE, DELETE, DDL or sequence writes.
* The server connects only as that role, only to `127.0.0.1`, refuses to start without
  `--read-only`, wraps every query in a `READ ONLY` transaction with a statement timeout, and
  caps results at 200 rows.
* `.mcp.json` runs it via `uv run python scripts/dev_postgres_mcp.py --read-only` and passes the
  role credentials as `${VAR}` references; `check_agent_policy.py` gains `MCP-POSTGRES`, which
  rejects any other command for that server, a missing `--read-only`, the app's write password
  (`${REX_POSTGRES_PASSWORD}` is now forbidden in every server), or a non-loopback target.

## Consequences

* The agent boundary gains zero third-party code: the server is tested here (unit tests with a
  fake connection; `tests/integration/test_postgres_mcp.py` proves against real Postgres that
  reads work and writes fail twice — at the transaction and at the role).
* Reads still see only what RLS lets the role see (issue #46's policies apply to non-superuser
  roles), so the dev DB MCP cannot bypass per-project isolation.
* If a maintained, reviewable third-party distribution ever becomes installable, this ADR is
  reopened and the choice is re-made with the same guard.

## Validation and Implementation Links

* Server and role SQL: `scripts/dev_postgres_mcp.py`, `scripts/dev_stack.py` (`readonly_role_sql`)
* Guard: `MCP-POSTGRES` in `scripts/check_agent_policy.py`
* Integration proof: `tests/integration/test_postgres_mcp.py`
