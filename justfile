# REX task runner. One entry point for people, agents and CI (ADR-0002).
# Tool versions live in .tool-versions; `just doctor` checks them.

set shell := ["bash", "-euo", "pipefail", "-c"]
set dotenv-load := false

compose_file := "infrastructure/compose/compose.yaml"

# List the recipes.
default:
    @just --list

# Check installed tools against .tool-versions.
doctor:
    python3 scripts/check_toolchain.py

# Install everything from the lockfiles, after checking the tools.
setup: doctor
    uv sync --locked
    pnpm install --frozen-lockfile

# Lint Python and TypeScript.
lint:
    uv run ruff check .
    pnpm -r --if-present run lint

# Type-check Python and TypeScript.
typecheck:
    uv run mypy scripts packages/shared-config/src
    pnpm -r --if-present run typecheck

# Run the test suites.
test:
    uv run pytest
    pnpm -r --if-present run test

# Regenerate the Python models and TypeScript types from the contract schemas.
contracts:
    uv run python scripts/gen_contracts.py

# Fail if the generated contract code is stale or was edited by hand.
contracts-check:
    uv run python scripts/gen_contracts.py --check

# Repository guards: docs, agent policy, licence policy, generated contracts and workflow policy.
guards:
    uv run python scripts/check_docs.py
    uv run python scripts/check_agent_policy.py
    uv run python scripts/license_policy.py check
    uv run python scripts/gen_contracts.py --check
    uv run python scripts/check_workflows.py

# Start the local dev stack (Docker Compose).
up:
    @test -f {{compose_file}} || { echo "No compose stack yet: it lands with #43." >&2; exit 1; }
    docker compose -f {{compose_file}} up -d --wait

# Stop the local dev stack.
down:
    @test -f {{compose_file}} || { echo "No compose stack yet: it lands with #43." >&2; exit 1; }
    docker compose -f {{compose_file}} down
