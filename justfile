# REX task runner. One entry point for people, agents and CI (ADR-0002).
# Tool versions live in .tool-versions; `just doctor` checks them.

set shell := ["bash", "-euo", "pipefail", "-c"]
set dotenv-load := false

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

# Create or complete .env with random local credentials for the dev stack (never printed, never committed).
dev-env:
    python3 scripts/dev_stack.py env

# Start the local dev stack (Postgres + pgvector, Valkey, S3-compatible storage, OpenTelemetry collector) and wait until healthy.
up:
    python3 scripts/dev_stack.py up

# Stop the local dev stack. Data is kept.
down:
    python3 scripts/dev_stack.py down

# Stop the local dev stack and delete its data.
reset:
    python3 scripts/dev_stack.py down --volumes
