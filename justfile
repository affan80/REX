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

# Install the pinned uv, just, Node.js and pnpm into ~/.cache/rex-tools (checksum-verified, no system changes).
tools:
    python3 scripts/bootstrap_tools.py install

# Install everything from the lockfiles, after checking the tools.
setup: doctor
    uv sync --locked --all-packages
    pnpm install --frozen-lockfile

# Rewrite Python files to the project's formatting.
format:
    uv run ruff format .

# Lint Python (ruff check and format check) and TypeScript.
lint: lint-py lint-ts lint-go

# Lint Go code: gofmt check, go vet (ADR-0006 condition 4).
lint-go:
    #!/usr/bin/env bash
    set -euo pipefail
    cd packages/cli
    unformatted=$(gofmt -l .)
    if [ -n "$unformatted" ]; then
      echo "gofmt needs to run on: $unformatted"
      gofmt -d .
      exit 1
    fi
    go vet ./...

lint-py:
    uv run ruff check .
    uv run ruff format --check .
    uv run python scripts/workspace.py imports

lint-ts:
    pnpm -r --if-present run lint

# Type-check Python and TypeScript.
typecheck: typecheck-py typecheck-ts

typecheck-py:
    uv run mypy $(uv run python scripts/workspace.py mypy-targets)

typecheck-ts:
    pnpm -r --if-present run typecheck

# Build the TypeScript packages that have a build script (the web app's `next build`, #91).
build-ts:
    pnpm -r --if-present run build

# Run the test suites. Python runs on every CPU core (pytest-xdist; one test file per worker, so a file's
# fixtures are shared) with a coverage report (terminal and coverage.xml).
# REX_STACK_TESTS=1 also runs the tests that start the real dev stack (they pull images and bind local ports).
# The nightly-only performance suites carry the registered `perf` marker and are DEselected here, not skipped:
# a collected-but-skipped test would fail the run in CI (REX_FAIL_ON_SKIP, conftest.py). The nightly workflow
# (.github/workflows/performance.yml) runs the marked paths for real with REX_PERF_TESTS=1.
test: test-py test-ts test-go

# Run Go tests (ADR-0006 condition 4).
test-go:
    cd packages/cli && go test ./...

test-py:
    uv run pytest -rs -m 'not perf' -n auto --dist loadfile --cov --cov-report=term --cov-report=xml:coverage.xml

test-ts:
    pnpm -r --if-present run test

# Regenerate the uv workspace member list in pyproject.toml from the layout (after adding or removing a member).
workspace:
    uv run python scripts/workspace.py sync
    uv lock

# Regenerate the Python models and TypeScript types from the contract schemas.
contracts:
    uv run python scripts/gen_contracts.py

# Fail if the generated contract code is stale or was edited by hand.
contracts-check:
    uv run python scripts/gen_contracts.py --check

# Scan the git history for secrets with the pinned gitleaks (installs it, checksum-verified, on first use).
secrets:
    python3 scripts/gitleaks.py scan

# Check the locked Python and JavaScript dependencies for known vulnerabilities (needs network).
audit:
    python3 scripts/osv_scanner.py scan

# Generate a CycloneDX SBOM for the repository's packages (issue #24). Installs Syft if needed, then scans.
sbom:
    python3 scripts/syft.py install
    python3 scripts/syft.py scan
    python3 scripts/package_sboms.py scan

# Run Semgrep with REX custom hard-rule rules (issue #25). Installs semgrep via uvx on first use.
# Semgrep CE is LGPL-2.1, covered by the dev-tool exception (docs/security/dependency-licenses.md).
# Output is SARIF in build/semgrep/results.sarif; CI uploads it to GitHub code scanning.
# semgrep 1.188.0 crashes on Python 3.15; 1.67.0 runs cleanly. --python 3.12 avoids the crash.
sast:
    mkdir -p build/semgrep
    uvx --from semgrep==1.67.0 --python 3.12 semgrep --config .semgrep/rules/ \
        --sarif --output build/semgrep/results.sarif \
        --exclude tests/security/semgrep/fixtures -j 1

# Lint Dockerfiles with hadolint (issue #27). Installs hadolint if needed, then lints.
container-lint:
    python3 scripts/hadolint.py install
    python3 scripts/hadolint.py scan

# Scan a built container image with Trivy (issue #27). Installs Trivy if needed, then scans.
# Usage: just container-scan <image-ref>
container-scan image:
    python3 scripts/trivy.py install
    mkdir -p build/trivy
    python3 scripts/trivy.py scan --image {{image}} --sarif build/trivy/results.sarif

# Install the git hooks: pre-commit (secrets, tracked files, ruff, import boundaries, oxlint), commit-msg (Conventional Commits) and pre-push (just guards).
hooks:
    uv run pre-commit install

# Run every pre-commit hook on every file.
hooks-run:
    uv run pre-commit run --all-files

# Regenerate uv.lock and pnpm-lock.yaml from origin/dev with the pinned tools (the only way to fix a lockfile conflict).
lockfiles:
    python3 scripts/regen_lockfiles.py

# Regenerate the ADR index table in docs/adr/README.md from the ADR files (never edit the table by hand).
adr-index:
    python3 scripts/update_adr_index.py

# Repository guards: tracked-file guard (keys, binaries, size, symlinks, executable bits), workspace members generated from the layout, migration layout and lint (squawk), docs, agent policy, licence policy, generated contracts, the OpenAPI document and its breaking-change policy, the generated TypeScript SDK, workflow and Dependabot policy, and dependency licences.
guards:
    python3 scripts/check_repo_files.py
    uv run python scripts/workspace.py check
    uv run python scripts/check_migrations.py
    uv run python scripts/check_docs.py
    uv run python scripts/check_agent_policy.py
    uv run python scripts/license_policy.py check
    uv run python scripts/gen_contracts.py --check
    uv run python scripts/gen_openapi.py --check
    uv run python scripts/check_api_breaking.py
    python3 scripts/gen_ts_sdk.py --check
    uv run python scripts/gen_go_client.py --check
    uv run python scripts/check_workflows.py
    uv run python scripts/check_dependabot.py
    uv run python scripts/check_licenses.py

# Regenerate docs/api/openapi.json from the reference service (after changing a route or model). Raise API_VERSION in
# services/api/src/rex_api/app.py when the contract changes: minor if additive, major if breaking.
openapi:
    uv run python scripts/gen_openapi.py

# Regenerate the TypeScript SDK's types and methods from docs/api/openapi.json (after `just openapi`).
sdk:
    python3 scripts/gen_ts_sdk.py

# Regenerate the Go CLI's API client from docs/api/openapi.json (after `just openapi`).
# The CLI's every request is generated from the contract, so CLI-API drift is a stale-file
# diff, not a 404 discovered by a user (issue #269).
gen-go-client:
    uv run python scripts/gen_go_client.py

# Create or complete .env with random local credentials for the dev stack (never printed, never committed).
dev-env:
    python3 scripts/dev_stack.py env

# Start the local dev stack (database, cache, object storage and telemetry collector) and wait until healthy.
up:
    python3 scripts/dev_stack.py up

# Create a service, worker or package from the reference template: `just new service scheduler`.
# Writes the folder, regenerates the workspace member line and uv.lock. See docs/architecture/service-conventions.md.
new kind name:
    uv run python scripts/new_service.py {{kind}} {{name}}

# Apply the database migrations to the local dev stack (reads .env). Other commands: `just migrate status`,
# `just migrate down --context api --to 0`, `just migrate check`. See database/README.md.
migrate *args="up":
    uv run --env-file .env rex-migrate {{args}}

# Roll every migration context back to nothing, then apply everything again (this machine's database only).
db-reset:
    uv run --env-file .env rex-migrate reset

# Stop the local dev stack. Data is kept.
down:
    python3 scripts/dev_stack.py down

# Stop the local dev stack and delete its data.
reset:
    python3 scripts/dev_stack.py down --volumes
