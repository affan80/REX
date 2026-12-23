# Continuous integration

The baseline workflow is [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml) (issue #18). Later issues split the checks and add scanning jobs (#19 to #29) and repository settings (#32).

## SAST (CodeQL + Semgrep)

Static analysis runs in a separate workflow, [`.github/workflows/sast.yml`](../../.github/workflows/sast.yml) (issue #25). It is split out from `ci.yml` so it does not block the `CI passed` gate: SAST is a scanning and reporting concern, not a quality gate. Findings appear as code-scanning alerts in the repository Security tab for the owner to triage.

| Job | What it does |
|---|---|
| `codeql` | GitHub CodeQL analysis of Python and JS/TS with the `security-extended` query suite. Scans `services/`, `packages/`, `workers/` and `apps/` (config in `.github/codeql/codeql-config.yml`); skips tests, generated code and vendor directories. SARIF uploaded to code scanning. |
| `semgrep` | Semgrep CE with three custom rules under `.semgrep/rules/` that enforce REX hard rules: no subprocess/archive/pickle/XML parsing in `services/api` (rule 2), no custom crypto primitives (rule 11), no secret-named variables in log calls (rule 9). SARIF uploaded to code scanning. |

Each custom Semgrep rule has a positive and a negative fixture under `tests/security/semgrep/fixtures/`, verified by `tests/security/test_semgrep_rules.py`. Run locally with `just sast` (installs semgrep via `uvx` on first use). Semgrep CE is LGPL-2.1, covered by the [dev-tool exception](../security/dependency-licenses.md#dev-tool-category) in the licence policy.

## Containers (build, lint, scan, sign)

Container images are built, linted, scanned, and signed in a separate workflow, [`.github/workflows/containers.yml`](../../.github/workflows/containers.yml) (issue #27). It is split out from `ci.yml` so it does not block the `CI passed` gate: container build is a supply-chain and security concern, not a quality gate. Findings appear as SARIF alerts (Trivy) in the Security tab and signed images in GitHub Container Registry.

| Job | What it does |
|---|---|
| `lint` | hadolint (GPLv3, dev-tool exception) over every Dockerfile. Run locally with `just container-lint`. |
| `build-scan-sign` | Build the API image with Docker Buildx (provenance + SBOM attached), scan it with Trivy (Apache-2.0) for HIGH/CRITICAL vulnerabilities — the pushed GHCR tag on push events, the locally loaded image on pull requests — upload SARIF to code scanning, and sign with cosign keyless (Sigstore) on push to dev/main. Worker images contain no control-plane credentials (criterion 5): asserted by `tests/security/test_container_security.py` at the Dockerfile level. |

`tests/security/test_container_security.py` is the regression test (required for the `security` label): it checks every Dockerfile for pinned digests (DF-PIN), non-root USER (DF-NONROOT), minimal base images (DF-MINIMAL), and no custom crypto (DF-CRYPTO). Run locally with `just test-py`.

cosign keyless signing uses GitHub's OIDC identity — no stored keys (hard rule 11). The `id-token: write` permission is a reviewed exception in `scripts/check_workflows.py`, alongside `security-events: write` (#25) and `packages: write` (GHCR push).

## Protected releases (issue #31)

[.github/workflows/release.yml](../../.github/workflows/release.yml) creates stable releases from protected SemVer tags only. It rejects branch dispatches, non-stable tags, unprotected tags, tags whose commit is not reachable from `main`, and versions older than an existing stable tag. Release notes are generated from the Conventional Commit subjects between the previous stable tag and the new tag by [`scripts/release.py`](../../scripts/release.py).

### Release prerequisites

The first job runs `python3 scripts/release.py preflight` and fails before any publishing if a release artifact is not ready. All of these must exist and be version-aligned:

- `packages/typescript-sdk/package.json`: public package (`private: false`), `@rex/typescript-sdk`, a build script, API-major-aligned SemVer, and repository metadata pointing to this repository.
- `packages/python-sdk/pyproject.toml`: project name `rex-python-sdk` and API-major-aligned SemVer.
- `packages/cli/go.mod`, `packages/cli/cmd/rex/main.go`, and `packages/cli/version.txt`: static Go CLI entry point and API-major-aligned SemVer.

All three packages shipped (#87, #88, #89) and the preflight accepts the repository today; `tests/repo/test_release.py::test_release_preflight_passes_on_this_repository` fails when a prerequisite regresses. Until the owner setup below is done there is no protected `v*` tag, so nothing can publish. Do not remove or weaken the preflight to get a green tag run. The Go CLI is released as platform binaries, not as an npm package.

### Owner setup required once

1. Create an active GitHub tag ruleset targeting tags matching `v*`. Restrict tag updates and deletion; limit tag creation to the release owner. GitHub must report `github.ref_protected == true` for matching tags.
2. On npm, configure a trusted publisher for package `@rex/typescript-sdk`, repository `affan80/REX`, workflow filename `release.yml`. Use GitHub Actions OIDC; do not add an npm write token.
3. On PyPI, configure a trusted publisher for `rex-python-sdk`, owner `affan80`, repository `REX`, workflow filename `release.yml`. Use OIDC; do not add a PyPI token.
4. Make a stable tag only after the corresponding release commit is on `main`. Manual dispatch is supported for diagnosis, but it still has to point at a protected stable tag and pass every validation.

### What the workflow publishes

- TypeScript SDK tarball to npm with npm provenance.
- Python SDK distributions to PyPI through the PyPA trusted-publishing action.
- Static Go CLI binaries for Linux (amd64/arm64), macOS (amd64/arm64) and Windows (amd64).
- The API container to GHCR under the release tag; it is scanned and signed by immutable digest with keyless cosign.
- Repository, per-package and image CycloneDX SBOMs, SHA-256 checksums, Sigstore signature bundles, and generated release notes as GitHub Release assets.

The build and signing jobs use short-lived GitHub OIDC identities, not stored signing keys. The only job with `contents: write` is the final GitHub Release job; GHCR and registry publishing permissions are isolated to their respective jobs. Every third-party action is pinned to a full commit SHA.

### Verification

For a downloaded blob and its adjacent `.sigstore.json` bundle, verify the keyless signature against the release workflow identity (replace the version and asset names). Download all release assets into the same directory before checking the flat checksum manifest:

```bash
cosign verify-blob rex-linux-amd64 \
  --bundle rex-linux-amd64.sigstore.json \
  --certificate-identity "https://github.com/affan80/REX/.github/workflows/release.yml@refs/tags/v1.0.0" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com"

sha256sum -c SHA256SUMS
```

Verify the container image by digest, not by its mutable tag:

```bash
IMAGE="$(cat rex-api-image-digest.txt)"
cosign verify "$IMAGE" \
  --certificate-identity-regexp "https://github.com/affan80/REX/.github/workflows/release.yml@refs/tags/v.*" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com"
```

**Registry limitation:** npm, PyPI and GHCR do not provide one atomic transaction. The image is pushed and signed before the npm/PyPI jobs run so the exact image digest and SBOM can be attached to the release. If a later SDK publish fails, the GHCR image may already exist; if one SDK registry succeeds and the other fails, that package may already exist too. The GitHub Release is withheld, but successful publications cannot be rolled back safely. Treat this version as partially published, reconcile all three registries and their signatures before retrying, and never overwrite or silently reuse an already-published version.

## What runs

| Job | When | What it does |
|---|---|---|
| `changes` | always | Reads which files changed (`scripts/ci_changes.py`) and publishes the areas as outputs |
| `guards` | always | `just guards`: docs, agent policy, licence policy, generated contracts, workflow and Dependabot policy, dependency licences |
| `secrets` | always | [Secret scanning](../security/secret-scanning.md): gitleaks over the commits of the pull request, or the whole history on a push |
| `dependencies` | always | Known vulnerabilities in the locked Python and JavaScript dependencies (osv-scanner, [dependency scanning](../security/dependency-scanning.md)) |
| `dependency-review` | pull requests | The dependencies the pull request adds or changes, against the vulnerability and licence policy |
| `python` | Python changed, or anything global changed | Python quality gate (#19): `just lint-py` (ruff check and `ruff format --check`), `just typecheck-py` (mypy), `just test-py` (pytest with a coverage report, kept as the `python-coverage` artifact). When the change can touch the database, cache or object store (`stack=true`), the tests that start the real dev stack run too |
| `typescript` | TypeScript changed, or anything global changed | `just lint-ts`, `just typecheck-ts`, `just test-ts` (extended by #20) |
| `integration` | stack changed (services, workers, packages, database, compose, integration tests) | Integration + security tests on the Compose stack (#29): runs `tests/integration/` and `tests/security/` with `REX_STACK_TESTS=1`. Separate from the Python quality gate so integration failures are distinguishable. Includes hostile-input fixture tests (zip bomb, path traversal, symlink escape, polyglots — all synthetic), cross-project isolation tests (rule 10), and deny-by-default authz tests (rule 3). |
| `ci-ok` | always | One required check for branch protection: fails if any job failed or was cancelled, passes if jobs were skipped |

### Import boundaries (issue #26)

`scripts/workspace.py imports` (run in `just lint-py`, part of the `python` quality gate) checks that no member imports another member's private code across a boundary. The same `boundary()` rules apply to both Python and TypeScript:

- services and workers do not import each other
- shared packages do not import services or workers
- generated packages (`packages/contracts`) import no other workspace module

Python imports are read with `ast`; TypeScript imports (`import ... from "..."`, `import "..."`, `require("...")`) are read with a regex that extracts the package specifier, strips subpaths (`@rex/scheduler/jobs` → `@rex/scheduler`), and ignores relative paths (`./`, `../`). Each rule has a positive and a negative fixture in `tests/repo/test_workspace.py`; a forbidden import fails the `python` quality gate.

### Tests that need services

Tests that need Postgres with pgvector, Valkey or S3 storage start their own throwaway stack from `infrastructure/compose` (see `tests/integration/test_compose_stack.py`): a unique project name, free local ports and freshly generated credentials, torn down afterwards. They run only when `REX_STACK_TESTS=1`. CI sets that when `scripts/ci_changes.py` reports `stack=true`: a change under `services/`, `workers/`, `database/`, `infrastructure/compose/`, `tests/integration/`, or anything that affects everything. Run them locally with `REX_STACK_TESTS=1 just test-py` (Docker required).

### Coverage

`just test-py` prints a coverage report and writes `coverage.xml`. Coverage covers `scripts/`, `.claude/hooks/` and the packages' source, including scripts the tests run as subprocesses; generated contract code is left out. No minimum is enforced yet: set one (`fail_under` in `pyproject.toml`) once the code base is large enough for a number to mean something.

Every job installs the pinned toolchain through the local action `.github/actions/setup` (uv, Node.js, pnpm and just from `.tool-versions`), and `just setup` fails if an installed version differs from its pin.

## Path filters

`scripts/ci_changes.py` maps changed paths to outputs: `python`, `typescript`, `infrastructure`, `docs`, `stack`, and `areas` (a JSON list such as `["packages/contracts","services/api"]` naming each changed app, service, worker or package). Later jobs use these to skip work and to build a matrix per area.

A change to anything that can affect everything (root config, lockfiles, `.tool-versions`, `justfile`, `.github/`, `.claude/`, `scripts/`, `tests/repo/`) sets `all=true`. So does anything the script cannot read: an unknown path, a missing base commit, a manual or scheduled run. A wasted check costs minutes; a skipped check can cost a vulnerability.

## Rules the workflows follow

`scripts/check_workflows.py` enforces these on every workflow and local action (`just guards` and CI run it):

- `permissions: {}` at the top; each job lists its own read-only permissions.
- Every `uses:` is pinned to a full commit SHA, with the version in a comment. Local `./` actions are exempt, and Docker images must be pinned by digest. Update pins with a reviewed pull request (Dependabot comes with #22).
- Concurrency groups cancel superseded runs (for pull requests; runs on `dev` and `main` are never cancelled).
- Only the `pull_request` trigger is used. **`pull_request_target` and `workflow_run` are forbidden**: they run with secrets or write access next to untrusted pull request code. Pull requests from forks therefore run without secrets and with a read-only token, and no workflow references a secret other than the default `GITHUB_TOKEN`.
- `actions/checkout` sets `persist-credentials: false`.
- Untrusted values (`github.event.*`, branch names, titles) never appear inside a `run:` script. Pass them through `env:` and read shell variables.
- Every job has `timeout-minutes`.

[actionlint](https://github.com/rhysd/actionlint) (1.7.12 at the time of writing) is a good second opinion on workflow syntax: `uv tool run --from actionlint-py actionlint`. It is not part of the guards yet.

## Adding a workflow or action

1. Pin every action to the commit SHA of a release tag, with the tag in a comment: `uses: owner/repo@<sha> # vX.Y.Z`. Read the action's inputs from its `action.yml` at that tag.
2. Start from `permissions: {}` and give each job the least it needs.
3. Run `just guards` before pushing.
