# Continuous integration

The baseline workflow is [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml) (issue #18). Later issues split the checks and add scanning jobs (#19 to #29) and repository settings (#32).

## What runs

| Job | When | What it does |
|---|---|---|
| `changes` | always | Reads which files changed (`scripts/ci_changes.py`) and publishes the areas as outputs |
| `guards` | always | `just guards`: docs, agent policy, licence policy, generated contracts, workflow policy |
| `checks` | Python or TypeScript changed, or anything global changed | `just lint`, `just typecheck`, `just test` |
| `ci-ok` | always | One required check for branch protection: fails if any job failed or was cancelled, passes if jobs were skipped |

Every job installs the pinned toolchain through the local action `.github/actions/setup` (uv, Node.js, pnpm and just from `.tool-versions`), and `just setup` fails if an installed version differs from its pin.

## Path filters

`scripts/ci_changes.py` maps changed paths to outputs: `python`, `typescript`, `infrastructure`, `docs`, and `areas` (a JSON list such as `["packages/contracts","services/api"]` naming each changed app, service, worker or package). Later jobs use these to skip work and to build a matrix per area.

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
