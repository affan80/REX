# Contributing to REX

REX handles hostile artifacts (malware, firmware, exploits) in a **public** repository. These rules keep that safe and keep the history reviewable. They apply to everyone: maintainers, outside contributors and AI agents.

The project's hard rules (untrusted input, deny-by-default, evidence over AI claims, no secrets, no cross-project leakage, and the rest) are in `CLAUDE.md` (added with #35) and win over anything here.

## 1. Branches

| Branch | Purpose | How it changes |
|---|---|---|
| `dev` | **Default branch.** All work integrates here. | Pull requests only. **Squash merge**. Linear history. |
| `main` | Release branch. Always a released state of `dev`. | Pull requests **from `dev` only**, using **rebase merge** to preserve linear history. |
| `<type>/<issue>-<slug>` | One branch per issue, e.g. `feat/21-secret-scanning`, `docs/39-contribution-rules` | Created from the latest `origin/dev`. Deleted after merge. |

- **Every pull request targets `dev`.** The only exception is a release PR from `dev` into `main`; use rebase merge so `main` stays linear.
- Never push directly to `dev` or `main`. Never force-push them.
- `<type>` is one of the commit types in §4.

```bash
git fetch origin
git switch -c feat/21-secret-scanning origin/dev
# ...work...
git push -u origin feat/21-secret-scanning
gh pr create --base dev --title "feat(ci): add secret scanning" --body-file pr-body.md  # body per §6
```

## 2. Working on an issue

Every change starts from a GitHub issue. Check its **Depends on** list and its *blocked by* links first. Don't start an issue while it is blocked; the [dependency map](https://github.com/affan80/REX/issues/111) shows the build order. Issues labelled `independent` can start any time.

1. **Plan before code.**
   - Re-read the issue and its acceptance criteria.
   - Check the **latest official documentation** for every tool, library or API the change touches: versions, flags, schemas, deprecations. Prefer official docs, release notes and changelogs over blog posts or memory.
   - Post the plan as a comment on the issue:
     - the files you'll touch;
     - the tests you'll add;
     - how each acceptance criterion will be met;
     - anything you will defer, with the reason.
2. **Wait for approval when the change is security-sensitive.** That covers authentication, authorization, crypto, sandboxing, network enforcement or exploit validation. The owner approves the plan before any code.
3. **Branch** from the latest `origin/dev` (§1).
4. **Test first** (§5).
5. **Open a pull request into `dev`** (§6).
6. **Close the issue** only when **every** acceptance criterion is met. Comment with a link to the PR and the evidence for each criterion. If part of the work moves to a later issue or phase, don't close it: comment what moved and why, and leave it open.

One issue, one branch, one pull request. If an issue turns out to be two concerns, split it into two issues.

## 3. Architecture decisions

The technology choices (identity provider, broker, sandbox, policy engine, permits, VPN role and the rest) are decided and recorded as accepted ADRs in `docs/adr/README.md`; the decision register tracks ratification state. Don't invent values that contradict an ADR.
- Write an ADR in `docs/adr/` with the options and trade-offs (`status: proposed`).
- Link it to its `adr` issue.
- Let the owner decide in that ADR's pull request: the status becomes `accepted` or `rejected` before it merges.
- Code that depends on a decision is merged only after its ADR is `accepted`.
- Later changes get a new ADR; the old one becomes `deprecated` or `superseded by ADR-NNNN`. The full process is in [`docs/adr/README.md`](docs/adr/README.md).

## 4. Commits and pull-request titles

Use [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/). Pull-request titles follow the same format, and the squash commit on `dev` must use the PR title as its subject. GitHub validates PR titles in CI.

```
<type>(<optional scope>): <imperative summary, lower case, no period>

<body: what and why>

Refs #<issue>
```

`<type>` is one of `feat`, `fix`, `docs`, `test`, `refactor`, `perf`, `build`, `ci`, `chore`, `revert`. Dependency updates use `chore(deps): …`.

The `commit-msg` hook (`just hooks`, [`scripts/check_commit_msg.py`](scripts/check_commit_msg.py)) checks every commit: a known type, an optional `(scope)` and `!`, one space after the colon, no full stop at the end, at most 100 characters, and a blank line before the body. Messages git writes itself (`Merge …`, `Revert "…"`) and `fixup!`/`squash!`/`amend!` commits are accepted.

- Keep commits small and about one thing.
- Reference the issue in the body (`Refs #21`). Use `Closes #21` only in the PR that completes every acceptance criterion.
- Never commit secrets, credentials, `.env` files, samples or binaries (§7).

## 5. Tests

REX is test-driven.
1. Write the failing test.
2. Run it and watch it fail for the reason you expect.
3. Write the minimum code to pass.
4. Refactor.

- **Every security-sensitive change ships with a regression test** that fails without the change.
- Tests exercise real behaviour. Run the checker, script or code against controlled inputs and assert outcomes and exit codes. Don't search source text, and don't assert on mocks.
- Configuration files are validated by the tools that read them (schema validators, `uv lock --check`, linters), not by text-matching tests. Prose such as docs and ADRs needs no tests.
- Fixtures that look like secrets or binaries are **generated at test time** in a temporary directory. They are never committed.
- Before asking for review, run the full suite, not just your new test:

  ```bash
  just lint
  just typecheck
  just test
  just guards
  ```

  New files must be staged (`git add`) before `just guards` sees them, because the docs checker checks what git tracks.

### Dev environment

Everyone, including AI agents and CI, uses the same tool versions. They are pinned in [`.tool-versions`](.tool-versions), the single source of truth: Python, Node.js, pnpm, uv and just. `.python-version`, `.node-version` and `package.json` repeat them for the tools that read those files, and a test keeps them in step. Change a version in all of them together.

1. Get the pinned **uv**, **Node.js**, **pnpm** and **just**. The one-line way, on any macOS or Linux machine (arm64 or x64) that has only Python 3.10 or newer, installs them into a per-user cache and runs the next step with them first on `PATH`:

   ```bash
   python3 scripts/bootstrap_tools.py run -- just setup
   ```

   `scripts/bootstrap_tools.py` needs no `sudo`, makes no system install and changes no shell profile. The cache is `~/.cache/rex-tools`, shared by every clone and git worktree (set `REX_TOOLS_DIR` to move it). Each download is checked against a SHA-256 pinned in the script before anything is unpacked, and a second run downloads nothing. Other sub-commands: `install` (just install), `env` (`eval "$(python3 scripts/bootstrap_tools.py env)"` puts the tools on `PATH` in your current shell), `where` (show where each tool is, without installing). Run `just tools` to install them when `just` is already available. If you prefer, any version manager that reads `.tool-versions` (such as [mise](https://mise.jdx.dev/) or asdf), the official installers or Homebrew will do, as long as the version is exact. Python needs no separate install: uv fetches the pinned interpreter. To change a pinned version, update `.tool-versions` and the checksums in the script together (a test fails if they disagree).
2. Run `just setup`. It runs `just doctor` first, which lists every tool that is missing or has the wrong version, then installs from the lockfiles (`uv sync --locked --all-packages`, `pnpm install --frozen-lockfile`). A stale lockfile fails the install; it is never rewritten silently.
3. Copy `.env.example` to `.env` if you need local values. `.env.example` lists variable **names only**, with empty values; real values go in `.env`, which is git-ignored. Never put a secret in `.env.example` (§7).

| Command | What it does |
|---|---|
| `just` | List the recipes |
| `just doctor` | Compare installed tools with `.tool-versions` |
| `just tools` | Install the pinned uv, just, Node.js and pnpm into `~/.cache/rex-tools` (checksum-verified, no system changes) |
| `just setup` | Check tools, then install from the lockfiles |
| `just lint` | `ruff check`, `ruff format --check` and the import boundaries (`scripts/workspace.py imports`) for Python, each package's `lint` script for TypeScript (`just lint-py`, `just lint-ts` run one language; `just format` fixes Python formatting) |
| `just typecheck` | `mypy` for Python (`scripts/` and every Python member's `src/`, from the layout), each package's `typecheck` script for TypeScript |
| `just test` | `pytest` with a coverage report for Python, each package's `test` script for TypeScript (`just test-py`, `just test-ts`; add `REX_STACK_TESTS=1` to include the tests that start the real dev stack) |
| `just secrets` / `just hooks` | Scan the git history for secrets with the pinned gitleaks / install the git hooks (see "Git hooks" below). See [`docs/security/secret-scanning.md`](docs/security/secret-scanning.md) |
| `just hooks-run` | Run every pre-commit hook on every file, as a whole-repository check |
| `just audit` | Check the locked Python and JavaScript dependencies for known vulnerabilities (osv-scanner; needs network). See [`docs/security/dependency-scanning.md`](docs/security/dependency-scanning.md) |
| `just lockfiles` | Regenerate `uv.lock` and `pnpm-lock.yaml` from `origin/dev` with the pinned tools (`scripts/regen_lockfiles.py`) and stage them. **Never resolve a lockfile conflict by hand**: take no side, run this, then commit |
| `just adr-index` | Regenerate the ADR index table in `docs/adr/README.md` from the ADR files (`scripts/update_adr_index.py`). The table is generated, never hand-edited; after a git conflict in it, re-run this and commit |
| `just guards` | Tracked-file guard, workspace member list, migration layout and lint, docs, agent-policy, licence-policy and generated-contracts checkers |
| `just workspace` | Regenerate the uv workspace member list in `pyproject.toml` from the layout, then `uv.lock` (see "Adding a package, service or worker") |
| `just contracts` / `just contracts-check` | Regenerate / check the Python and TypeScript code generated from `packages/contracts/schemas` |
| `just dev-env` | Create or complete `.env` with random local credentials for the dev stack (never printed, never committed) |
| `just migrate` / `just db-reset` | Apply the database migrations to the local dev stack (`just migrate status`, `just migrate down --context api --to 0`) / roll every context back to nothing and apply again (refuses any host but this machine). See [`database/README.md`](database/README.md) |
| `just up` / `just down` / `just reset` | Start the local dev stack (database, cache, object storage and telemetry collector) and wait until healthy / stop it, keeping data / stop it and delete the data. See [`infrastructure/compose`](infrastructure/compose/README.md) |

### Git hooks

Run `just hooks` once per clone. It installs three git hooks from [`.pre-commit-config.yaml`](.pre-commit-config.yaml) ([pre-commit](https://pre-commit.com/), pinned in `pyproject.toml`). They run the same commands as CI with the same pinned tools (`scripts/bootstrap_tools.py`), so a failure appears on your machine before you push:

| Git hook | Checks | Same as CI |
|---|---|---|
| `pre-commit` | gitleaks on the staged changes, the tracked-file guard, and, for the files you changed: `ruff check`, `ruff format --check` and the import boundaries (Python), each package's oxlint `lint` script (TypeScript) | Secret scanning, Repository guards, Python and TypeScript quality gates (lint part) |
| `commit-msg` | Conventional Commits subject (§4) | Pull-request title rule |
| `pre-push` | `just guards` | Repository guards |

- Fix Python formatting with `just format`. The hooks only check; they never rewrite your files.
- Type-checks and tests take longer, so they are not hooks. Run `just typecheck test` before you open a pull request; CI runs them anyway.
- `just hooks-run` runs the `pre-commit` hooks on every file.
- Do not skip hooks with `--no-verify`. CI runs the same checks and fails the pull request.

### Adding a package, service or worker

The layout is the configuration (#134). A folder in `apps/`, `packages/`, `services/` or `workers/` becomes a member when it gets a manifest: `pyproject.toml` (Python, code in `src/<module>/`, tests in `tests/`) or `package.json` (TypeScript). Then run `just workspace`. Nothing else is edited by hand; `scripts/workspace.py` derives the rest from the folders:

- the uv workspace member list, one generated line in `pyproject.toml` (uv rejects a `services/*` glob while a placeholder folder has no `pyproject.toml`, so the line is generated; `just guards` fails if it is stale);
- the `mypy` targets, and the import boundaries checked by `just lint`: generated packages import no other workspace module, services and workers never import each other, and shared packages never import a service or worker (direct imports are read with the standard library's `ast`; a dynamic `importlib` import is not seen);
- the CI path filters (`scripts/ci_changes.py` reads the manifests: a change to a Python-only package does not run the TypeScript jobs);
- the pytest and coverage paths (every member's `tests/` and code; two members may both have `tests/test_x.py`);
- Dependabot (`/apps/*` and `/packages/*` cover every `package.json` one folder level down).

### Delivery guards

Agents and people make the same mistakes, so the process stops the likely and costly ones instead of trusting care (#135). Every guard has failing-first tests in `tests/repo/`.

| Guard | Stops | Runs in | When it fails |
|---|---|---|---|
| Repository files (`scripts/check_repo_files.py`) | A private key or certificate (by name such as `*.pem`, `*.key`, `*.p12`, `*.pfx`, or a PEM header inside), a binary (by magic bytes: executables, archives, disk images, PDF, OLE), a file over 512 KB (only the root `uv.lock` and `pnpm-lock.yaml` are exempt), a symlink, an executable bit outside `scripts/` and `.claude/hooks/` | `just guards`, pre-commit hook, `Repository guards` job | Remove the file. Build key- or binary-like test fixtures at test time in a temp directory. The only exception is a line in `.github/repo-files-allowlist.txt` (`FILE-CODE exact/path -- reason`, no globs; a stale line fails), reviewed by the owner |
| ADR index (`scripts/check_docs.py`) | A hand-edited or stale index table in `docs/adr/README.md` | `just guards`, `Repository guards` job | Run `just adr-index` and commit. After a conflict in the table, take either side and run it |
| Lockfiles | Hand-resolved lockfile conflicts | `just lockfiles` (a helper, not a check) | Take no side, run `just lockfiles`, commit |
| Agent configuration (`scripts/check_pr_policy.py`) | A change to `.claude/`, `.mcp.json`, `CLAUDE.md`, `.github/workflows/`, `.github/actions/`, `.github/repo-files-allowlist.txt`, or the scripts that decide CI (`check_pr_policy.py`, `ci_changes.py`, `ci_passed.py`) without the owner's approval | `Pull request policy` job | Link the issue (`Refs #N`) and, in the body, a comment on that issue (`https://github.com/<owner>/REX/issues/N#issuecomment-ID`) that GitHub reports as written by the repository owner. The script asks the GitHub API, so a pasted URL or someone else's comment fails. Dependabot's own workflow-pin updates are exempt. The change is flagged on the job's run page (summary and annotation): which files, and whether the approval was verified |
| Security tests (`scripts/check_pr_policy.py`) | A `security`-labelled pull request with no security test, or a security test newly skipped for good | `Pull request policy` job | Add or change a `tests/security/test_*.py` file that fails without the change. Remove the unconditional skip (`@pytest.mark.skip`, `skipif(True)`, a top-level `pytest.skip()`); a skip that depends on a real condition is fine |
| Secrets, dependencies, workflow policy | See [`docs/security/secret-scanning.md`](docs/security/secret-scanning.md), [`docs/security/dependency-scanning.md`](docs/security/dependency-scanning.md) and `scripts/check_workflows.py` | Their own CI jobs and `just guards` | As the tool says |

**`CI passed`** is the one required check: the `dev` ruleset requires it, reported by GitHub Actions, with no bypass. `scripts/ci_passed.py` decides it from the result of every other job:
- a failed or cancelled job fails it;
- a guard job (change detection, repository guards, pull request policy, secret scanning, dependency vulnerabilities) that was skipped fails it, because a skipped guard is a failure, never a pass;
- dependency review may be skipped only outside pull requests;
- the Python and TypeScript gates may be skipped only when change detection says their area did not change;
- a new job must succeed until `ci_passed.py` lists it.

Editing a pull request's body or labels re-runs CI.

These guards run from the pull request's own checkout, so they are guard rails, not a boundary. A pull request can rewrite a guard, but the rewrite is itself an agent-configuration change that needs the owner's comment. The boundary is the owner reviewing changes to protected files before merging.

Add dev dependencies to the `dev` group in `pyproject.toml` or to a package's `package.json`, pin them exactly, and commit the updated lockfile. Every new dependency needs a licence check (§8).

## 6. Pull requests

A pull request:
- targets **`dev`**;
- covers **one issue** and **one concern**;
- has a Conventional Commit title (§4);
- has a body with:
  - **Issue:** `Refs #N` (or `Closes #N` if it completes the issue);
  - **Plan:** a link to the plan comment on the issue;
  - **Acceptance criteria → evidence:** each criterion with the test, CI run or settings read-back that proves it;
  - **Tests run:** commands and results;
  - **Docs/ADRs updated:** yes or no, and which;
  - **Security-sensitive?** If yes, the link to the owner's approval;
  - **Risks and follow-ups.**

**Merging**
- All required checks are green. The `dev` ruleset requires `CI passed` (see "Delivery guards" in §5), so a pull request with a failing guard cannot merge.
- A reviewer who didn't write the change has read the diff. For AI-written changes, that's a fresh review pass plus the owner's oversight.
- Merge into `dev` with **Squash and merge**. Delete the branch afterwards.
- Release: open a PR from `dev` into `main` and merge it with a **merge commit**. Only the owner merges releases.

Docs and ADRs are updated **in the same pull request** as the code they describe.

## 7. Samples, binaries and secrets

The repository is public. Anything committed can be copied before it is deleted.
- **Never commit samples or binaries.** That includes executables, archives, disk images, PCAPs from real targets, or anything that came from an untrusted source. Real samples live **outside the repository** in `~/.rex-samples/`, stored as password-protected archives (password `infected`, the industry convention).
- **Never run or unpack an unknown sample on your own machine.** Analysis runs only inside the REX sandboxes. Keep `~/.rex-samples/` out of cloud sync and backups.
- **No secrets anywhere:** not in code, tests, docs, issues, commit messages or logs. Local secrets go in `.env` / `.env.local`, which must never be committed (the repository `.gitignore` that ignores them lands with #37; until then, check `git status` before every commit). `.env.example` holds names only.
- **No Git LFS.** LFS objects are public too and hard to purge.
- Secret scanning runs in three places: GitHub push protection, gitleaks in CI, and a pre-commit hook (`just hooks`). See [`docs/security/secret-scanning.md`](docs/security/secret-scanning.md).
- If you commit a secret by mistake, **rotate it first**, then tell the owner privately (see §10). Removing it from history isn't enough.

## 8. Dependencies and licences

REX is [Apache-2.0](LICENSE). Every new dependency needs a licence check before it is added. The full policy, including the exception process, is [`docs/security/dependency-licenses.md`](docs/security/dependency-licenses.md); its machine-readable source is `.github/dependency-review-config.yml`.
- **Allowed:** MIT, BSD-2-Clause, BSD-3-Clause, Apache-2.0, ISC, PSF-2.0, 0BSD, CC0-1.0, Unlicense, Zlib, MPL-2.0.
- **Not allowed** without a documented exception: GPL, AGPL, LGPL (as linked dependencies), SSPL, BUSL, or no/unknown licence.

Pin versions through the lockfiles (`uv.lock`, `pnpm-lock.yaml`) and commit them. Prefer the latest stable release, checked against its official release notes.

## 9. AI agents in this repository

AI coding agents follow the same rules as people, plus these:
- `CLAUDE.md` holds the project rules. Repository settings in `.claude/` (permissions, sandbox, hooks; added with #35) enforce the safety-critical ones. Agents must not weaken them; only humans edit `.claude/`.
- Agents post their plan on the issue before coding, and report at the end what changed, which tests ran with their results, and any open risks.
- `ponytail` (v5.3.3) is adopted for the repository from its official source `DietrichGebert/ponytail` (`.claude/settings.json`), with its **webhook URL left empty** so task data never leaves your machine. `CLAUDE.md` and these rules override any plugin's defaults. Any other plugin is not configured; adopting one needs an owner-approved review (the approved list lives in `scripts/check_agent_policy.py`).

## 10. Reporting security problems

Don't open a public issue for a vulnerability. Use GitHub's **private vulnerability reporting** (Security tab → *Report a vulnerability*) when it is enabled. Do not disclose vulnerability details in a public issue. If private reporting is unavailable, contact the repository owner privately to arrange a secure channel; do not send exploit details over a public channel.
