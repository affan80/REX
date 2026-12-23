# Dependency scanning

Hard rule 14: a supply chain you cannot see is a supply chain you cannot trust. Four things watch REX's dependencies. Licences are covered separately in the [licence policy](dependency-licenses.md).

| What | Where | When | Fails the build when |
|---|---|---|---|
| **Known vulnerabilities in locked dependencies** | `dependencies` job, `python3 scripts/osv_scanner.py scan` ([osv-scanner](https://github.com/google/osv-scanner) 2.7.1, Apache-2.0) | every pull request and push, and every Monday (`dependency-audit.yml`) | **any** known vulnerability is in a locked dependency (`uv.lock`, `pnpm-lock.yaml`) |
| **What a pull request changes** | `dependency-review` job ([`actions/dependency-review-action`](https://github.com/actions/dependency-review-action) 5.0.1) | pull requests | a dependency the PR adds or updates has a vulnerability of severity **high** or above, or a licence outside the allowlist (`.github/dependency-review-config.yml`) |
| **Version updates** | Dependabot, `.github/dependabot.yml` | weekly | never fails: it opens pull requests (`chore(deps): ...`) for uv, npm, Docker Compose images and GitHub Actions |
| **Security updates** | Dependabot security updates (a repository setting) | as advisories appear | never fails: it opens a pull request that fixes a vulnerable dependency |

## Failure threshold

- **osv-scanner: any known vulnerability, any severity.** A lockfile pins an exact version, so a fix is usually one update away, and an advisory's severity score says little about whether *our* use is affected. The scan fails on every finding rather than trying to guess.
- **Dependency review: high severity and above** (`fail-on-severity: high`), because it looks at what one pull request introduces; it is the gate for new dependencies, osv-scanner is the gate for everything already locked.
- **Accepting a finding** is an explicit, reviewed act: add an `[[IgnoredVulns]]` entry to `osv-scanner.toml` with the advisory `id`, an `ignoreUntil` date **at most six months ahead**, and the `reason` (and the issue that tracks the real fix). An expired entry stops hiding the finding and the scan fails again. `tests/security/test_dependency_scanning.py` checks all of this.
- The scan needs network access to the OSV database; if it cannot be reached the job fails (it never passes silently).

## Why updates wait three days

Every Dependabot entry has a three-day cooldown, in line with pnpm's `minimumReleaseAge`: a freshly published release is not proposed until it has had time to be noticed and, if it is malicious, pulled. Security updates are not delayed.

## Keeping Dependabot honest

`scripts/check_dependabot.py` (part of `just guards`) works out what the repository contains (lockfiles, `package.json` files, compose files, workflows and local actions) and fails if Dependabot is not configured for any of it, if a configured directory does not exist, or if an entry has no schedule, no cooldown or a commit prefix that is not a Conventional Commits type. The configuration is also validated against GitHub's published schema (`tests/repo/data/`). Adding a package, a compose file or a local action means adding its directory to `dependabot.yml`.

## Supply chain of the scanner itself

`scripts/osv_scanner.py install` downloads the pinned release and checks its SHA-256 against the value recorded in the script (from the release's published `SHA256SUMS`) before writing anything. A wrong checksum leaves nothing behind (`tests/repo/test_osv_scanner_installer.py`).

## Repository settings

Dependabot alerts and security updates are switched on in the repository settings (Settings, Advanced Security, Dependabot). Version updates need only `dependabot.yml`. If you fork the repository, enable them there too.

## Locally

```bash
just audit      # the same scan as CI (needs network)
```
