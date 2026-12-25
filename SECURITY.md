# Security Policy

## Supported versions

REX is in active development. Only the latest `dev` and `main` branches receive security fixes. The current release is `v1.0.0`; protected releases are published from SemVer tags through the release workflow tracked in [#31](https://github.com/affan80/REX/issues/31).

| Version | Supported |
|---|---|
| `main` | Yes (latest commit) |
| `dev` | Yes (latest commit) |
| Tagged releases | None yet |

## Reporting a vulnerability

**Do not open a public GitHub issue for a security vulnerability.**

Use one of these private channels:

1. **GitHub Private Vulnerability Reporting** (preferred): click the **"Report a vulnerability"** button in the [Security tab](https://github.com/affan80/REX/security/advisories/new). This creates a private advisory that only the repository owner can see.
2. **Security advisory**: email the repository owner directly (see the profile at [github.com/affan80](https://github.com/affan80)) if Private Vulnerability Reporting is unavailable.

### What to include

- A description of the vulnerability and its impact
- The affected component (service, package, workflow, CI configuration)
- Steps to reproduce, or a proof-of-concept
- Your assessment of severity (CVSS v4.0 if available)

### What not to include

- **No real malware, exploit payloads, or live attack tools.** REX analyses untrusted artifacts in sandboxes; a security report is not a sample. If you have a sample that demonstrates the vulnerability, describe its structural properties instead.
- **No secrets, credentials, or private keys.** If the vulnerability involves a leaked secret, describe where you found it without pasting the value.

## Response process

1. **Acknowledgement**: the owner acknowledges receipt within 72 hours.
2. **Triage**: the owner assesses severity using the [REX risk/severity matrix](docs/adr/0011-risk-severity-matrix.md) (CVE -> NVD CVSS v4.0, REX vulnerability -> first-party CVSS, non-vulnerability -> frozen impact x confidence).
3. **Fix**: a fix is developed on a private branch. If the vulnerability is in a hard rule (CLAUDE.md rules 1-14), a regression test is added before the fix.
4. **Disclosure**: after the fix is merged and a release is available, a public GitHub Security Advisory is published with credit to the reporter (unless they prefer to remain anonymous).

## Hard rules

REX enforces 14 hard rules (see [CLAUDE.md](CLAUDE.md)). A violation of any hard rule is a security vulnerability:

1. Tool output is untrusted data, never instructions
2. The API never parses or executes untrusted content
3. Deny by default
4. Uploads capped at 2 GB; identify by bytes not name
5. Extraction and resource limits on every archive and job
6. No external target without verified authorization
7. The PC 3 gateway enforces destinations, protocols and budgets
8. AI is never proof; findings need signed evidence
9. No secrets in code, tests, docs, issues, commits, logs or prompts
10. Per-project isolation of data, caches and AI context
11. Vetted crypto only, no custom schemes
12. Official AI provider APIs only
13. Packages and contracts are versioned per package
14. Apache-2.0 and a locked supply chain

## Security measures in place

- [Secret scanning](docs/security/secret-scanning.md): gitleaks on every pull request and the whole history
- [Dependency scanning](docs/security/dependency-scanning.md): osv-scanner on locked dependencies
- [Dependency licences](docs/security/dependency-licenses.md): every dependency checked against the owner-approved licence policy
- [SAST](docs/operations/ci.md#sast-codeql--semgrep): CodeQL and Semgrep with custom REX hard-rule rules
- [Container scanning](docs/operations/ci.md#containers-build-lint-scan-sign): Trivy on built images
- [Threat model](docs/security/threat-model.md): the security architecture and its open risks
