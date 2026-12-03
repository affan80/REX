# Secret scanning

Hard rule 9: never commit or log secrets. The repository is public, so anything committed can be copied before it is deleted. Three layers watch for secrets; none replaces the habit of not committing them (see [CONTRIBUTING §7](../../CONTRIBUTING.md)).

| Layer | Where | What it does | State |
|---|---|---|---|
| **GitHub secret scanning and push protection** | GitHub, on every push | Blocks a push that contains a known provider token and alerts the owner | Enabled (checked 2026-12-03: `secret_scanning` and `secret_scanning_push_protection` are `enabled`) |
| **gitleaks in CI** | the `secrets` job of [`ci.yml`](../../.github/workflows/ci.yml) | Scans the commits of every pull request, and the whole history on every push to `dev` and `main` | Enforced by the required `CI passed` check (#32) |
| **gitleaks in pre-commit** | your machine, `just hooks` | Scans staged changes before the commit exists | Install once per clone |

Still off in the repository settings, and the owner's decision (with #22 and #32): non-provider secret patterns, validity checks, and Dependabot security updates.

## The scanner

[gitleaks](https://github.com/gitleaks/gitleaks) 8.30.1 (MIT). It runs as a plain binary, not through the `gitleaks-action`, whose licence requires payment for organisations. `scripts/gitleaks.py` downloads the pinned release, **checks its SHA-256 against the value recorded in the script** (taken from the checksums file published with the release) and refuses anything else before extracting it. The binary lands in `.tools/` (git-ignored). The same script is used by CI, the pre-commit hook and `just secrets`, so all three run the same scanner.

`.gitleaks.toml` uses the default rules and **no allowlist**: not a path, not a pattern, not a commit. An allowlist is how a leaked secret gets hidden. If a finding is a false positive, change the code or the text.

```bash
just secrets                       # scan the history of the checked-out commit (not other branches)
python3 scripts/gitleaks.py dir    # scan the working tree, committed or not
just hooks                         # install the pre-commit hook
```

Findings are redacted in the output.

## The ignore file

`.gitleaksignore` is the one escape hatch, and it is deliberately narrow. History cannot be rewritten, so a false positive that is already on `dev` would fail every full-history scan. Each line names **one exact finding** (`<commit>:<file>:<rule>:<line>`) and has a comment saying why. Paths and patterns are not allowed, there is a small cap on the number of lines, and a test enforces all of this. Never put a real secret here: rotate it.

## Regression tests

`tests/security/test_secret_scanning.py` runs the real pinned binary against throwaway repositories:

- a secret generated at run time (GitHub, AWS, Slack, Stripe, a private key) is found at each of six representative paths, so a later allowlist that hides any of them fails the test;
- a secret that was committed and then deleted is still found in history;
- a pull-request range is scanned, and findings are redacted in the output;
- clean code passes, including prose that mentions passwords and tokens;
- the staged-changes scan, and a real `git commit` through the installed hook, are refused when a secret is staged and accepted when it is not;
- `.gitleaks.toml` has no allowlist, `.gitleaksignore` holds only exact reviewed entries, and this repository's own history and working tree are clean.

Nothing secret-looking is committed: the test secrets are generated when the test runs. `tests/repo/test_gitleaks_installer.py` checks that a download with the wrong checksum, a tampered archive, or an archive without the binary is refused and leaves nothing behind.

## If a secret is found

1. **Rotate it first**: revoke the credential at its provider. A secret that has been pushed must be treated as public, even if you delete the commit.
2. Tell the owner privately if it was a real credential (see CONTRIBUTING §10).
3. Remove it from the code and load it from the environment (`.env`, git-ignored; names only in `.env.example`).

## Limits

gitleaks finds known token formats and high-entropy values next to suspicious names. It cannot know every secret: a password with an ordinary shape in an ordinary string can pass. It scans text, not the contents of binaries or archives (which must never be committed anyway). Treat the scanner as a safety net.
