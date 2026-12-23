# Dependency licence policy

REX is licensed under the [Apache License 2.0](../../LICENSE) (hard rule 14). Every dependency (Python, JavaScript, GitHub Actions, container images and the analysis tools REX runs) must have a licence that lets us use and distribute REX under Apache-2.0.

**Approved by the owner on 2026-11-27.** Changes need an owner-approved pull request that updates the config, this page and the approved set in `scripts/license_policy.py` together.

## Source of truth

The machine-readable policy is [`.github/dependency-review-config.yml`](../../.github/dependency-review-config.yml):
- `allow-licenses` is the allowlist below;
- `allow-dependencies-licenses` holds the per-package exceptions below, as package URLs.

**Enforcement status:**
- GitHub's dependency review (`actions/dependency-review-action`, `config-file`) runs on every pull request (#22, `dependency-review` job in `ci.yml`) and checks the dependencies that pull request adds against this policy.
- Dependency review **only warns** about dependencies whose licence it cannot detect, so unknown licences are caught by the full-lockfile licence check (#23) and in pull-request review, not by dependency review.
- **Every dependency is checked against this policy on every pull request** by `scripts/check_licenses.py`, part of `just guards` and so of the `guards` job (#23): every installed Python package (workspace packages included), every JavaScript package (`pnpm licenses list`) and every container image in the dev stack, plus the `NOTICE` file. It fails on a disallowed licence (`LIC-DISALLOWED`) and on a missing or unusable one (`LIC-UNKNOWN`), and an exception must match the exact package URL and version. See "How the checker reads licences" below.
- Known vulnerabilities in the locked dependencies are a separate check: see [dependency scanning](dependency-scanning.md).

`scripts/license_policy.py check` keeps the policy itself honest. It fails when:
- this page and the config disagree;
- an id isn't a canonical SPDX id, or isn't in the owner-approved set;
- an option would switch enforcement off (`license-check: false`, `warn-only: true`);
- an exception lacks a valid package URL, a reason or an issue.

Run it with:

```bash
uv run --no-project --with pyyaml==6.0.4 --with license-expression==30.4.4 \
  --with packageurl-python==0.17.6 --with markdown-it-py==4.3.0 \
  python scripts/license_policy.py check
```

## Allowed licences

Canonical [SPDX](https://spdx.org/licenses/) ids (SPDX License List 3.29). For an SPDX expression, `OR` passes if any side is allowed, and `AND` passes only if every part is allowed.

| SPDX id |
|---|
| `MIT` |
| `MIT-0` |
| `BSD-2-Clause` |
| `BSD-3-Clause` |
| `Apache-2.0` |
| `ISC` |
| `PSF-2.0` |
| `0BSD` |
| `CC0-1.0` |
| `Unlicense` |
| `Zlib` |
| `MPL-2.0` |

`MPL-2.0` is weak, file-level copyleft. Using an unmodified MPL library is fine. If you modify MPL-licensed files, those files stay MPL, and when you distribute them their source must be made available to recipients.

## Denied by default

| Licence family | Why |
|---|---|
| GPL-2.0 / GPL-3.0 (any variant) | Strong copyleft would extend to REX when the GPL code is linked into or combined with REX. Mere aggregation, such as a separate tool in the same image, is reviewed case by case. |
| AGPL-3.0 | Network copyleft: modifying AGPL code and offering it to users over a network requires providing its source, which would reach REX's service. |
| LGPL-2.1 / LGPL-3.0, as **linked** dependencies | Relinking and source obligations complicate distribution. |
| SSPL-1.0, BUSL-1.1 and other source-available licences | Not open source; they restrict use. |
| No licence, unknown, or "custom" (including `LicenseRef-*` ids such as `LicenseRef-clearlydefined-OTHER`) | No clear grant of rights. Ask the author, replace the dependency, or add a reviewed per-package exception. |

A denied licence can only be used through a documented **exception** (below), never by adding it to the allowlist.

## Dev-tool category

Some tools under a denied licence are acceptable because REX never links or distributes them: they only run as separate processes on developer machines or in CI. For example, Semgrep Community Edition is LGPL-2.1. Each such tool gets an exception entry: its package URL, why it's safe (not distributed, run as a process), and the issue that approved it.

Analysis tools that REX's workers run on samples (Ghidra, radare2, TShark and the others) are reviewed one by one in their adapter issues. They run as separate processes inside worker images, and the image licence review happens there.

## How the checker reads licences

- **Python:** the SPDX `License-Expression` from the package metadata; failing that, the `License` field if it is an SPDX expression; failing that, the trove classifiers. `License :: OSI Approved :: BSD License` does not say which BSD licence, so it counts as unknown unless the package is in the short `OVERRIDES` table in the script, where a person read the licence text (Jinja2 and nodeenv, both three-clause BSD).
- **JavaScript:** the licence field npm records, as listed by `pnpm licenses list --json` in the root and in every package with a `package.json`. Dependencies must be installed (`just setup`), otherwise the check says so rather than passing silently.
- **Container images:** `infrastructure/compose/image-licenses.yaml` records the licence of each image **for the exact version in use**, with a source. Changing an image version fails the check until its licence has been read again, and an entry nobody uses fails too.
- **Expressions:** `A OR B` needs one side allowed, `A AND B` needs both, `WITH` exceptions count as their base licence. Older spellings such as `GPL-3.0` are read as `GPL-3.0-only`.
- **NOTICE:** the first line must be `REX` and there must be a `Copyright <year> <owner>` line.

## Exceptions

| Package | Reason | Issue |
|---|---|---|
| `pkg:docker/pgvector/pgvector@1.0.0-pg18` | Image of the local dev stack. PostgreSQL and the pgvector extension use the PostgreSQL Licence: permissive and OSI-approved (MIT/BSD-like), but not on the allowlist. It runs as a separate service and is not linked into or distributed with REX. The owner can replace this exception by adding `PostgreSQL` to the allowlist. | #23 |
| `pkg:npm/argparse@2.0.1` | Transitive development dependency (of `json-schema-to-typescript`, through `js-yaml`) under the `Python-2.0` licence: the permissive, OSI-approved Python licence that preceded `PSF-2.0` (which is on the allowlist). Not shipped in any REX artifact. The owner can replace this exception by adding `Python-2.0` to the allowlist. | #23 |
| `pkg:pypi/semgrep@1.67.0` | Semgrep Community Edition (LGPL-2.1) runs as a separate process in CI and on developer machines to enforce REX hard-rule Semgrep rules (issue #25). It is never linked into or distributed with REX: the SAST workflow installs it via `pipx` in an ephemeral CI environment, and `just sast` installs it via `uvx`. Version 1.67.0 is pinned because 1.188.0 crashes on Python 3.15 (OCaml thread-creation failure). The dev-tool category above pre-approved this use. | #25 |
| `pkg:github/hadolint/hadolint@v2.16.1` | hadolint (GPLv3) is a Dockerfile linter that runs as a separate process in CI and on developer machines (issue #27). It is never linked into or distributed with REX: the containers workflow installs it via `scripts/hadolint.py` in an ephemeral CI environment, and `just container-lint` installs it locally. The dev-tool category above pre-approved this use: hadolint is a standalone binary, not a library, and GPLv3's obligations apply only to derivative works of hadolint itself, which REX is not. | #27 |
| `pkg:docker/grafana/grafana@13.4.0` | Grafana (AGPL-3.0) is a dashboarding tool that runs as a separate container in the localhost-only dev stack (issue #96). It is never linked into or distributed with REX. The AGPL network-copyleft concern applies to offering a modified service to users over a network, which the dev stack does not do: it runs on 127.0.0.1 only. The dev-tool category above pre-approved this use. | #96 |
| `pkg:docker/grafana/loki@3.7.11` | Loki (AGPL-3.0) is a log aggregation tool that runs as a separate container in the localhost-only dev stack (issue #96). Same justification as Grafana: never linked or distributed, localhost-only, no network offer to users. The dev-tool category above pre-approved this use. | #96 |
| `pkg:pypi/pycryptodomex@3.24.2` | PyCryptodomeX (BSD-3-Clause, dual-licensed with Public Domain) is a transitive dependency of pyseto (the PASETO library used for execution permits, issue #55). The PyPI metadata says "BSD License" without specifying which BSD; the LICENSE.txt is BSD-3-Clause (two-clause plus public domain). Recorded in the `OVERRIDES` table in `scripts/check_licenses.py`. | #55 |
| `pkg:npm/%40img/sharp-libvips-linux-x64@1.3.5` | sharp-libvips (LGPL-3.0-or-later) is a transitive dependency of Next.js, used for server-side image optimization at build time (issue #91). It is a native binary that runs on the server, never linked into REX's Python or TypeScript code, and never distributed with REX. The dev-tool category above pre-approved this use. | #91 |
| `pkg:npm/@img/sharp-libvips-linux-x64@1.3.5` | Same as above (alternate purl format for the dependency-review action). | #91 |
| `pkg:npm/@img/sharp-libvips-darwin-arm64@1.3.5` | Sharp platform variant (LGPL-3.0-or-later), same justification. | #91 |
| `pkg:npm/@img/sharp-libvips-darwin-x64@1.3.5` | Sharp platform variant (LGPL-3.0-or-later), same justification. | #91 |
| `pkg:npm/@img/sharp-libvips-linux-arm@1.3.5` | Sharp platform variant (LGPL-3.0-or-later), same justification. | #91 |
| `pkg:npm/@img/sharp-libvips-linux-arm64@1.3.5` | Sharp platform variant (LGPL-3.0-or-later), same justification. | #91 |
| `pkg:npm/@img/sharp-libvips-linux-ppc64@1.3.5` | Sharp platform variant (LGPL-3.0-or-later), same justification. | #91 |
| `pkg:npm/@img/sharp-libvips-linux-riscv64@1.3.5` | Sharp platform variant (LGPL-3.0-or-later), same justification. | #91 |
| `pkg:npm/@img/sharp-libvips-linux-s390x@1.3.5` | Sharp platform variant (LGPL-3.0-or-later), same justification. | #91 |
| `pkg:npm/@img/sharp-libvips-linuxmusl-arm64@1.3.5` | Sharp platform variant (LGPL-3.0-or-later), same justification. | #91 |
| `pkg:npm/@img/sharp-libvips-linuxmusl-x64@1.3.5` | Sharp platform variant (LGPL-3.0-or-later), same justification. | #91 |
| `pkg:npm/@img/sharp-wasm32@0.35.6` | Sharp wasm variant (Apache-2.0 AND LGPL-3.0-or-later AND MIT), same justification. | #91 |
| `pkg:npm/@img/sharp-win32-arm64@0.35.6` | Sharp Windows variant (Apache-2.0 AND LGPL-3.0-or-later), same justification. | #91 |
| `pkg:npm/@img/sharp-win32-ia32@0.35.6` | Sharp Windows variant (Apache-2.0 AND LGPL-3.0-or-later), same justification. | #91 |
| `pkg:npm/@img/sharp-win32-x64@0.35.6` | Sharp Windows variant (Apache-2.0 AND LGPL-3.0-or-later), same justification. | #91 |
| `pkg:npm/caniuse-lite@1.0.30001832` | caniuse-lite (CC-BY-4.0) is a transitive dependency of Next.js, providing browser compatibility data at build time (issue #91). It is data, not code, and is never linked into or distributed with REX. The dev-tool category above pre-approved this use. | #91 |
| `pkg:pypi/typing-extensions@4.16.0` | typing-extensions (`Python-2.0.1`, the SPDX name of the permissive PSF licence family that `PSF-2.0` — already on the allowlist — belongs to) is a dev-only dependency providing `TypeAlias` backports for the Python type checker. It is never linked into any distributed REX artifact. The owner can replace this exception by adding `Python-2.0.1` to the allowlist. | #100 |
| `pkg:npm/%40apidevtools/json-schema-ref-parser@11.9.3` | `@apidevtools/json-schema-ref-parser` resolves as `JSON AND MIT` in GitHub's dependency graph, but the package manifest and npm registry say MIT; the JSON clause comes from bundled JSON Schema test-suite documents in the repository, not the shipped runtime. It is a dev dependency of the contracts codegen (`scripts/gen_contracts.py`) and never shipped in a REX artifact. | #100 |
| `pkg:npm/@apidevtools/json-schema-ref-parser@11.9.3` | Same as above (alternate purl format for the dependency-review action). | #100 |
| `pkg:pypi/license-expression@30.4.4` | license-expression (Apache-2.0 upstream, which is on the allowlist) carries no licence field in `uv.lock`, so the dependency graph cannot detect it. It is a dev tooling dependency of `scripts/license_policy.py` and never shipped in a REX artifact. | #100 |

To add one:
1. Open an issue explaining the need.
2. Add the package URL (for example `pkg:pypi/semgrep`) to `allow-dependencies-licenses` in the config.
3. Add a row here with the package URL in backticks, the reason, and the issue (`#25`, `owner/repo#25`, or an issue or PR link).
4. Get the owner's approval in the pull request.

## Third-party notices

[`NOTICE`](../../NOTICE) carries REX's own attribution; `scripts/check_licenses.py` fails if it is missing or has no project name and copyright line. REX does not yet distribute third-party code. When it starts distributing container images or bundled tools, their required notices are generated alongside the images (#27).
