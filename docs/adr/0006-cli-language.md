---
status: accepted
date: 2026-12-05
decision-makers: affan80 (Tier A technology decision under the owner's standing instruction recorded in docs/superpowers/plans/2026-12-03-build-plan.md; the owner asked on 2026-12-05 for #2 to be completed and closed; researched, scored by three judges and checked by an adversarial critic; the owner can reverse it with a superseding ADR)
issue: "#2"
---

<!-- REX ADR template, based on MADR 4.0.0 (https://adr.github.io/madr/), licensed MIT OR CC0-1.0. -->

# Write the REX CLI in Go, as one signed static binary, with its API client generated from the OpenAPI document

## Context and Problem Statement

`packages/cli` (#89) is how researchers use REX from a terminal and from scripts: upload an artifact, follow its
status, read findings and fetch reports. Its language decides how it is distributed (a package that needs a runtime, or
one binary), how release builds are signed, whether it can reuse the SDKs, and how many toolchains one maintainer has
to keep pinned, scanned and patched. REX already uses Python 3.15 and TypeScript on Node 26. Which language should the
CLI use?

## Decision Drivers

* **Hard rule 4 and 2:** uploads up to 2 GB are streamed with SHA-256 computed on the stream, in bounded memory; the
  client never parses or executes the artifact, it only sends bytes.
* **#89:** the CLI never prints secrets (tokens in arguments, logs, errors or crash output).
* **Hard rule 14:** every dependency on the licence allowlist (`.github/dependency-review-config.yml`), locked, pinned
  and scanned.
* **Distribution and signing:** researchers on Linux, macOS and some Windows; release builds will be signed (#27).
* **Hard rule 13 and versioning:** the CLI follows SemVer and the API major (`docs/architecture/versioning.md`); the
  client must not drift from the API.
* **Sole maintainer:** every toolchain costs pinning, lint, tests, licence and vulnerability scanning in CI.

## Considered Options

* Python 3.15 (Typer on Click, httpx)
* TypeScript on Node 26 (commander, the existing `@rex/typescript-sdk`)
* Go (cobra)
* Rust (clap)

## Decision Outcome

Chosen option: **"Go"**, built as one static binary per platform, because it scored highest on all three lenses
(security 4, operability 4, scalability 4; total 12 against 10 for TypeScript and Rust and 9 for Python). It gives a
single, signable artifact with no runtime to install, a small dependency tree with checksum-verified modules
(`go.sum` and the Go checksum database) and no install scripts, and constant-memory streaming with `io.TeeReader` and
`crypto/sha256` from the standard library.

The decision holds only with the **conditions** below. #89 must meet them in the same pull request as the first Go
code; if condition 1 or 2 cannot be met, this ADR is superseded in favour of TypeScript (see "Revisit").

1. **Toolchain:** Go is pinned in `.tool-versions` and downloaded checksum-verified by `scripts/bootstrap_tools.py`,
   like uv, just, Node.js and pnpm.
2. **Client generated, never hand-maintained:** the Go API client is generated from `docs/api/openapi.json` (the same
   source as the TypeScript SDK), committed, and checked for drift in `just guards`; a contract test runs it against the
   reference service. The generator is chosen in #89's plan (an in-repo generator like `scripts/gen_ts_sdk.py`, or a
   pinned third-party one on the allowlist that supports the document's OpenAPI 3.1).
3. **Supply chain covers Go:** `scripts/check_licenses.py` reads the Go modules (allowlist unchanged); osv-scanner
   scans `go.sum`; `govulncheck` runs in CI; Dependabot gets the `gomod` ecosystem.
4. **Lint and tests as required checks:** `gofmt`, `go vet` and `staticcheck` (MIT), and `go test`, run in CI and
   through `just lint`, `just typecheck` and `just test`. `golangci-lint` is not used: it is GPL-3.0, which is not on
   the allowlist.
5. **Builds:** `CGO_ENABLED=0`, `-trimpath`, reproducible flags; no cgo, so the binary stays static (no cgo keychain
   libraries).
6. **Secrets:** tokens never on the command line (environment variable or a `0600` file); a redacting logger and error
   path with tests; no stack traces or request dumps in normal output.
7. **Upload:** SHA-256 on the stream, the artifact never parsed, a bounded-memory test on a large sparse file.
8. **Versions:** the CLI's major equals the API major, stated in its docs and checked by a test.
9. **Release signing and SBOM** (#27) stay possible and are not blocked: the artifact is one file per platform.

### Consequences

* Good, because users download one verified, signed file and run it; no Python or Node on their machine.
* Good, because the Go standard library covers HTTP, TLS, streaming and hashing; few third-party modules are needed.
* Good, because `go.sum`, the checksum database and `govulncheck` give strong supply-chain checks, and Go modules
  cannot run install scripts.
* Bad, because it is a third toolchain: pinning, lint, tests, licence and vulnerability checks must be added for Go
  (conditions 1, 3, 4), work that Python or TypeScript would not need.
* Bad, because there is no Go SDK; the client is generated (condition 2), which is a third code generation target.
* Neutral, because upload streaming and secret handling are written by hand in any language; Go neither removes nor adds
  that work.

### Confirmation

* #89's pull request shows each condition met: the bootstrap entry, the generated client with its drift check and
  contract test, the licence and vulnerability checks covering Go, the lint and test jobs, the build flags, and the
  secret-redaction and bounded-memory upload tests.
* `just guards` stays green; `docs/security/dependency-licenses.md` lists the Go modules' licences.

### Revisit

Supersede this ADR in favour of TypeScript if any of these holds: the generated-client condition (2) cannot be met; the
CLI is distributed only through npm, so a single binary has no value; or the maintainer cannot keep a third toolchain
patched. Revisit Rust only if a measured need for it appears.

## Pros and Cons of the Options

Versions and licences were read from the official registries on 2026-12-05 (sources under "More Information").
Security (S), operability (O) and scalability (Sc) scores are from three independent judges, 1 to 5.

### Python 3.15 (S 3, O 3, Sc 3)

* Good, because it is the repository's main language: no new toolchain, and the planned Python SDK (#87) could be
  shared. Typer 0.29.3 is MIT, Click 8.5.1 BSD-3-Clause, httpx BSD-3-Clause.
* Bad, because there is **no allowed way to ship one binary**: PyInstaller 6.22.3 is GPL-2.0-or-later with an exception
  for non-free programs (not on the allowlist, would need a documented exception) and Nuitka is AGPL-3.0 (not allowed).
  Without a binary, users need Python 3.15 and there is no single artifact to sign.
* Bad, because start-up (about 100 to 300 ms with imports) is the slowest for scripted use, and rich tracebacks can show
  local variables (tokens) unless turned off.

### TypeScript on Node 26 (S 3, O 3, Sc 4)

* Good, because `@rex/typescript-sdk` already exists, is generated from the OpenAPI document and is tested; the CI,
  pnpm's supply-chain policies and the breaking-change check already cover it. commander 15.1.0 is MIT.
* Good, because new endpoints arrive by regenerating the SDK, the clearest growth path.
* Bad, because a single binary needs Node's single executable applications, which are at stability 1.1 ("active
  development") and bundle the whole Node runtime, whose vulnerabilities become ours to patch; otherwise users need
  Node.
* Bad, because the npm dependency graph is the largest attack surface of the four.

### Go (S 4, O 4, Sc 4), chosen

* Good, because one static binary per platform, trivial cross-compilation, mature signing; fast start-up.
* Good, because a small dependency tree: the standard library has HTTP, TLS, `crypto/sha256`; cobra (Apache-2.0) for
  commands. Go itself is under a BSD-style licence.
* Bad, because a third toolchain and no SDK yet (conditions 1 to 4 answer it).

### Rust (S 4, O 3, Sc 3)

* Good, because compile-time memory safety, one static binary, `Cargo.lock` checksums, types that keep secrets from
  being printed. clap 4.6.10 is MIT OR Apache-2.0; Rust 1.100.1 is MIT OR Apache-2.0.
* Bad, because slower builds, harder cross-compilation to macOS and Windows, async needs tokio, `build.rs` and
  procedural macros run code at build time, and OpenAPI code generation is less mature. Its speed buys little for a
  network-bound CLI.

## Adversarial check

A critic argued against Go. Its three objections and the answers:

1. *A third toolchain doubles the supply-chain surface, and the licence check reads only `uv.lock` and
   `pnpm-lock.yaml`, so Go modules would be unchecked.* Answer: conditions 1, 3 and 4 make Go's pinning, licence and
   vulnerability checks a requirement of the first Go pull request.
2. *A Go client sits outside the contract pipeline and can drift.* Answer: condition 2 (generated from the same
   OpenAPI document, drift fails CI, contract test against the reference service); if that cannot be done, the decision
   flips to TypeScript.
3. *Upload correctness and secret handling are bespoke in any language, and cgo keychain libraries would break the
   static binary.* Answer: conditions 5 to 7 (no cgo; tokens from the environment or a `0600` file; redaction and
   bounded-memory tests).

The critic's view was that nothing flips the decision unless condition 2 fails or distribution is npm only; both are
recorded under "Revisit".

## More Information

Sources, read 2026-12-05: PyPI JSON for typer, click, rich, pyinstaller and nuitka (`https://pypi.org/pypi/<name>/json`);
the npm registry for commander; `https://go.dev/dl/?mode=json` (Go 1.27.4) and `https://go.dev/LICENSE`;
cobra's `LICENSE.txt` (Apache-2.0; its latest release tag could not be read, the GitHub API refused the request, so the
version is pinned in `go.sum` by #89); `https://blog.rust-lang.org/releases/latest/` (Rust 1.100.1);
`https://crates.io/api/v1/crates/clap` (4.6.10, MIT OR Apache-2.0); Node's single executable applications page
(`https://nodejs.org/api/single-executable-applications.html`, stability 1.1, codesign and signtool). golangci-lint's
GPL-3.0 licence is from its repository; staticcheck is MIT.
