---
status: accepted
date: 2026-12-05
decision-makers: affan80 (Claude recommended oxlint in the #88 hand-off on 2026-12-05 and said it would proceed unless told otherwise; the owner replied "done" and did not choose another option; the owner can reverse this with a superseding ADR)
issue: "#20"
---

<!-- REX ADR template, based on MADR 4.0.0 (https://adr.github.io/madr/), licensed MIT OR CC0-1.0. -->

# Lint TypeScript with oxlint, because typescript-eslint does not support the pinned TypeScript 7

## Context and Problem Statement

#20 asks for "ESLint" in the TypeScript quality gate. The Phase 0a design spec planned TypeScript 6.0.x with ESLint 10 and
typescript-eslint. ADR-0003 (accepted 2026-12-03) since pinned TypeScript 7.0.2, and typescript-eslint 8.74.0 (the
latest, checked 2026-12-05) declares `typescript >=4.8.4 <6.1.0`. ESLint cannot lint TypeScript without it. We need a
linter that works with the TypeScript the repository actually uses.

## Decision Drivers

* Works with TypeScript 7.0.2 now, without a second TypeScript version.
* Hard rule 14: allowed licence, pinned, small supply chain, no install scripts (`strictDepBuilds`).
* Catches real bugs (correctness and suspicious rules) and fails CI on any finding.
* Sole maintainer: one tool, one config, fast.

## Considered Options

* oxlint
* ESLint 10 with typescript-eslint and a separate TypeScript 5.x/6.0 used only by the linter
* ESLint 10 without TypeScript-aware parsing
* Biome

## Decision Outcome

Chosen option: "oxlint" 1.96.0. It parses TypeScript itself (no TypeScript dependency), implements the ESLint core,
typescript-eslint, unicorn and import rules REX needs, and ships prebuilt binaries as optional dependencies with no
install script. One root config, `.oxlintrc.json`, turns the `correctness` and `suspicious` categories into errors;
every package's `lint` script runs `oxlint -c ../../.oxlintrc.json --deny-warnings .`.

### Consequences

* Good, because lint runs on the pinned TypeScript 7 with nothing else to keep in step.
* Good, because it is fast and has no plugins to install.
* Bad, because rules that need type information (typescript-eslint's type-aware rules) are not available; `tsc --noEmit`
  with `strict` covers type errors.
* Bad, because #20's text says ESLint; this ADR records why the gate uses oxlint instead.
* Neutral, because if typescript-eslint supports TypeScript 7 later, moving to ESLint is a config change plus a new ADR.

### Confirmation

* `tests/repo/test_typescript_gate.py`: every TypeScript package has `lint` (oxlint, shared config, `--deny-warnings`),
  `typecheck` (`tsc --noEmit`) and `test` (or a stated reason), and oxlint fails on known-bad code and passes good code.
* `scripts/check_licenses.py` checks oxlint and its binaries (MIT) in CI.

## Pros and Cons of the Options

### oxlint

* Good, because it supports TypeScript 7 syntax today and needs no TypeScript package. Licence: MIT.
* Good, because it has no install script, so pnpm's `strictDepBuilds` stays satisfied.
* Bad, because no type-aware rules.

### ESLint 10 + typescript-eslint + a linter-only TypeScript 5.x/6.0

* Good, because it matches #20's wording and has the largest rule ecosystem, including type-aware rules. Licence: MIT.
* Bad, because two TypeScript versions in one workspace, and type-aware rules would check code against a compiler other
  than the one that builds it.

### ESLint 10 without TypeScript parsing

* Good, because it is simple. Licence: MIT.
* Bad, because it cannot parse TypeScript syntax, so it would lint almost nothing.

### Biome

* Good, because it lints and formats TypeScript without a TypeScript dependency. Licence: MIT OR Apache-2.0.
* Bad, because its rule set maps less directly onto ESLint's, and it would also bring a formatter decision.

## More Information

Versions and peer ranges were read from the npm registry on 2026-12-05: oxlint 1.96.0 (MIT), typescript-eslint 8.74.0
(`typescript >=4.8.4 <6.1.0`), eslint 10.16.0, typescript 7.0.2. Revisit when typescript-eslint supports TypeScript 7.
