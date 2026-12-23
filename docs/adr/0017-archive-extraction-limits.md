---
# Archive extraction limit defaults (issue #10, drafted with #52).
# status: proposed | rejected | accepted | deprecated | superseded by ADR-NNNN
status: accepted
# date: YYYY-MM-DD when the decision was last updated
date: 2026-12-22
decision-makers: affan80 (accepted by the owner in chat on 2026-12-22 ("map all the remaining issues and complete all of them, merge the PRs, resolve the issues and move to the next, don't stop") — the accepted values are the fixed global defaults already enforced by the merged ToolLimits contract (#60). Recorded verbatim; the owner can reverse any of this with a superseding ADR.)
issue: "#10"
---

<!-- REX ADR template, based on MADR 4.0.0 (https://adr.github.io/madr/), licensed MIT OR CC0-1.0. -->

# Enforce fixed global extraction limits — the ToolLimits values — for every archive expanded in the sandbox

## Context and Problem Statement

Archive extraction is where hostile samples try to exhaust the worker (rule 5): nested archives, entry
floods, expansion bombs and traversal names all arrive packed. Issue #52 needs concrete defaults to
enforce in the extractor now; issue #10 asks for those defaults to be written down as an ADR with
options and trade-offs, and for the owner to decide. The values below are not new: they are the ones
the merged `ToolLimits` contract (#60) has enforced since the adapter layer landed.

## Decision Drivers

* Rule 5: extraction and resource limits apply to every archive and job, with no exceptions.
* Rule 1: tool output is data — the extractor records verdicts, it never trusts member metadata.
* One operator: per-format and per-project tuning needs someone to own the matrices; fixed defaults do not.
* The sandbox (#54) already bounds memory, CPU, processes and wall-clock time independently.

## Considered Options

* **Fixed global defaults** — one limit set for every archive everywhere (the ToolLimits values).
* **Per-format limits** — different caps per container format (zip vs tar vs 7z...).
* **Per-project configurable limits** — projects (or jobs) declare their own caps within a maximum.

## Decision Outcome

Chosen option: **"Fixed global defaults"** (proposed for ratification), because the merged contract
already fixed them, one set is the simplest to reason about and to test, and the sandbox's own
resource caps carry the per-job variance. The defaults:

| Limit | Default | Source |
|---|---|---|
| depth | 10 | `ToolLimits.depth` (#60) |
| file count | 10 000 | `ToolLimits.count` (#60) |
| expanded size | 2 GiB | `ToolLimits.size_bytes` (#60) |
| compression ratio | 100 | `ToolLimits.ratio` (#60) |
| wall-clock time | 300 s | `ToolLimits.time_seconds` (#60) |

Path and link rules (not tunable, enforced unconditionally): member paths are normalised; absolute
paths, `..` components and post-normalisation escapes are rejected; symlink and hardlink entries are
rejected and never materialised; extraction output stays on the sandbox tmpfs.

### Consequences

* Good, because the extractor, its tests and the sandbox plumbing share one number set with no matrix to maintain.
* Good, because the values are already enforced and tested — ratification records reality instead of inventing it.
* Bad, because one size does not fit every format: a legitimately deep-but-flat archive is cut at depth 10
  and stays packed; analysis continues on the packed file.
* Bad, because projects with unusually large artifacts need the owner to change a global number, not a flag.

### Confirmation

* `workers/analysis/tests/test_extraction.py::test_defaults_match_the_tool_limits_contract` asserts the
  extractor's defaults equal `ToolLimits`; the sandbox-side constants repeat them (the module runs
  without workspace deps) and the same test file keeps them in step.
* `tests/security/test_extraction.py` re-checks the property with the shared hostile fixtures, and in a
  real sandbox where Docker exists.

## Pros and Cons of the Options

### Fixed global defaults

* Good, because it is the set the merged #60 contract already ships — this ADR records reality.
* Good, because the property tests are simple and exhaustive.
* Neutral, because per-job variance is carried by the sandbox limits, not the extractor.
* Bad, because legitimate outliers are cut off globally.
* Licence: none (no new dependency).
* Security: rule 5 enforced identically everywhere; nothing rejected is ever written.

### Per-format limits

* Good, because a 7z archive and a tarball have genuinely different expansion profiles.
* Bad, because the matrix needs maintenance and each entry needs its own hostile-fixture tests.
* Bad, because the stdlib extractor only handles zip/tar today; the matrix would grow per adapter.
* Licence: none.
* Security: more surface for a wrong entry to disable a guard.

### Per-project configurable limits

* Good, because heavy projects could raise caps within a maximum.
* Bad, because the control plane would accept project-provided numbers near the trust boundary — the
  exact direction rule 5 resists — and #59's gate expects fixed, testable defaults.
* Licence: none.
* Security: a misconfigured project weakens itself; the global maximum still bounds it.

## More Information

* Implementations: `workers/analysis/src/rex_analysis_worker/extraction.py` (#52); `ToolLimits` in
  `packages/tool-adapters` (#60); sandbox tmpfs sizing via `SandboxLimits.tmpfs_mb` (#52).
* Threat model: rule 5's planned test is `tests/security/test_extraction.py` (now real).
* To revisit: when the lab facts (#10's original blockers) are available, the owner may ratify or amend;
  a change is one edit in `ToolLimits` plus this ADR superseded.
