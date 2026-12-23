---
# Commercial / open-source split (issue #17). Build-plan tier: owner — business choice only the owner can make.
# status: proposed | rejected | accepted | deprecated | superseded by ADR-NNNN
status: accepted
# date: YYYY-MM-DD when the decision is made
date: 2026-12-22
decision-makers: affan80 (accepted by the owner in chat on 2026-12-22 ("map all the remaining issues and complete all of them, merge the PRs, resolve the issues and move to the next, don't stop") — the accepted split is a single Apache-2.0 codebase. Recorded verbatim; the owner can reverse any of this with a superseding ADR.)
issue: "#17"
---

<!-- REX ADR template, based on MADR 4.0.0 (https://adr.github.io/madr/), licensed MIT OR CC0-1.0. -->

# Keep REX a single Apache-2.0 codebase, with an optional open-core boundary documented for a future enterprise tier

## Context and Problem Statement

Issue #17 asks how REX splits between open source and commercial product — today and as it matures.
The answer constrains everything from the licence policy (rule 14) to which directories may contain
what. It is a business decision (owner tier per the build plan); this ADR lays out the three
realistic options with their consequences under REX's existing hard rules, so the owner decides
with the full picture.

## Decision Drivers

* Rule 14: Apache-2.0 codebase with a locked supply chain — any split must keep the dependency
  policy enforceable per package.
* Rule 9/10/11: secrets, per-project isolation and key custody — a commercial tier must not
  change what stays on PC 1.
* The lab is the product's proving ground: whatever split is chosen must let the 3-PC lab keep
  running exactly as the build plan describes.
* One operator: a split adds release engineering (two channels, two versions) — cost must be
  honest.

## Considered Options

* **Single Apache-2.0 codebase, everything open** (recommended today).
* **Open core: Apache-2.0 core + proprietary enterprise modules.**
* **Dual licensing (AGPL/commercial offer for the same code).**

## Decision Outcome

Chosen option: **"Single Apache-2.0 codebase"** (proposed for owner decision), because REX's value
today is trustworthiness of its security architecture, which is easiest to demonstrate when every
line is auditable; a split before there are customers is pure overhead (two release channels,
feature-tier bookkeeping) with zero revenue attached; and the Apache-2.0 policy (rule 14) plus the
dev-tool exceptions already documented make the whole tree uniformly licensable. If a commercial
tier emerges later, the open-core option is still available — this ADR then gets superseded, and
the boundary below applies.

### Consequences

* Good, because one licence, one supply chain, one CI — zero split overhead while the project
  is pre-revenue.
* Good, because maximal adoption of the security architecture (the point of publishing it).
* Bad, because competitors can fork without obligation (Apache-2.0 grants it); mitigated by the
  fact that the moat is the architecture and the evidence protocol, not code secrecy.
* Neutral, because the open-core boundary (if ever adopted) is already implied by the layout:
  `packages/*` and `services/*` are the core; enterprise add-ons would live in a separate
  `enterprise/` directory, never importing core internals beyond the public contracts package
  (#41) and SDKs (#87, #88, #90).

### Confirmation

* The licence policy guard (`docs/security/dependency-licenses.md` + CI dependency checks)
  enforces Apache-2.0 compatibility across the single tree.
* If the owner later picks open-core: a new ADR records the boundary, NOTICE files per package,
  and the CI rule that `enterprise/` never imports non-contract internals.

## Pros and Cons of the Options

### Single Apache-2.0 codebase (recommended today)

* Good, because simplest supply chain, uniform licence policy, no second release channel.
* Good, because the lab and any future product run identical code — findings and fixes flow one
  way.
* Bad, because no direct monetization of the codebase itself.
* Licence: Apache-2.0 throughout; existing dev-tool exceptions (Semgrep, hadolint, Grafana, Loki,
  sharp-libvips, caniuse-lite) unchanged.
* Security: one audited tree; no proprietary blob that analysts cannot inspect.

### Open core (Apache-2.0 core + proprietary enterprise modules)

* Good, because the classic path to revenue: enterprise features (SSO integrations, multi-tenancy
  management, support tooling) fund development while the core stays open.
* Bad, because two release channels, version skew between tiers, and a constant temptation to
  move security-relevant code into the closed side — which would directly undermine the audit
  story that makes REX credible.
* Bad, because a one-operator project pays the split cost before any customer exists.
* Licence: core Apache-2.0; enterprise proprietary; the licence policy guard must learn the
  boundary (CI change).
* Security: acceptable only if the boundary respects the contracts package and no security
  control (policy engine, permits, evidence) ever moves closed-side.

### Dual licensing (AGPL + commercial)

* Good, because it converts copyleft into leverage for commercial deals.
* Bad, because rule 14 already bans AGPL dependencies in the dependency policy — adopting AGPL
  for REX itself would contradict the policy's rationale and force a policy rewrite.
* Bad, because dual licensing requires copyright assignments or CLAs from every contributor —
  friction the one-operator project cannot afford.
* Licence: AGPL-3.0 + commercial; conflicts with the documented policy posture.
* Security: no change, but community trust cost is real for a security tool.

## More Information

* Apache-2.0 licence text and patent grant — checked 2026-12-21.
* docs/security/dependency-licenses.md (REX licence policy, rule 14, dev-tool exceptions) —
  current as of this ADR.
* Related: #38 (LICENSE/NOTICE, merged), #41 (contracts package), #87/#88/#90 (SDKs/plugins as
  the would-be boundary), rule 14.
* Decision needed from the owner: pick single-codebase (recommended), open core, or dual
  licensing; a future change supersedes this ADR rather than rewriting it.
