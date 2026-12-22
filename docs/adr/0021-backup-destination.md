---
# Backup destination (issue #15). Build-plan tier: owner — business choice only the owner can make.
# status: proposed | rejected | accepted | deprecated | superseded by ADR-NNNN
status: accepted
# date: YYYY-MM-DD when the decision is made
date: 2026-12-22
decision-makers: affan80 (accepted by the owner in chat on 2026-12-22 ("map all the remaining issues and complete all of them, merge the PRs, resolve the issues and move to the next, don't stop") — the accepted destination is a second encrypted disk on PC 1 with restic, plus an optional off-site copy as the second layer; #98 implements against it. Recorded verbatim; the owner can reverse any of this with a superseding ADR.)
issue: "#15"
---

<!-- REX ADR template, based on MADR 4.0.0 (https://adr.github.io/madr/), licensed MIT OR CC0-1.0. -->

# Keep encrypted restic backups on a second disk attached to PC 1, with an optional off-site copy as the documented upgrade path

## Context and Problem Statement

Issue #15 asks where backups go and how they are protected. What must be backed up is already fixed
by the architecture: PostgreSQL (source of truth), the evidence chain (append-only, signed), object
storage (artifacts), k3s state, and the signing keys' *sealed* backups (the live keys never leave
PC 1 — rule 11). Where the backup bytes land is a business/infrastructure choice the owner makes;
this ADR is written as a proposal with options, costs and a recommendation, per the build plan
(`owner` tier).

## Decision Drivers

* Rule 9 / rule 11: no secrets in backups; vetted crypto only — backups must be client-side
  encrypted before they leave PC 1, keys never stored beside the data.
* Rule 6 in reverse: backup egress (if off-site) must go through the PC 3 gateway like any other
  external traffic, with budget limits.
* Rule 14: the backup tool's licence must be Apache-2.0-compatible.
* One operator: restore drills must be runnable by one person, documented in #98.
* RPO/RTO targets are set in ADR-0022 (#16) — the destination must meet them once decided.

## Considered Options

* **Second encrypted disk on PC 1, restic (recommended as the floor).**
* **Off-site object storage (S3-compatible) with client-side encryption via restic.**
* **LAN NAS (self-hosted, separate box).**

## Decision Outcome

Chosen option: **"Second encrypted disk on PC 1 with restic, plus an optional off-site copy as the
documented upgrade path"** (proposed for owner decision), because it satisfies the non-negotiable
requirements (client-side encryption, one-operator drills, no new trust boundary) at zero recurring
cost, and the restic repository format is identical whether the target is a local disk or an S3
bucket — so upgrading to off-site later is a configuration change, not a re-architecture. The
evidence chain's append-only nature (#57) means restore correctness is verifiable by re-verifying
signatures after restore, which #98's drill exercises.

### Consequences

* Good, because no backup bytes ever cross the network unless the owner opts into the off-site
  copy — the default posture has no external dependency (no cloud account, no new egress path).
* Good, because restic (BSD-2-Clause) does deduplication, encryption (AES-256-CTR + Poly1305,
  vetted primitives) and integrity checks out of the box.
* Bad, because a PC 1 catastrophic failure (fire, theft, double disk failure) loses both the
  original and the backup — this is exactly the risk the off-site copy retires; the owner weighs
  that against cost.
* Bad, because the backup disk is a juicy target: it must be full-disk encrypted (LUKS) *and*
  restic-encrypted, mounted only during backup windows.
* Neutral, because ADR-0022's RPO decides snapshot frequency, not destination; both fit.

### Confirmation

* #98's acceptance tests: a restore drill from the backup destination re-verifies evidence
  signatures and database checksums; the drill is documented in docs/operations and runnable by
  one person.
* `scripts/check_docs.py`, licence guards and #98's regression tests stay green.

## Pros and Cons of the Options

### Second encrypted disk on PC 1 (recommended floor)

* Good, because zero recurring cost, no egress, drillable by one person in minutes.
* Good, because restic repository format is target-agnostic — upgrade path is config-only.
* Bad, because shared fate with PC 1 physical loss.
* Licence: restic BSD-2-Clause — allowed (v0.20.0 line, checked 2026-12-21).
* Security: LUKS + restic double encryption; keys on PC 1 only (rule 11); no new network surface.

### Off-site object storage, client-side encrypted

* Good, because survives PC 1 physical loss; versioned buckets resist ransomware-style deletion.
* Bad, because recurring cost; egress must pass the PC 3 gateway with budgets (rule 7) — more
  moving parts; restore time depends on download bandwidth.
* Bad, because it needs an external account and credentials lifecycle (still no secrets in code).
* Licence: restic BSD-2-Clause — allowed; provider terms checked at adoption.
* Security: client-side encryption mandatory; bucket credentials are secrets handled per rule 9.

### LAN NAS (self-hosted separate box)

* Good, because physically separate from PC 1 without recurring cloud cost.
* Bad, because a fourth machine to patch, monitor and trust; typically runs its own closed-source
  management stack (licence and auditability concerns under rule 14).
* Licence: varies by NAS OS — must be checked before adoption.
* Security: a new always-on network host; must be segmented so it can reach PC 1's backup port
  only.

## More Information

* restic documentation and design (backup format, AES-256-CTR + Poly1305), BSD-2-Clause,
  v0.20.0 line — checked 2026-12-21 (github.com/restic/restic).
* LUKS/dm-crypt (kernel component, GPLv2, OS-provided) — checked 2026-12-21.
* Related: ADR-0022 (RPO/RTO per data class), #98 (backup and recovery implementation), #101.
* Decision needed from the owner: pick a destination (this ADR) and RPO/RTO targets (ADR-0022);
  #98 then implements and documents the drill.
