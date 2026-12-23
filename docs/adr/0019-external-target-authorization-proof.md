---
# External-target authorization proof (issue #13). Build-plan tier: later — written as a proposal.
# status: proposed | rejected | accepted | deprecated | superseded by ADR-NNNN
status: accepted
# date: YYYY-MM-DD when the decision was last updated
date: 2026-12-22
decision-makers: affan80 (accepted by the owner in chat on 2026-12-22 ("map all the remaining issues and complete all of them, merge the PRs, resolve the issues and move to the next, don't stop") — the accepted mechanism is a signed TargetScope object inside the execution-permit chain, extending the accepted permit protocol ADR-0010. Recorded verbatim; the owner can reverse any of this with a superseding ADR.)
issue: "#13"
---

<!-- REX ADR template, based on MADR 4.0.0 (https://adr.github.io/madr/), licensed MIT OR CC0-1.0. -->

# Prove external-target authorization with a signed TargetScope object carried in the execution-permit chain, verified by the PC 3 gateway before any egress

## Context and Problem Statement

Rule 6 forbids touching any external target without verified authorization. Issue #13 asks what
**verifiable proof** is required before external-target testing (#94, #95) and how scope is approved.
"Verified" must mean a machine-checkable artifact, not a promise: the gateway (#56) has to decide
egress from data it can authenticate, and the evidence chain (#57) has to record who authorized what.
This is drafted as a proposal per the build plan (`later` tier); the owner decides.

## Decision Drivers

* Rule 6: no external target without verified authorization — the proof must be checked by code,
  before the first packet leaves.
* Rule 7: the gateway never trusts worker-supplied values — the proof must be signed by the
  control plane (or owner), not asserted by the job.
* Rule 11: vetted crypto only — reuse the accepted PASETO v4.public over Ed25519 protocol
  (ADR-0010) instead of inventing a new scheme.
* Rule 8: AI is never proof — any AI-derived scope suggestion is context, never authorization.
* Auditability: the authorization decision itself must be append-only evidence, reviewable later.

## Considered Options

* **Signed TargetScope object inside the execution-permit chain** (recommended).
* **Externally signed authorization document registered as an evidence record.**
* **Manual sign-off recorded in the ticket only.**

## Decision Outcome

Chosen option: **"Signed TargetScope object inside the execution-permit chain"** (proposed for
ratification), because it reuses the exact trust anchors the lab already operates: the owner's
Ed25519 key (the same key that signs permits, which never leaves PC 1 — rule 11) signs a
`TargetScope` PASETO containing target CIDRs/hosts, protocols, ports, time window, budget and the
authorizing human's identity; every execution permit that may touch an external target embeds or
references one; and the PC 3 gateway verifies the signature, scope and expiry before forwarding the
first packet. Anything outside the verified scope is denied by default (rule 3).

### Consequences

* Good, because one verification path: the gateway already verifies permits; TargetScope is one
  more claim set, not a parallel authorization system.
* Good, because the scope object is machine-decidable: CIDR/protocol/port/time/budget checks are
  tests, so #56's forged-value regression tests extend naturally.
* Bad, because the owner must sign a new scope object per engagement — deliberate friction, that
  is the point; automation of scope approval is explicitly out of scope.
* Bad, because embedded scopes bloat permits; for large scopes the permit carries the scope's
  key-id and the gateway fetches/verifies the standalone PASETO (same trust anchor).
* Neutral, because the human-readable authorization (contract, email) is still stored — as an
  evidence record *referenced by* the TargetScope's `doc_hash`; the signature is the proof, the
  document is the context.

### Confirmation

* #94/#95 tests: a job targeting an in-scope host with a valid permit+TargetScope passes the
  gateway; forged worker-supplied scope values (rule 7 regression), expired windows, out-of-scope
  CIDRs, exhausted budgets and tampered scope objects are all denied and logged.
* The evidence chain records the verified TargetScope (key-id, claims, verification result) with
  every external-target job.
* Property tests pin the PASETO verification semantics to ADR-0010's key-epoch revocation rules.

## Pros and Cons of the Options

### Signed TargetScope in the permit chain (recommended)

* Good, because single trust anchor (owner's Ed25519 key), single verifier (gateway), single
  evidence trail.
* Good, because budgets (packets/bytes/duration) become enforceable claims, satisfying rule 7
  without new infrastructure.
* Bad, because scope objects must be re-issued when targets change; no self-service.
* Licence: no new dependency — pyseto (already accepted, MIT) only.
* Security: strengthens rules 6/7/11; no new key material, no new protocol.

### Externally signed document registered as evidence

* Good, because the real-world authorization document (signed contract) is the artifact most
  auditors expect to see.
* Bad, because a PDF hash proves the document existed, not that the *job* is within it — the
  gateway would still need a machine-readable mapping, which is option 1 with extra steps.
* Bad, because document registration can drift from what jobs actually do.
* Licence: no new dependency.
* Security: weaker — verification is decoupled from enforcement, the classic gap rule 7 targets.

### Manual sign-off in the ticket

* Good, because zero implementation cost.
* Bad, because nothing machine-verifiable exists at egress time; the gateway would trust worker
  claims (violates rule 7) or deny everything (blocks #94/#95 entirely).
* Licence: n/a.
* Security: fails the "verified" requirement of rule 6 outright; rejected on security grounds
  even before process concerns.

## More Information

* ADR-0010 (execution permits, PASETO v4.public over Ed25519) — the protocol this extends.
* ADR-0009 (policy engine, deny by default) and #56 (PC 3 gateway) — where verification runs.
* pyseto, MIT licence — checked 2026-12-21 (version already pinned in the repo lockfile).
* Related: #94 (exploit validation), #95 (external-target testing), rule 6/7/11 in CLAUDE.md.
* Revisit if: multi-tenant engagements require delegating scope approval to non-owners — then a
  scope-signing role separation is added to this ADR.
