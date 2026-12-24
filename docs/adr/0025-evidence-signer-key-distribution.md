---
# Evidence signer key distribution (issue #261). Build-plan tier: owner — the trust root for the evidence chain.
# status: proposed | rejected | accepted | deprecated | superseded by ADR-NNNN
status: accepted
date: 2026-12-24
decision-makers: affan80
issue: "#261"
---

<!-- REX ADR template, based on MADR 4.0.0 (https://adr.github.io/madr/), licensed MIT OR CC0-1.0. -->

# Evidence signer keys are versioned bundles distributed from PC 1, with kid-epoch rotation — not per-process ephemeral keys

## Context and Problem Statement

`EvidenceSigner.generate()` mints a fresh Ed25519 key per process. Every restart changes the signing
key; the API returns `signer_kid` per record but publishes no public keys, and
`verify_evidence_signature(record, public_key_pem)` needs the PEM out of band. The assessment
(issue #261, finding F-18) flagged the gap: the docstrings place the real key on PC 1, but nothing
wires the path from PC 1 to the processes that must verify evidence. The longer evidence volume
accrues before the contract exists, the more painful the migration becomes.

## Decision Drivers

* Rule 11 / vetted crypto: Ed25519, no custom schemes — the contract is distribution, not new crypto.
* Rule 8 / evidence integrity: a verifier must be able to say *which* key signed a record, and a
  rotation must be an auditable event, not a silent restart side effect.
* ADR-0010 precedent: execution permits already use pinned verifier keys with `key_epoch` rotation
  and a kill switch. The evidence chain deserves the same shape.

## Considered Options

1. **Status quo** — ephemeral per-process keys, verify out of band. Rejected: every restart breaks
   verification of records signed before it; "out of band" has no owner.
2. **One long-lived key on PC 1** — simplest, but rotation (compromise, expiry) has no mechanism,
   and revocation is impossible without a second mechanism.
3. **Versioned key bundles distributed from PC 1 (chosen)** — PC 1 owns key generation and publishes
   a bundle per key; verifiers pin the bundle set; rotation = new bundle with a higher `key_epoch`;
   revocation = dropping the bundle. Mirrors ADR-0010.

## Decision

* PC 1 generates the evidence signing key (never copied off) and publishes a **signer key bundle**:
  `{"bundle_version": 1, "algorithm": "Ed25519", "kid": "rex-evidence-epoch-<n>", "key_epoch": <n>,
  "public_key_pem": "..."}` — implemented as `rex_service_kit.evidence.signer_public_key_bundle`.
* Verifiers pin the current bundle set and use `rex_service_kit.evidence.verify_with_bundle(record,
  bundle)`. A record whose `signer_kid` matches no pinned bundle does **not** verify.
* `kid`s follow `rex-evidence-epoch-<n>`; `key_epoch` increases monotonically per rotation, exactly
  like permit keys. Old-epoch bundles may stay pinned during a rotation grace window, and the
  epoch claim binds to the matching bundle's epoch (the #250 fix applies verbatim).
* The bundle set is distributed with the deployment (a k3s ConfigMap/Secret mounted read-only) and
  is part of the backup/restore drill's evidence class: an operator restores the bundle set together
  with the evidence table.
* Dev/test signers keep ephemeral keys with the `rex-dev-evidence` kid; the API's evidence route
  refuses dev-kid records when production pins are configured (same fail-closed posture as #266).

## Consequences

* Good: signer restarts stop breaking verification; rotation and revocation become one-bundle
  operations; the evidence chain's trust root is inspectable (which bundles were pinned when).
* Good: the restore drill can verify restored evidence against the restored bundle set.
* Bad: one more deployment artifact to manage (the bundle set) — mitigated by the drill covering it.
* Neutral: today's dev wiring is unchanged; production wiring (PC 1 flow) lands with the egress
  proxy work, before evidence volume makes migration painful (the issue's stated deadline).

## Validation

* `tests/security/test_evidence_key_distribution.py` — bundle round-trip, kid-binding refusal,
  malformed/unsupported bundles raise `EvidenceError`, rotation with two bundles verifies both
  epochs and refuses a third-party kid.
