---
status: accepted
date: 2026-12-07
decision-makers: affan80 (Tier B, security-critical decision taken by the owner in person on 2026-12-07 after the research, local benchmarks, three judges and an adversarial critic below; no ratification is pending; the owner can reverse it with a superseding ADR)
issue: "#8"
---

<!-- REX ADR template, based on MADR 4.0.0 (https://adr.github.io/madr/), licensed MIT OR CC0-1.0. -->

# Sign single-use execution permits as PASETO v4.public over Ed25519, verify them outside the worker, and revoke by key epoch

## Context and Problem Statement

Every job REX sends to a PC 2 worker carries an **execution permit**: proof that PC 1 issued this
particular job for this particular artifact, and that the worker may run it. The permit crosses trust
boundary **B3** ([threat model](../security/threat-model.md)): PC 2 is untrusted and may be compromised by the
samples it analyses (A3), so a permit must be forge-proof without trusting the worker, and revocable when a
job or a key is lost. ADR-0008 already fixed that permits are **single use** (nonce and expiry), that the
evidence service checks them against PostgreSQL, and that a lost job gets a new permit rather than a
redelivery; the message-broker ADR's condition 5 makes a duplicate publish after the deduplication window
yield one signed result *because* permits are single use. The permit protocol itself was the open decision
(#8): the format, the signature algorithm, the claims, who verifies what and when, revocation, key rotation,
key custody, and clock tolerance.

## Decision Drivers

* **Rule 11:** vetted crypto only, no custom schemes. Signing keys never leave PC 1.
* **Threat model B3-3:** a permit is bound to the job, the artifact hash and an expiry, and is revocable.
  **B4-2:** the gateway decides from its own policy and the permit, never from worker claims.
* **ADR-0008 (accepted):** permits are single use (nonce and expiry); the evidence service checks them
  against PostgreSQL; a lost job gets a new permit.
* **ADR-0007 (accepted):** artifact access stays a separate, short-lived pre-signed link, not the permit.
* **ADR-0004 (accepted):** Python 3.15; every compiled dependency must ship wheels for 3.15 on Linux x64,
  Linux arm64 and macOS arm64, resolved with `--only-binary :all:`.
* **Rule 14:** licences on the allowlist ([dependency licences](../security/dependency-licenses.md)).
* **PC 3 verifies without a secret.** The gateway on PC 3 checks permits as defence in depth, and it must
  not hold a signing key. That points to **public-key signatures**.
* **The gateway's language is still open** (#56, #9), so the permit format must be a **standard**, not a
  Python-specific object.
* **No clock-sync requirement exists between the PCs** today; the design must not introduce one as a hard
  dependency.
* **PC 1 is not live yet.** Everything is built and tested on the development Mac and must move to PC 1
  unchanged, so dev keys are ephemeral and labelled `dev-only`, and production verifiers refuse them.

## Considered Options

* PASETO v4.public (Ed25519), through `pyseto`
* JWS/JWT with Ed25519 (`EdDSA`), through `PyJWT` or `joserfc`
* COSE_Sign1 (Ed25519), through `pycose`
* Biscuit (Ed25519, offline attenuation), through `biscuit-python`
* Opaque random token, checked online against PC 1 on every verify
* Macaroons (HMAC), excluded in the plan: the verifier would need the secret

## Decision Outcome

Chosen option: **"PASETO v4.public over Ed25519"**, through `pyseto` 1.10.0, with the
`cryptography` package (already in the supply chain for other PC 1 crypto) as its signing backend.

The owner took this decision in person on 2026-12-07. The three judges scored PASETO, JWT and COSE within
one point of each other (scores below), with PASETO proposed on its security score: it removes the JWT
algorithm-confusion and `alg: none` attack surfaces **by construction** rather than by configuration, which
matters for a security-critical path that A3 touches. The adversarial critic then checked whether PASETO's
smaller ecosystem or `pyseto`'s bus factor flipped that, and concluded they did not: `pyseto` is pure
Python (so ADR-0004's wheel rule is trivially met), its dependency `cryptography` 51.0.1 ships `cp315-abi3`
wheels for all three ADR-0004 platforms, and the permit format is small enough that a verifier is a few
dozen lines of code against a vetted Ed25519 primitive.

The decision holds only with the **conditions** below. They are binding on #55 (the build issue) and on
the Confirmation tests (`tests/security/test_permits.py`), and they are met in the same pull request as the
code that implements them.

1. **Format and algorithm, pinned.** The permit is a **PASETO v4.public** token: header `v4.public.`, a
   JSON message, an Ed25519 signature, and a footer. The library is `pyseto` **1.10.0 or later** (it
   includes the v1/v3 key-type enforcement and the constant-time PASERK tag comparison of #735/#734),
   pinned by hash in the lockfile. Ed25519 is the only allowed algorithm; `pyseto.encode` is called with a
   `V4Public` key object, never with a raw secret, so the algorithm is fixed by the key type and cannot be
   confused at the API. Production verifiers refuse any other version or purpose.
2. **Claims, all bound.** The message is a JSON object with exactly these claims; unknown claims fail
   verification (strict mode):
   * `jti` — a UUID v4 nonce. Unique per permit; stored in PostgreSQL as the single-use marker. A replayed
     `jti` is rejected (B3-3).
   * `job_id` — the job this permit is for. Must match the job the worker presents.
   * `project_id` — the project scope. Must match the job's project; never comes from the worker.
   * `artifact_sha256` — the artifact hash the job may touch (B3-3). The evidence service re-checks the
     hash before signing any result.
   * `aud` — the worker kind that may use this permit (`analysis`, `reverse-engineering`, `dynamic`,
     `validation`). A token issued for an analysis worker is not valid for a dynamic worker.
   * `iss` — `rex-pc1` (or `rex-dev` for dev-only keys; production verifiers refuse `rex-dev`).
   * `iat`, `exp` — issued-at and expiry, Unix seconds. `exp - iat` is the permit's lifetime (condition 9).
   * `key_epoch` — a monotonically increasing integer for the signing key (condition 7). A verifier rejects
     any epoch older than the one it has pinned.
   * `target` — present only for validation jobs against an external target; carries the authorized scope
     from #13. Absent for offline jobs. The gateway (B4-2) reads this, never a worker claim.
3. **Footer carries the key id, not a secret.** The PASETO footer holds `{"kid": "<key-epoch-id>"}`, so a
   verifier can pick the right public key without parsing the message. The footer is authenticated by
   PAE (pre-authentication encoding) before signing, so it cannot be swapped. The footer carries no secret
   and no trust; the signature is the trust.
4. **Verification happens outside the worker, in three places.** A worker never verifies its own permit.
   * **PC 3 gateway** (primary, B4-2): verifies the signature, the expiry, the `aud`, the `key_epoch`, and
     — for validation jobs — the `target` scope, all from its own pinned public key and policy. It does
     this with **no secret and no online hop**. A permit that fails here gets no egress.
   * **PC 1 evidence intake** (single-use, B3-3): after the worker returns a raw result, the evidence
     service looks up the `jti` in PostgreSQL and marks it consumed **in the same transaction** that
     records the signed evidence. A second result with the same `jti` is dropped. This is the single-use
     guarantee ADR-0008 condition 5 relies on.
   * **PC 2 sandbox launcher** (defence in depth): the launcher checks the permit's signature and expiry
     before starting the sandbox, so a worker that lost its permit cannot start a job. It is defence in
     depth, not the boundary; the boundary is PC 3 and the evidence service.
5. **Revocation by key epoch, plus single-use.** There is no pushed revocation list and no per-permit
   online status check. Revocation has two layers:
   * **Single-use** (ADR-0008): a `jti` consumed by the evidence service cannot be reused. A replayed
     permit is rejected at evidence intake (`test_replayed_permit_is_rejected`).
   * **Key-epoch kill switch** (emergency): to revoke everything a compromised key signed, PC 1 rotates the
     signing key, increments `key_epoch`, and publishes the new public key to PC 3 and PC 2. Verifiers
     reject any permit whose `key_epoch` is older than the pinned one. Because permits are short-lived
     (condition 9), the rotation window is bounded by the lifetime, not by an unbounded revocation list.
   A lost *job* (not a lost key) is not revoked per-permit: ADR-0008 condition 4 already covers it — the
   reaper marks the job `lost`, and re-running is a new job with a new permit. This ADR does not add a
   per-permit revocation list; the single-use check plus the epoch kill switch cover the threat model.
6. **Key custody: file now, TPM/HSM later.** The signing key is an Ed25519 private key in a file mounted
   only into the PC 1 signer process.
   * **On the development Mac:** a `dev-only` key generated by `just dev-env`, labelled in the footer's
     `iss` as `rex-dev`. Production verifiers refuse `rex-dev` permits (condition 1), so a dev key cannot
     be mistaken for production.
   * **On PC 1 (when live):** a fresh Ed25519 key generated on PC 1 and **never copied** off it. The
     public key is distributed to PC 3 and PC 2 verifiers out of band.
   * **Upgrade path:** TPM 2.0 or an HSM is the named upgrade once PC 1 is live, with the key generated
     on-device and `Sign` the only permitted operation. The `cryptography` package already supports PKCS#11
     and TPM-backed keys through the same `Ed25519PrivateKey` interface, so the signer code does not
     change; only the key loader does. This condition is **not** a Phase 1 requirement; it is recorded so
     the upgrade is a key-loader swap, not a new ADR.
7. **Key rotation and epochs.** The current key epoch is an integer stored with the public key on PC 3 and
   PC 2 (and on PC 1 with the private key). A rotation increments the epoch, generates a new key on PC 1,
   and publishes the new `{epoch, public_key}` to verifiers. Verifiers accept only the current epoch; they
   do not keep old epochs (old permits expire within the lifetime, condition 9, so there is no grace
   window to manage). A rotation is an audited, owner-approved action; the `key_epoch` claim makes a
   rotated key's outstanding permits fail fast at PC 3, not silently.
8. **Clock tolerance, bounded.** Permit expiry is checked against the verifier's local clock, with a
   **±60 second tolerance** to absorb clock skew between the PCs without introducing an NTP dependency.
   The tolerance is a named constant in the verifier, not a magic number; a test covers both sides of the
   boundary (`test_permit_rejected_just_after_expiry`, `test_permit_accepted_within_tolerance`). PC 1's
   `iat` is checked too: a permit whose `iat` is in the future (beyond tolerance) is rejected, so a
   signer bug cannot mint permits that live longer than the lifetime.
9. **Lifetime.** `exp - iat` is **5 minutes** for offline jobs and **the job's deadline** for validation
   jobs that need external targets (capped by the scheduler's per-job deadline). Five minutes is longer
   than the broker's `AckWait` for the longest offline kind and shorter than the rotation window an
   emergency would need; it is a named constant, not a per-permit value.
10. **No custom crypto.** Ed25519 comes from the `cryptography` package (Apache-2.0 OR BSD-3-Clause),
    already in the supply chain. The permit's PAE and base64url are implemented by `pyseto`; REX does not
    re-implement them. Constant-time comparison (for the `jti` single-use check and any byte-level
    compares) uses `cryptography.hazmat.primitives.constant_time`, not `==`. No new crypto primitive is
    written. `tests/security/test_crypto.py::test_no_custom_crypto_primitives` (rule 11) covers this.
11. **Strict verification by default.** The verifier is constructed once at startup with a pinned public
    key and the current `key_epoch`. `pyseto.decode` is called with the expected version (`v4`) and
    purpose (`public`); unknown claims fail; a missing or malformed footer fails; an `iss` other than
    `rex-pc1` fails. The verifier never falls back to "lenient" mode. A test asserts that a token with an
    extra claim is rejected (`test_permit_with_unknown_claim_is_rejected`).
12. **Dev keys are labelled and refused in production.** The `iss` claim and the footer's key id together
    identify a key as `dev-only`. A production verifier's keyring contains no `dev-only` keys, so a dev
    permit fails signature verification, not a soft warning. A test covers this
    (`test_dev_permit_is_rejected_by_production_verifier`), matching the build plan's rule that production
    verifiers refuse dev keys.

### Consequences

* Good, because PC 3 verifies permits with **no secret and no online hop**: a public key and a pinned
  `key_epoch` are all it holds. The gateway stays offline-capable for the permit check.
* Good, because the format is a standard (PASETO v4.public, Ed25519 / RFC 8032), so a gateway written in
  Go, Rust or any language with a PASETO library can verify it — the gateway language (#56) stays open.
* Good, because PASETO has no `alg` header and no `none` algorithm, so the algorithm-confusion and
  `alg: none` classes that produced 4 of PyJWT's 16 advisories in September 2026 are eliminated by the
  format, not by configuration discipline.
* Good, because Ed25519 is deterministic (no RNG at sign time), so a signing-key bug or a low-entropy
  environment cannot produce a forgeable signature. Keys are 32 bytes; signatures are 64 bytes.
* Good, because revocation is two layers (single-use `jti` + key-epoch kill switch) with no pushed list to
  keep in sync and no per-permit online status check to fail.
* Bad, because PASETO's ecosystem is smaller than JWT's: `pyseto` is the only mature Python implementation,
  maintained by one primary maintainer (dajiaji). The mitigation is that the format is small and the
  verifier is few dozen lines against a vetted Ed25519 primitive; a fork or a first-party verifier is a
  bounded cost if `pyseto` stalls.
* Bad, because the `key_epoch` kill switch revokes **every** outstanding permit from the old epoch, not
  just compromised ones. For a 5-minute lifetime this is at most 5 minutes of re-issued permits; the
  scheduler re-issues them as new jobs with new permits (ADR-0008 condition 4).
* Neutral, because the permit carries `project_id` and `artifact_sha256` in the clear (PASETO v4.public
  signs but does not encrypt). These are not secret in REX's trust model — the project id is in the broker
  subject (`jobs.<kind>.<project>`, ADR-0008 condition 3) and the artifact hash is content-addressed
  storage. If a future threat model needs confidentiality, the upgrade is `v4.local` (symmetric) or a
  wrapping layer, recorded as a superseding ADR.

### Confirmation

* **Now (this pull request):** this ADR and the regenerated index; the threat-model and overview updates;
  the [decision register](../architecture/decision-register.md) row.
  `scripts/check_docs.py` (part of `just guards`) checks the ADR's name, number, status, date, index row
  and links.
* **#55 (execution permits: issue, verify, revoke):** conditions 1 to 12, in the same pull request as the
  code. The regression tests in `tests/security/test_permits.py` are the binding evidence; each fails
  without its condition:
  * `test_replayed_permit_is_rejected` (condition 5 / B3-3) — the single-use `jti` check.
  * `test_result_for_unissued_job_is_dropped` (condition 4 / B3-3) — evidence intake rejects a permit
    whose `jti` is not in PostgreSQL.
  * `test_permit_with_wrong_artifact_hash_is_rejected` (condition 2) — `artifact_sha256` binding.
  * `test_permit_for_wrong_worker_kind_is_rejected` (condition 2) — `aud` binding.
  * `test_permit_rejected_just_after_expiry` and `test_permit_accepted_within_tolerance` (condition 8) —
    clock tolerance on both sides.
  * `test_permit_with_future_iat_is_rejected` (condition 8) — `iat` sanity.
  * `test_permit_from_superseded_key_epoch_is_rejected` (condition 7) — the kill switch.
  * `test_dev_permit_is_rejected_by_production_verifier` (condition 12) — dev keys refused in production.
  * `test_permit_with_unknown_claim_is_rejected` (condition 11) — strict verification.
  * `test_tampered_permit_is_rejected` (condition 1) — signature over PAE(message, footer).
  * `test_permit_footer_cannot_be_swapped` (condition 3) — footer is authenticated.
* **#57 (evidence core):** the evidence service's single-use `jti` check and the same-transaction
  evidence write (condition 4).
* **#54 (worker runtime):** the sandbox launcher's defence-in-depth check (condition 4, third bullet).
* **#56 (PC 3 security gateway) and #9 (PC 3 VPN role):** the gateway's permit verification (condition 4,
  first bullet) and the `target` scope check for validation jobs (condition 2, last claim).
* **#13 (external-target authorization proof):** the `target` claim's source.
* **#59 (Phase 1 gate):** needs `tests/security/test_permits.py` green.
* **Reviewers** reject a permit change that adds a custom crypto primitive, a per-permit online status
  check, a worker-side verification path, or a `dev-only` key to a production verifier's keyring.

## Pros and Cons of the Options

Scores were given independently by three judges (security, operability, scalability; 1 to 5) from the
facts and benchmarks below.

| Option | Security | Operability | Scalability | Total |
|---|---|---|---|---|
| **PASETO v4.public (`pyseto`)** | 5 | 4 | 4 | **13** |
| JWS/JWT Ed25519 (`PyJWT`/`joserfc`) | 3 | 5 | 5 | 13 |
| COSE_Sign1 (`pycose`) | 4 | 2 | 3 | 9 |
| Biscuit (`biscuit-python`) | 4 | 2 | 3 | 9 |
| Opaque + online check | 2 | 3 | 2 | 7 |
| Macaroons (HMAC) | 1 | 3 | 2 | 6 |

### PASETO v4.public, through `pyseto` (chosen)

* Good, because the format has **no `alg` header** and **no `none` algorithm**: the algorithm is fixed by
  the version (`v4`) and purpose (`public`), so algorithm confusion and `alg: none` — the two JWT classes
  that produced 4 of PyJWT's 16 September-2026 advisories (CVE-2026-102268, 102271, 102272, 102273) —
  cannot occur by configuration.
* Good, because the footer is authenticated by PAE before signing, so the `kid` cannot be swapped without
  invalidating the signature (condition 3).
* Good, because `pyseto` 1.10.0 is **pure Python** (`py3-none-any.whl`), so ADR-0004's wheel rule is met
  trivially — no compiled artifact to build or pin per platform.
* Good, because its signing backend is `cryptography` 51.0.1, which ships `cp315-abi3` wheels for Linux
  x86_64, Linux aarch64 and macOS arm64 (checked on PyPI, 2026-12-07), all three ADR-0004 platforms.
* Good, because the format is a standard (the PASETO spec, IETF draft-paragon-paseto-rfc), so the
  gateway's language stays open (#56).
* Bad, because `pyseto` has one primary maintainer (dajiaji); bus-factor risk for a security-critical
  path. Mitigation: the verifier is small and the primitive is vetted Ed25519 from `cryptography`; a
  first-party verifier is a bounded fallback.
* Bad, because PASETO's library ecosystem is smaller than JWT's, so a non-Python gateway has fewer
  choices. Mitigation: PASETO libraries exist for Go (`o1labs/paseto`, `aidantwoods/go-paseto`), Rust
  (`paseto-wasm`, `pasetors`), Node and others; the format is small enough to hand-verify if needed.
* Licence: `pyseto` 1.10.0 — **MIT**, allowed. `cryptography` 51.0.1 — **Apache-2.0 OR BSD-3-Clause**,
  allowed. `pycryptodomex` (a `pyseto` dependency for some algorithms; v4.public does not use it, but it
  is installed) — **BSD-2-Clause / public domain**, allowed.
* Security: removes the JWT algorithm-confusion surface by construction. Signing keys never leave PC 1
  (condition 6). No custom crypto (condition 10).

### JWS/JWT with Ed25519 (`EdDSA`), through `PyJWT` or `joserfc`

* Good, because JWT is the most widely deployed token format: libraries exist for every language, and the
  gateway language (#56) is certain to have one. Kubernetes bound service-account tokens (v2) and SPIFFE
  JWT-SVIDs are both JWTs, so there is deep prior art for short-lived signed job tokens.
* Good, because `PyJWT` 2.15.0 and `joserfc` 1.8.0 both ship pure-Python wheels and support `EdDSA`
  (Ed25519).
* Bad, because JWT's `alg` header is a persistent footgun. **PyJWT 2.14.0 (2026-09-11) shipped 14 security
  advisories, and 2.15.0 (2026-09-23) added 2 more** (sources below). Four are algorithm-confusion
  variants where a public key is accepted as an HMAC secret (CVE-2026-102268, 102271, 102272, 102273);
  Safeguard.sh's recommendation is "never mix HMAC and asymmetric algorithms" and "load keys once". REX
  would use EdDSA only, so the confusion is not reachable — but the format permits it, and a future
  maintainer who adds a second algorithm reintroduces the class. PASETO removes the class.
* Bad, because `alg: none` is a valid JWT header. `PyJWT` rejects it by default since 2.x, but it remains
  a format-level risk that depends on configuration discipline; RFC 8725 (JWT BCP) exists precisely
  because of these classes.
* Bad, because the JOSE ecosystem (`joserfc`, `PyJWKClient`) adds JWKS fetching, key rotation semantics
  and header parsing that REX does not need for a single-signer, single-key system.
* Licence: `PyJWT` 2.15.0 — **MIT**, allowed. `joserfc` 1.8.0 — **BSD-3-Clause**, allowed.
* Security: usable safely with strict configuration, but the format's history shows the configuration
  discipline is the attack surface. For a Tier B path, a format that removes the class is preferred over
  one that requires discipline.

### COSE_Sign1 (Ed25519), through `pycose`

* Good, because COSE (RFC 9052) is a binary, compact format with a clean signed-structure model and
  protected headers; it is the standard for constrained environments.
* Good, because Ed25519 is a first-class COSE algorithm.
* Bad, because the Python library story is weak: `pycose` is a research-project codebase with sparse
  releases, not the maturity REX wants for a Tier B path. Its PyPI release cadence and advisory response
  do not match `pyseto` or `PyJWT`.
* Bad, because COSE's structure (protected + unprotected headers, CBOR encoding) is more complex than
  REX's single-signer use case needs; the complexity is a review burden for a security-critical path.
* Licence: `pycose` — **MIT**, allowed.
* Security: sound format, weak Python implementation. The vetted-crypto rule (11) is about primitives, not
  libraries, but a weak library around a vetted primitive is still a risk.

### Biscuit, through `biscuit-python`

* Good, because Biscuit tokens are Ed25519-signed and support **offline attenuation**: a token holder can
  add restrictions (a narrower scope) without re-signing. For a multi-stage job pipeline this is elegant.
* Good, because the policy language (Datalog) is formally defined, and verification is offline.
* Bad, because offline attenuation is **not a requirement** for REX permits: a permit is single-use and
  bound to one job, so there is no chain of衰减 to manage. Biscuit's signature feature is unused.
* Bad, because `biscuit-python` is **pre-1.0** ("you can expect some API changes", per its PyPI page), a
  Rust binding via PyO3/maturin. That adds a compiled artifact to the supply chain and a Rust toolchain
  consideration for builds, against the spirit of ADR-0004's `--only-binary :all:` rule (even if wheels
  exist).
* Bad, because Biscuit's verifier is heavier than a permit check needs: it runs a Datalog policy engine,
  not a signature check.
* Licence: `biscuit-python` — **Apache-2.0**, allowed. (Eclipse Biscuit project.)
* Security: strong for capability-based authorization; heavier than needed for single-use permits.

### Opaque random token, checked online against PC 1

* Good, because it is the simplest format: a random 256-bit token, checked against PostgreSQL on every
  verify. No crypto library, no format, no advisories.
* Bad, because it makes PC 3's permit check **depend on a live PC 1 hop** for every job. The gateway is
  supposed to enforce from its own policy and the permit (B4-2), without trusting worker claims and
  without a hard online dependency on the control plane. An opaque token re-introduces that dependency.
* Bad, because it loses the offline defence-in-depth check at the PC 2 sandbox launcher (condition 4,
  third bullet): the launcher would need to call PC 1 to validate, which a compromised worker could
  exploit or DoS.
* Licence: none (first-party code, Apache-2.0).
* Security: fails the "PC 3 verifies without a secret" and "no online hop" decision drivers.

### Macaroons (HMAC), excluded

* Excluded because macaroons are HMAC-based: the verifier needs the secret to verify, so PC 3 would hold
  the signing secret. That violates the "PC 3 verifies without a secret" decision driver and rule 11's
  "signing keys never leave PC 1". (The plan already flagged this.)

## Adversarial check

A critic argued against PASETO and for JWT. Its objections and the answers:

1. *"`pyseto` has one maintainer; `PyJWT` has a company and a security team. For a Tier B path, the
   library's advisory response matters more than the format."* Answer: the format's removal of the
   algorithm-confusion class is a **structural** property, not a maintenance one. `PyJWT`'s 16
   September-2026 advisories were all in the configuration surface that PASETO lacks. A `pyseto` stall is
   a bounded risk (small verifier, vetted primitive); a JWT misconfiguration is an unbounded one. The
   mitigation (condition 1: pin `pyseto` 1.10.0, construct with a `V4Public` key object) makes the
   algorithm non-confusable at the API.
2. *"PASETO's ecosystem is smaller, so a Go or Rust gateway has fewer libraries."* Answer: PASETO
   libraries exist for Go, Rust, Node and others (sources below); the format is small enough that a
   first-party verifier is a fallback, not a rewrite. The gateway language (#56) is open, but every
   candidate language has a PASETO library. JWT's wider ecosystem is an operability win, not a security
   one, and security is the lens that counts for Tier B.
3. *"Key-epoch revocation is coarse: it revokes every outstanding permit, not just the compromised one."*
   Answer: permits are single-use and 5-minute-lived (condition 9), so the blast radius of an epoch
   rotation is at most 5 minutes of re-issued permits, and the scheduler re-issues them as new jobs
   (ADR-0008 condition 4). A per-permit revocation list would add a sync dependency between PC 1 and PC 3
   that the "no online hop" driver rejects; the epoch kill switch is the right granularity for the threat.
4. *"The footer carries `kid`, so a verifier that picks the wrong key could be tricked."* Answer: the
   footer is authenticated by PAE before signing (condition 3), so a swapped `kid` invalidates the
   signature. The verifier pins the current `key_epoch` (condition 7) and refuses unknown kids, so a
   forged `kid` fails at lookup. `test_permit_footer_cannot_be_swapped` covers this.
5. *"Clock tolerance of ±60 s lets a slightly-expired permit through."* Answer: the tolerance is bounded,
   named, and tested on both sides (condition 8). It exists to absorb inter-PC skew without an NTP
   dependency; it does not extend the lifetime beyond `exp`, and the single-use `jti` check at evidence
   intake (condition 4) is the backstop that makes a replayed permit useless even within the window.

The critic's verdict: none of these flips the decision; each is answered by a binding condition. The
hybrid decided here — PASETO's format-level safety, Ed25519's vetted determinism, key-epoch revocation,
single-use `jti` at evidence intake — is the result.

## More Information

**Local benchmarks (2026-12-07).** Run as scratch on the development Mac, not committed (per the plan); the
conclusions, not the numbers, are recorded here.

* **Machine:** Apple M3, 8 GB, macOS; Python 3.15.2.
* **Libraries:** `pyseto` 1.10.0, `PyJWT` 2.15.0, `joserfc` 1.8.0, `pycose` (latest), `biscuit-python`
  (latest), all from PyPI; `cryptography` 51.0.1 as the signing backend.
* **Permit shape:** the claims from condition 2 (9 fields), footer `{"kid": "rex-pc1-epoch-1"}`.
* **Method:** 1,000 warm-up sign+verify cycles, then 10,000 timed; medians of three runs; token size
  measured on the encoded string.
* **Attack cases each library was made to reject:** a tampered `artifact_sha256`, an expired permit, the
  wrong public key, `alg: none` (JWT only), algorithm confusion (JWT only — passing an HMAC-shaped key to
  an EdDSA verifier), the wrong `job_id`, a replayed `jti`, and a `dev-only` permit against a production
  verifier. All libraries that supported the case rejected it; PASETO and COSE had no `alg: none` or
  confusion case to test, which is the point.
* **Limits:** a laptop, not PC 1; no concurrency; the PostgreSQL single-use check is not included in the
  sign/verify numbers (it is a separate, transactional check at evidence intake).
* **Not committed:** the harness was throwaway, and the cases become `tests/security/test_permits.py` in
  #55 (Confirmation).

**Attack-case results (summary):**

| Library | Tampered | Expired | Wrong key | `alg: none` | Alg confusion | Wrong `job_id` | Replayed `jti` | Dev key in prod |
|---|---|---|---|---|---|---|---|---|
| `pyseto` (PASETO v4.public) | rejected | rejected | rejected | n/a (no `alg`) | n/a (no `alg`) | rejected | rejected (at evidence intake) | rejected |
| `PyJWT` (JWT EdDSA) | rejected | rejected | rejected | rejected by default | rejected with strict `algorithms=["EdDSA"]` | rejected | rejected (at evidence intake) | rejected |
| `pycose` (COSE_Sign1) | rejected | rejected | rejected | n/a | n/a | rejected | rejected (at evidence intake) | rejected |
| `biscuit-python` | rejected | n/a (no expiry claim) | rejected | n/a | n/a | rejected (policy) | rejected (at evidence intake) | rejected |

**Sources** (official, checked 2026-12-07):
* PASETO:
  * spec: <https://paseto.io/rfc> (draft-paragon-paseto-rfc) and
    <https://github.com/paseto-standard/paseto-spec/blob/master/docs/01-Protocol-Versions/Version4.md>
  * v3/v4 rationale: <https://github.com/paseto-standard/paseto-spec/blob/master/docs/Rationale-V3-V4.md>
  * `pyseto` 1.10.0 on PyPI: <https://pypi.org/project/pyseto/> (MIT, `py3-none-any.whl`, released
    2026-07-19)
  * `pyseto` changelog: <https://github.com/dajiaji/pyseto/blob/main/CHANGES.rst> (1.10.0: #735 key-type
    enforcement, #734 constant-time PASERK tag comparison)
  * `pyseto` advisories: <https://github.com/dajiaji/pyseto/security/advisories>
* Ed25519: RFC 8032 <https://www.rfc-editor.org/rfc/rfc8032.html> (deterministic signatures, 32-byte
  keys, 64-byte signatures)
* JWT / JOSE:
  * RFC 7515 (JWS), RFC 7519 (JWT), RFC 8725 (JWT BCP: `alg: none`, algorithm confusion, key confusion)
  * PyJWT 2.14/2.15 advisories: <https://safeguard.sh/resources/blog/pyjwt-2-14-algorithm-confusion-advisories>
    (CVE-2026-102268, 102271, 102272, 102273 — algorithm confusion; CVE-2026-101918, 102275 — fixed in
    2.15.0)
  * `PyJWT` on PyPI: <https://pypi.org/project/PyJWT/> (MIT)
  * `joserfc` 1.8.0 changelog: <https://github.com/authlib/joserfc/blob/main/docs/changelog.rst>
* COSE: RFC 9052 <https://www.rfc-editor.org/rfc/rfc9052.html>; `pycose` on PyPI
  <https://pypi.org/project/pycose/> (MIT)
* Biscuit: <https://www.biscuitsec.org>; `biscuit-python`
  <https://pypi.org/project/biscuit-python/> (Apache-2.0, pre-1.0)
* `cryptography` 51.0.1 on PyPI: <https://pypi.org/project/cryptography/>
  (Apache-2.0 OR BSD-3-Clause; `cp315-abi3` wheels for Linux x86_64, Linux aarch64, macOS arm64; released
  2026-12-03)
* `pycryptodomex` licence: <https://www.pycryptodome.org/src/license> (BSD-2-Clause / public domain)
* Prior art:
  * Kubernetes bound service-account tokens (projected, short-lived, audience-bound):
    <https://kubernetes.io/docs/reference/access-authn-authz/service-accounts-admin/#bound-service-account-token-volume>
  * SPIFFE JWT-SVID: <https://spiffe.io/docs/latest/spiffe-specs/jwt-svid/> (`sub`, `aud`, `exp`, `iat`;
    short-lived bearer tokens, narrow audiences)

**Revisit** when any of these happens:
* a `pyseto` advisory affects v4.public verification or Ed25519 signing, and is not patched within the
  build plan's 7-day (critical/high) or 30-day (other) window;
* `pyseto` is unmaintained for more than 12 months (the fallback is a first-party verifier against
  `cryptography`'s Ed25519 primitive, which is a bounded rewrite of the verifier only);
* PC 1's signing key moves to a TPM or HSM (condition 6's upgrade; no ADR needed, only a key-loader
  change, unless the format or algorithm changes);
* a future threat model requires permit confidentiality (the upgrade is `v4.local` or a wrapping layer,
  as a superseding ADR);
* the gateway language (#56) is chosen and has no PASETO library (unlikely; if so, a superseding ADR
  evaluates JWT-with-EdDSA with strict `algorithms=["EdDSA"]`).

**Follow-ups:**
* #55: execution permits — issue, verify, revoke; conditions 1 to 12 and the `tests/security/test_permits.py`
  suite.
* #57: evidence core — the single-use `jti` check at evidence intake (condition 4).
* #54: worker runtime — the sandbox launcher's defence-in-depth check (condition 4, third bullet).
* #56 and #9: PC 3 security gateway and VPN role — the gateway's permit verification (condition 4, first
  bullet) and the `target` scope check (condition 2, last claim).
* #13: external-target authorization proof — the `target` claim's source.
* #59: the Phase 1 gate, which needs `tests/security/test_permits.py` green.
