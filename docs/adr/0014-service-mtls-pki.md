---
status: accepted
date: 2026-12-10
decision-makers: affan80 (owner approved the plan and PKI direction in issue #47 comment on 2026-12-08: cert-manager + trust-manager for K3s, ephemeral OpenSSL CA for local Compose tests)
issue: "#47"
---

# Use cert-manager + trust-manager for service mTLS, with an ephemeral OpenSSL CA for local tests

## Context and Problem Statement

REX services on PC 1 and workers on PC 2 must communicate over mutual TLS. The broker (NATS, [ADR-0008](0008-message-broker.md)) already requires `verify_and_map` in production: a worker's certificate IS its identity. The identity provider ([ADR-0013](0013-keycloak-oidc-identity-provider.md)) handles application-level authentication; mTLS is a separate transport-identity layer that neither replaces nor is replaced by OIDC. This ADR selects the PKI that issues, rotates and distributes the certificates for that mTLS. It does not deploy the PKI to the lab (the PCs are offline; [#97](https://github.com/affan80/REX/issues/97) owns deployment).

## Decision Drivers

* **Rule 11:** vetted crypto only, no custom schemes. The PKI must use standard X.509 and TLS; no bespoke signing or handshake code.
* **Rule 14:** Apache-2.0 and a locked supply chain. Every deployed component must be on the owner-approved licence allowlist.
* **Rule 3:** deny by default. Plaintext and wrong-cert connections must be refused at the TLS layer, not by application code.
* **Rule 9:** no secrets in code or commits. No production CA private key, leaf key or certificate is ever committed. Local development uses an ephemeral, short-lived CA generated at test time.
* **ADR-0008 condition 1:** the NATS client listener is mTLS-only with `verify_and_map` in production; no password, token or `no_auth_user` identities.
* **Sole maintainer, offline lab PCs:** local development must not require PC 1, PC 2 or PC 3. Production deployment is deferred to [#97](https://github.com/affan80/REX/issues/97).

## Considered Options

* **cert-manager + trust-manager** on Kubernetes (K3s): cert-manager issues leaf certificates from a CA; trust-manager distributes the CA bundle to every namespace. Native to the planned K3s environment.
* **SPIRE / SPIFFE X.509-SVIDs:** an agent on every node attests workload identity and issues short-lived SVIDs through the Workload API. Strong workload identity, but requires a SPIRE server and agent deployment.

### Licence compatibility

Both candidates were checked against the REX dependency licence policy on 2026-12-10:

| Candidate | Published project licence | Apache-2.0 compatibility | Source |
|---|---|---|---|
| cert-manager | Apache-2.0 | Direct match | [cert-manager repository](https://github.com/cert-manager/cert-manager) |
| trust-manager | Apache-2.0 | Direct match | [trust-manager repository](https://github.com/cert-manager/trust-manager) |
| SPIRE | Apache-2.0 | Direct match | [SPIRE repository](https://github.com/spiffe/spire) |

This is a project-level licence check. Before deploying any image, the exact digest and its third-party notices must pass REX's normal image and dependency licence checks ([#27](https://github.com/affan80/REX/issues/27)).

## Decision Outcome

Chosen option: **cert-manager + trust-manager** for the planned K3s environment, with a separately generated ephemeral OpenSSL CA for local Compose tests.

cert-manager and trust-manager are native to Kubernetes: cert-manager issues leaf certificates from a `Certificate` resource, renewing them before expiry; trust-manager collects the CA bundle and distributes it as a `ConfigMap` to every namespace. This fits the planned K3s lab ([#97](https://github.com/affan80/REX/issues/97)) with the fewest moving parts for a sole maintainer. SPIRE's per-node agent and server deployment are a heavier operational burden that the lab does not yet need; SPIRE's workload-attestation model can be revisited if REX's trust model grows beyond certificate identity.

The decision holds only with the **conditions** below.

### Consequences

* Good, because cert-manager + trust-manager are Apache-2.0, widely deployed, and integrate natively with K3s.
* Good, because leaf certificates are short-lived and auto-renewed; no long-lived service certificate to rotate manually.
* Good, because `verify_and_map` uses the certificate's subject/identity as the NATS identity, so transport identity and application identity are unified at the broker.
* Bad, because cert-manager's CA issuer does not rotate the CA automatically; CA rotation and root-rotation are manual operations (condition 6).
* Bad, because trust overlap during CA rotation requires care: the old and new CA bundles must both be trusted until every leaf from the old CA has expired or been replaced.
* Neutral, because SPIRE's stronger workload attestation is not needed for REX's current trust model, but may be revisited.

### Identity model

1. **Service identity:** each service and worker gets a certificate with a SAN URI (`spiffe://rex.dev/service/<name>`) or DNS name (`<name>.rex.svc.cluster.local`) that identifies it. The NATS `verify_and_map` configuration maps the verified certificate identity to a permissions account (ADR-0008 conditions 1 and 2).
2. **No shared service certificate:** every service gets its own certificate. No shared "rex-services" certificate that all services use.
3. **Short leaf lifetime:** leaf certificates are valid for 24 hours (configurable per `Certificate` resource) and renewed at ~2/3 of their lifetime by cert-manager.
4. **CA lifetime:** the production CA is valid for 1 year, rotated manually (condition 6). The dev CA is ephemeral (generated at test time, never persisted).
5. **No private keys committed:** no production CA key, leaf key or certificate is ever committed to the repository. The dev CA and dev leaf certificates are generated at test time in a temp directory and destroyed when the test ends.

### Local development

For local Compose tests and `tests/security/test_mtls.py`, an ephemeral CA and leaf certificates are generated at test time using the system's `openssl` CLI. The CA key and leaf keys live only in a temp directory for the duration of the test and are never written to the repository. This lets the tests prove real TLS handshake semantics (plaintext rejected, wrong-cert rejected, no-client-cert rejected, wrong-identity rejected) without Docker or a running K3s cluster.

## Binding conditions

1. **No plaintext fallback.** Every internal listener that carries REX traffic (NATS client listener, service-to-service HTTP) must require mTLS. There is no `plaintext: true` or `insecure: true` option for production. The dev stack may use password auth for the NATS client listener (as today) because the dev stack runs on localhost only; production mTLS is enforced by the K3s deployment ([#97](https://github.com/affan80/REX/issues/97)).
2. **`verify_and_map` for NATS.** In production, the NATS client listener uses `tls { verify_and_map: true }` with no `no_auth_user`. A client without a trusted certificate is rejected at the TLS handshake. The certificate identity maps to a NATS account and permissions (ADR-0008 conditions 1 and 2).
3. **TLS minimum version 1.2.** TLS 1.0 and 1.1 are disabled. TLS 1.3 is preferred; TLS 1.2 is the floor.
4. **No custom crypto.** All certificate generation, signing and verification uses standard X.509, TLS and the vetted PKI tooling (cert-manager, trust-manager, OpenSSL). No bespoke signing code, no custom handshake, no self-implemented certificate verification (rule 11).
5. **Certificate reload without restart.** Services must reload their TLS certificates when they change, without a full process restart. In K3s, this is handled by trust-manager updating the `ConfigMap` and the service watching for changes; in the dev tests, the test regenerates certificates per run.
6. **CA rotation is a manual, documented operation.** cert-manager's CA issuer does not rotate the CA automatically. CA rotation is a documented runbook: generate a new CA, add it to the trust bundle (trust-manager), wait for all leaves to renew, then remove the old CA. Trust overlap (both CAs trusted simultaneously) is required during the transition.
7. **Revocation and compromise response.** If a leaf certificate is compromised, it is revoked by shortening its lifetime (the default 24-hour lifetime limits the window) and by rotating the CA if the CA itself is compromised. OCSP and CRL are not used (short leaf lifetimes make them unnecessary for REX's scale).
8. **Expiry monitoring.** cert-manager emits `CertificateRequest` events and Prometheus metrics for renewal failures. The owner monitors these; a renewal failure that is not resolved within 12 hours is an incident.
9. **No production secrets in the repository.** No production CA key, leaf key, or certificate is ever committed. The `check_repo_files.py` guard rejects files that look like private keys. The dev CA and dev leaves are generated at test time and never written to a tracked path.

### Confirmation

* `tests/security/test_mtls.py` generates an ephemeral CA and leaf certificates at test time using `openssl`, starts a real TLS server (Python `ssl` + `asyncio`), and asserts:
  - a trusted client with a valid certificate connects successfully
  - a plaintext connection (no TLS) is rejected
  - a TLS connection without a client certificate is rejected
  - a TLS connection with a certificate from an unrelated CA is rejected
  - a TLS connection with a valid certificate but wrong SAN/identity is rejected
* `docs/architecture/service-conventions.md` documents the mandatory mTLS policy, TLS minimum version, certificate reload requirement, and fail-closed behavior.
* `docs/security/threat-model.md` references this ADR in the B3 (PC 1 to PC 2) transport security row.
* `scripts/check_repo_files.py` continues to reject private-key-like files in the repository.

## Pros and Cons of the Options

### cert-manager + trust-manager

* Good, because native to Kubernetes/K3s: `Certificate` and `Bundle` resources are declarative and version-controlled.
* Good, because leaf certificates are short-lived and auto-renewed.
* Good, because trust-manager distributes the CA bundle to every namespace without manual `ConfigMap` copying.
* Good, because Apache-2.0, on the allowlist.
* Neutral, because requires cert-manager and trust-manager to be installed on the cluster (a one-time Helm install).
* Bad, because the CA issuer does not rotate the CA automatically; CA rotation is manual.
* Bad, because trust overlap during CA rotation requires careful sequencing.
* Licence: Apache-2.0 -- allowed by `docs/security/dependency-licenses.md`.

### SPIRE / SPIFFE X.509-SVIDs

* Good, because strong workload attestation: the agent verifies the workload's identity before issuing an SVID.
* Good, because very short SVID lifetimes (minutes) limit the compromise window further than cert-manager's 24-hour leaves.
* Good, because the SPIFFE trust domain is a clean identity model.
* Neutral, because Apache-2.0, on the allowlist.
* Bad, because requires a SPIRE server and an agent on every node: more moving parts for a sole maintainer.
* Bad, because the agent must be installed and configured on every node before workloads can get SVIDs.
* Bad, because K3s integration is less native than cert-manager (which uses standard K8s resources).
* Licence: Apache-2.0 -- allowed by `docs/security/dependency-licenses.md`.

## More Information

* [cert-manager documentation](https://cert-manager.io/docs/) (accessed 2026-12-10)
* [trust-manager documentation](https://cert-manager.io/docs/trust-manager/) (accessed 2026-12-10)
* [SPIRE documentation](https://spiffe.io/docs/latest/spire-about/) (accessed 2026-12-10)
* [NATS TLS documentation](https://docs.nats.io/running-a-nats-service/configuration/securing_nats) (accessed 2026-12-10)
* Owner approval: [issue #47 comment](https://github.com/affan80/REX/issues/47#issuecomment) (2026-12-08)
* Related ADRs: [ADR-0008](0008-message-broker.md) (NATS mTLS), [ADR-0013](0013-keycloak-oidc-identity-provider.md) (OIDC identity is separate from mTLS)
