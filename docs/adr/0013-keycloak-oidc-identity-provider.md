---
status: accepted
date: 2026-12-08
decision-makers: affan80 (owner selected Keycloak explicitly in the issue #3 decision discussion on 2026-12-08)
issue: "#3"
---

# Use Keycloak as the OIDC identity provider for users and service identities

## Context and Problem Statement

REX needs a standards-based identity provider for researcher and administrator login, plus distinct machine identities for control-plane services. The same identity architecture must work during local development and later in the three-PC lab, while the lab machines are currently offline. This ADR selects the identity provider and defines the integration and migration invariants; it does not deploy Keycloak or implement authentication.

REX is a public security-research platform. Authentication establishes identity, but it does not replace REX's own deny-by-default authorization checks, per-project access controls, or service-to-service transport security.

## Decision Drivers

* **Rule 3:** authorization is deny-by-default and checked per project and operation. OIDC authentication must not become an authorization shortcut.
* **Rule 9:** credentials and secrets must never be committed to code, tests, docs, issues, commits, logs or prompts.
* **Rule 10:** per-project isolation applies to user data and service access.
* **Rule 11:** vetted cryptography only; signing keys and execution-permit keys remain separate from identity-provider credentials.
* **Rule 14:** dependencies and deployed components must be compatible with the Apache-2.0 project licence policy.
* **Issue #45:** user login/logout/token lifecycle and service identities.
* **Issue #47:** mTLS is a separate transport identity and protection layer; OIDC does not replace it.
* **Sole maintainer and currently offline lab PCs:** local development must not require PC 1, PC 2 or PC 3 to be running. Deployment to the lab is deferred until those machines are online and inspected.

## Considered Options

* **Keycloak** — full identity and access management server with OIDC provider support, user federation, and per-client service accounts.
* **Dex** — lightweight OIDC provider/broker with pluggable connectors; delegates primary authentication and user lifecycle to upstream identity sources.

### Licence compatibility

The REX dependency policy allows Apache-2.0 and permits compatible permissive licences. The candidate projects' published top-level licences were checked against that policy on 2026-12-08:

| Candidate | Published project licence | Apache-2.0 compatibility | Source |
|---|---|---|---|
| Keycloak | Apache-2.0 | Direct match | [Keycloak repository](https://github.com/keycloak/keycloak) |
| Dex | Apache-2.0 | Direct match | [Dex repository](https://github.com/dexidp/dex) |

This is a project-level licence check, not a full transitive-component or container-image SBOM review. Before pinning and deploying a Keycloak image, the exact image digest and its included third-party notices/licences must pass REX's normal image and dependency licence checks (#27).

## Decision Outcome

Chosen option: **Keycloak**.

The owner explicitly selected Keycloak on 2026-12-08. Keycloak is a complete identity provider rather than only a broker, provides OIDC user authentication, and has a built-in service account for each OIDC client. Its client-credentials flow can issue a distinct token for each service client, with permissions constrained by configured role scopes.

### Identity model

1. **Human users:** REX web and other interactive clients use OIDC Authorization Code Flow with PKCE. The API validates tokens using issuer, signature/JWKS, audience, expiry and allowed algorithm checks. Redirect URIs are exact allowlists. The implicit and resource-owner-password grants are not used.
2. **Service identities:** each service that calls another protected REX service receives its own confidential OIDC client/service account. Use client credentials (or signed client authentication where supported and justified), short-lived access tokens, explicit audiences and least-privilege role/scope mappings. No shared service account, human account, or broad default role.
3. **Authorization remains in REX:** services map authenticated principals to REX policy decisions. A valid Keycloak token alone never grants project access. REX continues to enforce the typed deny-by-default decision table (ADR-0009) for each project and operation.
4. **Transport security remains separate:** mTLS from issue #47 authenticates and protects the service connection. OIDC service tokens provide application-level identity and authorization context; neither mechanism substitutes for the other.
5. **Token validation fails closed:** reject unknown issuer, invalid signature, disallowed algorithm, wrong audience, expired/not-yet-valid token, malformed claims, and unavailable or untrusted key material. Do not accept tokens based only on decoded claims.
6. **Key custody:** Keycloak signing keys and client credentials are distinct from REX's execution-permit/evidence signing keys. Never reuse or export REX signing keys into Keycloak. Secrets are injected from the approved secrets mechanism at runtime, never stored in the repository or baked into images.
7. **Administration:** separate administrative access from public application login. The Keycloak admin console and Admin REST API must not be exposed through the public login hostname; restrict them at the reverse proxy/network layer and require MFA for privileged administration before a production deployment.
8. **No identity-provider outage bypass:** if Keycloak or JWKS retrieval is unavailable, existing tokens may be validated only with already trusted, bounded cached public keys until their normal expiry; new authentication and unknown-key validation fail closed. No positive authorization cache may bypass REX policy.

### Local development and later three-PC deployment

* **Current stage:** no Keycloak container, credentials, DNS, certificate, database, or lab deployment is created by this ADR. The lab PCs are currently offline; all deployment work is deferred.
* **Local development:** issue #45 may run Keycloak as an isolated local development dependency when that issue is implemented. Use synthetic users and development-only secrets generated locally. Local setup must be optional for unrelated packages and tests.
* **Canonical issuer:** before integrating persistent clients, choose and document one stable HTTPS issuer URL owned by the project. Do not commit `localhost`, a machine IP, or a temporary tunnel URL as the production issuer. Local development may resolve the canonical hostname to a local instance using developer-local DNS/hosts configuration and a locally trusted development certificate.
* **Migration to the lab:** when the PCs are online, place Keycloak with the trusted control plane on PC 1, backed by its supported PostgreSQL database, behind the control-plane reverse proxy. Preserve the canonical issuer URL, realm identity, client identifiers, redirect URI policy and signing-key trust continuity. Route the canonical hostname to the PC 1 service using DNS/reverse-proxy configuration. Do not move identity authority to PC 2 or PC 3.
* **Issuer changes:** changing the issuer is a breaking identity migration. It requires an explicit client/API configuration change, token invalidation/expiry plan, and tests; it must not happen implicitly as part of moving machines.
* **No lab assumptions:** sizing, HA, backup/restore, TLS termination, network ACLs, DNS and operational runbooks are decided and tested against the actual machines only after they are online. No production readiness is implied by this ADR.

### Consequences

* Good, because one complete OIDC authority covers both human login and machine identities.
* Good, because Keycloak's per-client service accounts allow service-level identities instead of shared credentials.
* Good, because Keycloak and the evaluated alternative Dex both publish Apache-2.0 project licences, meeting the project's top-level licence requirement.
* Bad, because Keycloak has a larger operational and resource footprint than Dex and introduces a stateful identity service backed by PostgreSQL. Its footprint must be measured on the actual PC 1 hardware before lab deployment.
* Bad, because Keycloak availability becomes important for new login and service-token issuance. REX must fail closed rather than silently bypass authentication or authorization.
* Neutral, because local development and lab deployment use the same identity architecture, but the concrete stable issuer hostname and lab network configuration remain deployment prerequisites.

### Confirmation

**Issue #45 (OIDC login and service identities)** must provide behavioural tests for:
* successful Authorization Code + PKCE login and logout;
* expired, forged, wrong-issuer, wrong-audience, invalid-signature and disallowed-algorithm tokens rejected;
* JWKS rotation handled without accepting unknown keys or stale trust indefinitely;
* each service has a distinct client identity and least-privilege scope;
* missing/invalid service tokens rejected;
* identity does not bypass project-level deny-by-default authorization;
* secrets are absent from repository, logs and test output.

**Issue #47 (mTLS)** must separately prove plaintext and wrong-certificate connections are refused. OIDC success must not make a failed mTLS connection acceptable.

**Issue #59 (Phase 1 Trust and data gate)** must include the OIDC tests and still satisfy every other gate criterion. This ADR does not mark the gate complete.

## Pros and Cons of the Options

### Keycloak (chosen)

* Good, because it is a full OIDC identity provider with user management and federation capabilities.
* Good, because each OIDC client can have a built-in service account and use the OAuth 2.0 client-credentials grant with explicit role mappings.
* Good, because the Keycloak project publishes Apache-2.0 licensing.
* Bad, because it is a larger stateful service than a minimal OIDC broker; PostgreSQL, upgrades, backups, TLS and administration need operational care.
* Bad, because resource consumption must be measured on the actual PC 1 machine before deployment.
* Licence: Apache-2.0 — direct match with REX's allowlist.
* Security: supports distinct user and service identities, but REX must still validate issuer/audience/signature and enforce its own authorization policy.

### Dex

* Good, because it is a lightweight OIDC provider/broker with pluggable connectors and a small operational footprint.
* Good, because it publishes an Apache-2.0 project licence.
* Bad, because it delegates primary user authentication and lifecycle to upstream connectors; REX would need to select and operate that upstream identity source.
* Bad, because it does not provide the same integrated user-management experience as Keycloak, and service-account management would require more deliberate integration.
* Licence: Apache-2.0 — direct match with REX's allowlist.
* Security: a sound OIDC broker, but the extra upstream identity dependency is unnecessary for the current REX requirement.

## More Information

**Official sources checked 2026-12-08:**

* Keycloak project and licence: <https://github.com/keycloak/keycloak>
* Keycloak OIDC endpoints and discovery/JWKS: <https://www.keycloak.org/securing-apps/oidc-layers>
* Keycloak service accounts and client-credentials flow: <https://www.keycloak.org/docs/26.7.0/server_admin/>
* Keycloak hostname configuration and issuer URL security: <https://www.keycloak.org/server/hostname>
* Keycloak production configuration (TLS, hostname, database, proxy and readiness): <https://www.keycloak.org/server/configuration-production>
* Dex project, connectors and licence: <https://github.com/dexidp/dex>
* REX dependency licence policy: <https://github.com/affan80/REX/blob/dev/docs/security/dependency-licenses.md>
* REX hard rules: `CLAUDE.md`; REX OIDC implementation and regression tests are delivered in issue #45.

**Revisit this decision** only through a superseding ADR if Keycloak becomes unmaintainable, its licence changes, resource measurements make it unsuitable for PC 1, or the identity architecture materially changes.
