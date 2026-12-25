# Decision register: security-critical (Tier B) decisions

The [build plan](../superpowers/plans/2026-12-03-build-plan.md) decides ADRs in two tiers. A **Tier B** decision is
security or privacy critical. If it was recorded under the owner's standing instruction, it carries a visible
*ratification pending* banner. This register lists every Tier B decision so the owner can confirm or supersede each
one. A decision the owner took in person needs no ratification.

| Issue | Decision | ADR | Status | Ratification |
|---|---|---|---|---|
| #3 | Identity provider (OIDC) | [ADR-0013](../adr/0013-keycloak-oidc-identity-provider.md) | accepted | Not needed: the owner selected Keycloak in person on 2026-12-08 |
| #7 | Policy engine | [ADR-0009](../adr/0009-policy-engine.md) | accepted | Not needed: the owner decided in person on 2026-12-06 |
| #8 | Execution-permit signing and revocation | [ADR-0010](../adr/0010-execution-permits.md) | accepted | Not needed: the owner decided in person on 2026-12-07 |
| #12 | AI data classification and redaction | [ADR-0012](../adr/0012-ai-data-classification-redaction.md) | accepted | Ratification pending: Tier B decision recorded under the owner's standing instruction on 2026-12-08; the owner can confirm or supersede it |
| #6 | Sandbox technology for hostile-sample execution | [ADR-0016](../adr/0016-sandbox-technology.md) | accepted | Not needed: Tier B decision taken by the owner in chat on 2026-12-20 ("use docker and make pc images"), recorded verbatim in the ADR |
| #47 | mTLS between services | [ADR-0014](../adr/0014-service-mtls-pki.md) | accepted | Not needed: the owner approved the plan and PKI direction in person on 2026-12-08 |
| #58 | Audit log and secrets management | [ADR-0015](../adr/0015-secrets-management.md) | accepted | Not needed: the owner approved the K8s Secrets + sealed-secrets direction in person on 2026-12-10 |

When a Tier B ADR is accepted, the same pull request updates its row. When the owner ratifies or supersedes a decision,
the pull request that records it updates the row too.
