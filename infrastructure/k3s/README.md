# REX on k3s — 3-PC lab deployment (issue #97, ADR-0020 proposal)

Kubernetes manifests for the lab cluster. Read with
[`docs/operations/k3s-install.md`](../../docs/operations/k3s-install.md) (the step-by-step) and
the per-PC directories (`infrastructure/pc1-control-plane`, `pc2-workers`,
`pc3-security-gateway`).

## Layout

| Path | What it is |
|---|---|
| `namespaces.yaml` | `rex-control` / `rex-workers` / `rex-gateway` — one namespace per trust zone |
| `rex-control/` | PostgreSQL, Valkey, Versity S3 gateway, NATS, OTLP collector, API + their NetworkPolicies |
| `rex-workers/netpol.yaml` | Worker zone: default deny; egress only to NATS, object storage, DNS, and `rex-gateway` pods |
| `rex-gateway/netpol.yaml` | Gateway zone: default deny in every direction until #56 adds explicit allows |
| `kustomization.yaml` | `kubectl apply -k infrastructure/k3s` |

## Placement (ADR-0020 proposal)

- **PC 1** — k3s server; `rex-control` workloads (no tolerations; they land here because PC 2/PC 3
  are tainted). Signing keys, OIDC and the database live on this machine (rule 11).
- **PC 2** — tainted agent (`rex-worker=dedicated:NoSchedule`); the sandbox worker runtime runs as
  a **host service** (ADR-0016 needs the host Docker socket for per-job sandboxes), not a pod.
- **PC 3** — tainted agent (`rex-gateway=dedicated:NoSchedule`); host-level WireGuard (ADR-0018),
  the future gateway (#56).

## Network policy (rule 7 / rule 3)

Default deny everywhere; the allow rules name exact service ports:

- workers → NATS `4222`, object storage `7070`, DNS `53`, gateway pods `8080` (empty until #56 —
  so worker internet egress is **denied** until the gateway exists);
- workers → PostgreSQL: **no rule** (the API is the only database client, rule 3);
- cross-zone OTLP into the collector (`4317`/`4318`) so traces are visible across services (#77);
- no internet egress from `rex-control` either — external AI calls will transit the gateway (#56).

## Images (rule 14)

Third-party images are pinned **by digest**, the same digests as
[`infrastructure/compose/compose.yaml`](../compose/compose.yaml) — dev and the lab run identical
bits. First-party images come from `ghcr.io/affan80/*`, built and signed by
`.github/workflows/containers.yml`; the lab tracks the `dev` tag and releases (#31) pin digests.

## Secrets (rule 9)

Every credential is a `secretKeyRef` (`rex-postgres`, `rex-postgres-api`, `rex-valkey`, `rex-s3`,
`rex-nats`). No literal value appears in any manifest; creation is documented in
`docs/operations/k3s-install.md`, sealing per ADR-0015.
