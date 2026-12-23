# PC 1 — control-plane node (issue #97, ADR-0020 proposal)

Runs the k3s **server** (single control plane) and every `rex-control` workload: PostgreSQL,
Valkey, Versity S3 gateway, NATS, the OTLP collector and the API. The node carries no taint —
PC 2 and PC 3 are the tainted agents, so control-plane pods can only land here.

## Install

```sh
sudo infrastructure/pc1-control-plane/install-server.sh        # or with K3S_VERSION=v1.3x.x+k3s1
```

Then:

1. Record the installed k3s version in `docs/operations/k3s-install.md` (rule 14).
2. Hand the join token (`/var/lib/rancher/k3s/server/node-token`) to PC 2 / PC 3 over a trusted
   channel; never commit it.
3. Follow `docs/operations/k3s-install.md` for secrets, manifests, and verification.

Traefik (k3s's bundled ingress) is disabled: analyst access goes through SSH port-forward, so no
service is exposed on an interface that is not the operator's choice — the same posture as the dev
stack's 127.0.0.1 bindings.
