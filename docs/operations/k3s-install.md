# K3s install on the 3-PC lab (issue #97, ADR-0020 proposal)

Reproducible install for the lab cluster: single k3s control plane on PC 1, tainted agents on
PC 2 and PC 3. Machine-specific steps live in `infrastructure/pc1-control-plane`,
`pc2-workers` and `pc3-security-gateway`; this page is the checklist that ties them together and
the verification the operator runs after each step. Update the pinned versions below when you
install — rule 14 (lock and pin everything) applies to the cluster, too.

## Versions

| Component | Pin | Where recorded |
|---|---|---|
| k3s | the `stable` channel release at install time — record the exact `<kubernetes>+k3s<n>` below | this table, at install |
| Docker (PC 2 host) | distro docker.io at install time; the sandboxes do not need a specific minor | this table, at install |
| kubectl | ships with k3s (`k3s kubectl`); no separate install | — |

| Install date | PC | k3s version |
|---|---|---|
| _(record at install)_ | 1 | _pending_ |
| _(record at install)_ | 2 | _pending_ |
| _(record at install)_ | 3 | _pending_ |

## 1. PC 1 — server

```sh
sudo infrastructure/pc1-control-plane/install-server.sh
```

Verify:

```sh
k3s kubectl get nodes -o wide        # PC 1, role label rex.dev/role=control-plane, no taint
k3s kubectl get nodes --show-labels  # rex.dev/role=control-plane present
```

Take the join token for the agents:

```sh
cat /var/lib/rancher/k3s/server/node-token   # copy over SSH/USB, never commit (rule 9)
```

## 2. PC 2 and PC 3 — tainted agents

```sh
# PC 2
K3S_URL=https://<pc1>:6443 K3S_TOKEN=<token> sudo -E infrastructure/pc2-workers/install-agent.sh
# PC 3
K3S_URL=https://<pc1>:6443 K3S_TOKEN=<token> sudo -E infrastructure/pc3-security-gateway/install-agent.sh
```

Verify (from PC 1):

```sh
k3s kubectl get nodes --show-labels
# expect: PC 2 taint rex-worker=dedicated:NoSchedule + label rex.dev/role=workers
#         PC 3 taint rex-gateway=dedicated:NoSchedule + label rex.dev/role=gateway
```

PC 3 extra (ADR-0018): fill `/etc/wireguard/rex-vpn.conf` (keys, target-VLAN interface), then
`wg-quick up rex-vpn` and verify the isolation — **no route from the VPN into PC 1/PC 2**:

```sh
wg show rex-vpn                       # peers present, handshake works
iptables -L FORWARD -v | grep rex-vpn # DROP rules toward PC1_IF / PC2_IF installed
ip route                              # no 10.x (PC1/PC2 subnets) via rex-vpn
```

## 3. Secrets (rule 9)

Every manifest credential is a `secretKeyRef`. Generate the values with `just dev-env` (the same
generator the dev stack uses), then create the secrets on the cluster:

```sh
export KUBECONFIG=/etc/rancher/k3s/k3s.yaml
set -a; . ./.env; set +a

kubectl -n rex-control create secret generic rex-postgres \
  --from-literal=username="$REX_POSTGRES_USER" \
  --from-literal=database="$REX_POSTGRES_DB" \
  --from-literal=password="$REX_POSTGRES_PASSWORD"
kubectl -n rex-control create secret generic rex-valkey \
  --from-literal=password="$REX_VALKEY_PASSWORD"
kubectl -n rex-control create secret generic rex-s3 \
  --from-literal=access-key="$REX_S3_ACCESS_KEY" \
  --from-literal=secret-key="$REX_S3_SECRET_KEY"
kubectl -n rex-control create secret generic rex-nats \
  --from-literal=password="$REX_NATS_PASSWORD" \
  --from-literal=password-api="$REX_NATS_PASSWORD_API" \
  --from-literal=password-scheduler="$REX_NATS_PASSWORD_SCHEDULER" \
  --from-literal=password-worker="$REX_NATS_PASSWORD_WORKER"
```

`rex-postgres-api` (the API's own login) is created after the database is up — the login role it
names must be a member of the `rex_api` group role the migrations create, must not own tables and
must not have BYPASSRLS (ADR-0004, rule 10):

```sh
kubectl -n rex-control exec statefulset/postgres -- \
  psql -U "$REX_POSTGRES_USER" -d "$REX_POSTGRES_DB" -c "
    CREATE ROLE rex_api_login LOGIN PASSWORD '$(openssl rand -hex 24)';
    GRANT rex_api TO rex_api_login;"
kubectl -n rex-control create secret generic rex-postgres-api \
  --from-literal=username=rex_api_login --from-literal=password=<generated>
```

The API refuses to go healthy if that secret ever holds a superuser or BYPASSRLS role: the
deployment sets `REX_REQUIRE_UNPRIVILEGED_DB_ROLE=1` and the readiness probe fails on either
flag (issue #247 — a privileged role short-circuits every FORCE RLS policy). The grants the
login role needs on the evidence, findings, project-memory and audit tables come with
migration 0006.

Every other service that touches project data gets its own login the same way —
`rex_scheduler_login` and `rex_worker_login`, each `NOSUPERUSER NOBYPASSRLS` and a
member of `rex_api` — so a leaked credential is identifiable and revocable per service
(issue #344). Least privilege comes from the group role's grant matrix; identity comes
from the distinct logins. Rotation and revocation workflows: `credential-rotation.md`.
```

Once sealed-secrets is installed (ADR-0015), these become sealed secrets and the raw-creation
step disappears; until then the secrets live only in the cluster, never in git.

## 4. Apply the manifests

```sh
kubectl apply -k infrastructure/k3s
```

Verify the rollout:

```sh
kubectl -n rex-control get pods -o wide   # all pods on PC 1, Running/Ready
kubectl -n rex-control get networkpolicies
```

## 5. NetworkPolicy conformance (acceptance: matches gateway design)

From a throwaway pod in `rex-workers`, the denials are the point (rule 3 / rule 7):

```sh
kubectl -n rex-workers run probe --rm -it --restart=Never --image=curlimages/curl:8.17.0@sha256:<pin-at-install> -- sh
# inside the probe:
curl -m 3 telnet://nats.rex-control.svc:4222 ; echo "nats: $?"       # expect success (allow)
curl -m 3 telnet://postgres.rex-control.svc:5432 ; echo "pg: $?"    # expect timeout (deny)
curl -m 3 https://example.com ; echo "internet: $?"                 # expect timeout (deny until #56)
```

Expected: NATS reachable, PostgreSQL unreachable, internet unreachable. The gateway namespace
denies everything until #56 adds its explicit allow rules.

## 6. Access

No ingress runs (Traefik disabled on PC 1). Analyst access is SSH port-forward from the operator
workstation — the same posture as the dev stack's 127.0.0.1-only bindings:

```sh
ssh -L 8080:localhost:8080 pc1   # then: kubectl -n rex-control port-forward svc/api 8080:8080
```

## 7. Worker runtime on PC 2 (host service)

The sandbox worker runtime (ADR-0016) runs on the PC 2 **host** so it can launch per-job Docker
sandboxes with hardened argv; a pod would need the host Docker socket, which pod security forbids.
Install the package (`packages/worker-runtime`) as a systemd service, point it at the broker
(NATS on PC 1 — NodePort or an SSH tunnel until the mTLS rollout), and confirm jobs flow:

```sh
systemctl status rex-worker-runtime
journalctl -u rex-worker-runtime -f
```

## 8. Teardown

```sh
kubectl delete -k infrastructure/k3s          # removes workloads, PVCs and policies
/usr/local/bin/k3s-uninstall.sh               # PC 1 (server)
/usr/local/bin/k3s-agent-uninstall.sh         # PC 2 / PC 3 (agents)
```
