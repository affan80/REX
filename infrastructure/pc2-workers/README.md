# PC 2 — worker node (issue #97, ADR-0020 proposal, ADR-0016 sandboxes)

Runs as a **tainted k3s agent** (`rex-worker=dedicated:NoSchedule`): no control-plane workload can
ever land here (rule 5 — hostile samples run only here).

The sandbox worker runtime runs as a **host service, not a pod**: it launches per-job Docker
sandboxes with hardened argv (`rex-worker-runtime`, ADR-0016), and a pod would need the host
Docker socket, which the pod-security posture forbids. The `rex-workers` namespace stays reserved
(default-deny NetworkPolicy) for worker-tier pods that never need host Docker.

## Install

```sh
K3S_URL=https://<pc1-address>:6443 K3S_TOKEN=<token from PC 1> \
  sudo -E infrastructure/pc2-workers/install-agent.sh
```

Then install the worker runtime as a host service and point it at the in-cluster NATS
(`nats.rex-control.svc` resolves only inside the cluster; on the host use the PC 1 address and
a NodePort or port-forward, per `docs/operations/k3s-install.md`).
