#!/bin/sh
# PC 2 — k3s agent install (issue #97, ADR-0020 proposal).
#
# Run as root on PC 2, the worker node. The node is tainted (rex-worker=dedicated:NoSchedule) so
# no control-plane workload can ever land here (rule 5: hostile samples run only here, in the
# ADR-0016 Docker sandboxes). K3S_URL and the join token come from PC 1 (see the server script).
set -eu

: "${K3S_URL:?set K3S_URL to https://<pc1-address>:6443}"
: "${K3S_TOKEN:?set K3S_TOKEN from /var/lib/rancher/k3s/server/node-token on PC 1}"

curl -sfL https://get.k3s.io | sh -s - agent \
  --node-taint "rex-worker=dedicated:NoSchedule"

# Role label: the ADR-0020 topology marker.
k3s kubectl label node "$(hostname)" rex.dev/role=workers --overwrite

# Host prerequisites for the sandbox layer (ADR-0016): the worker runtime runs as a host service
# and launches per-job Docker sandboxes with hardened argv. Podman/containerd-less: Docker only,
# rootless disabled (the sandbox needs the isolation boundary, not a user namespace).
command -v docker >/dev/null 2>&1 || {
  echo "ERROR: docker is required on PC 2 for the ADR-0016 sandboxes; install docker.io (or the distro equivalent) and re-run."
  exit 1
}

echo "PC 2 agent ready (tainted rex-worker). Verify with: kubectl get nodes"
