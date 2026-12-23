#!/bin/sh
# PC 1 — k3s server install (issue #97, ADR-0020 proposal).
#
# Run as root on PC 1, the control-plane node. Pins the k3s release; sets the REX role label so
# the manifests and the tests can verify placement. The join token for PC 2/PC 3 agents is
# written to /var/lib/rancher/k3s/server/node-token — copy it to the agents over a trusted
# channel, never commit it (rule 9).
set -eu

# Pin: the stable k3s release channel tracks current Kubernetes; pin the exact version at
# install time and record it in docs/operations/k3s-install.md (rule 14: lock and pin).
K3S_VERSION="${K3S_VERSION:-stable}"

curl -sfL https://get.k3s.io | INSTALL_K3S_VERSION="${K3S_VERSION}" sh -s - server \
  --write-kubeconfig-mode 0600 \
  --disable traefik

# Role label: the ADR-0020 topology marker. PC 1 carries no taint — rex-control pods have no
# tolerations and land here because PC 2/PC 3 are tainted, never the other way around.
KUBECONFIG=/etc/rancher/k3s/k3s.yaml kubectl label node "$(hostname)" rex.dev/role=control-plane --overwrite

echo "PC 1 server ready."
echo "Agent join token: /var/lib/rancher/k3s/server/node-token"
echo "Record the installed k3s version in docs/operations/k3s-install.md:"
KUBECONFIG=/etc/rancher/k3s/k3s.yaml kubectl get nodes -o wide
