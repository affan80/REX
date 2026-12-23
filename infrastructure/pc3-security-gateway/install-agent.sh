#!/bin/sh
# PC 3 — k3s agent + WireGuard host setup (issue #97, ADR-0020 + ADR-0018 proposals).
#
# Run as root on PC 3, the security-gateway node. Tainted (rex-gateway=dedicated:NoSchedule) so no
# control-plane workload can land here (rule 7). The WireGuard termination runs on the HOST,
# outside Kubernetes (ADR-0018): a compromised cluster must not be able to reconfigure the VPN.
set -eu

: "${K3S_URL:?set K3S_URL to https://<pc1-address>:6443}"
: "${K3S_TOKEN:?set K3S_TOKEN from /var/lib/rancher/k3s/server/node-token on PC 1}"

curl -sfL https://get.k3s.io | sh -s - agent \
  --node-taint "rex-gateway=dedicated:NoSchedule"

# Role label: the ADR-0020 topology marker.
k3s kubectl label node "$(hostname)" rex.dev/role=gateway --overwrite

# --- WireGuard (ADR-0018 proposal) --------------------------------------------------------------
# Kernel WireGuard only (mainline since 5.6; no userspace daemon, no coordination service).
# Topology: PC 3 is the only VPN termination. Peer AllowedIPs cover the VPN subnet and the
# TARGET VLAN only — never the PC 1 / PC 2 subnets (rule 3: no route from VPN into the
# control plane or the worker zone). The key pair is generated here, on PC 3, and never
# committed (rule 9).
command -v wg >/dev/null 2>&1 || {
  echo "ERROR: wireguard-tools is required (apt install wireguard-tools / distro equivalent)."
  exit 1
}

VPN_IF="${VPN_IF:-rex-vpn}"
VPN_ADDR="${VPN_ADDR:-10.99.0.1/24}"

if [ ! -f "/etc/wireguard/${VPN_IF}.conf" ]; then
  # Keys are generated HERE, on PC 3 (wg genkey), chmod 600, never committed (rule 9).
  VPN_PRIV="$(wg genkey)"
  VPN_PUB="$(printf '%s' "$VPN_PRIV" | wg pubkey)"
  {
    printf '[Interface]\n'
    printf '# PC 3 VPN termination (ADR-0018 proposal). Server public key: %s\n' "$VPN_PUB"
    printf '#\n'
    printf '# Routing: this interface forwards into the TARGET VLAN only, never toward PC 1/PC 2\n'
    printf '# (rule 3). AllowedIPs on each peer must never include a PC 1 / PC 2 subnet.\n'
    printf '#\n'
    printf 'Address = %s\n' "$VPN_ADDR"
    printf 'ListenPort = 51820\n'
    printf 'PrivateKey = %s\n' "$VPN_PRIV"
    printf '\n'
    printf 'PostUp = iptables -A FORWARD -i %%i -o TARGET_VLAN_IF -j ACCEPT\n'
    printf 'PostUp = iptables -A FORWARD -i %%i -o PC1_IF -j DROP\n'
    printf 'PostUp = iptables -A FORWARD -i %%i -o PC2_IF -j DROP\n'
    printf 'PostDown = iptables -D FORWARD -i %%i -o TARGET_VLAN_IF -j ACCEPT\n'
    printf 'PostDown = iptables -D FORWARD -i %%i -o PC1_IF -j DROP\n'
    printf 'PostDown = iptables -D FORWARD -i %%i -o PC2_IF -j DROP\n'
    printf '\n'
    printf '# Add one [Peer] block per analyst: PublicKey = <analyst public key>,\n'
    printf '# AllowedIPs = <analyst vpn address>/32.\n'
  } > "/etc/wireguard/${VPN_IF}.conf"
  chmod 600 "/etc/wireguard/${VPN_IF}.conf"
  echo "Wrote /etc/wireguard/${VPN_IF}.conf with a generated key pair."
  echo "Replace TARGET_VLAN_IF / PC1_IF / PC2_IF with the real interface names,"
  echo "then: wg-quick up ${VPN_IF}"
else
  echo "/etc/wireguard/${VPN_IF}.conf already exists; leaving it alone."
fi

echo "PC 3 agent ready (tainted rex-gateway). The gateway service itself lands with issue #56."
