# PC 3 — security-gateway node (issue #97, ADR-0020 + ADR-0018 proposals)

Runs as a **tainted k3s agent** (`rex-gateway=dedicated:NoSchedule`) and terminates the analyst
VPN **on the host, outside Kubernetes** (ADR-0018): a compromised cluster must not be able to
reconfigure the VPN. The `rex-gateway` namespace is default-deny from day one; the gateway
service itself lands with #56.

## Install

```sh
K3S_URL=https://<pc1-address>:6443 K3S_TOKEN=<token from PC 1> \
  sudo -E infrastructure/pc3-security-gateway/install-agent.sh
```

The script also writes `/etc/wireguard/rex-vpn.conf` (if absent): kernel WireGuard, a generated
server key pair (`wg genkey`, `chmod 600`, never committed — rule 9), one peer slot per analyst,
forwarding allowed into the **target VLAN only**, and explicit DROP rules toward the PC 1 / PC 2
interfaces (rule 3: no route from VPN into control plane or worker zone). Replace the
`TARGET_VLAN_IF` / `PC1_IF` / `PC2_IF` placeholders with the real interface names, then
`wg-quick up rex-vpn`.
