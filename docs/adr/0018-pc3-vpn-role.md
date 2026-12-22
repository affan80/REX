---
# PC 3 VPN role (issue #9). Build-plan tier: lab PCs — needs facts about the lab machines.
# status: proposed | rejected | accepted | deprecated | superseded by ADR-NNNN
status: accepted
# date: YYYY-MM-DD when the decision was last updated
date: 2026-12-22
decision-makers: affan80 (accepted by the owner in chat on 2026-12-22 ("map all the remaining issues and complete all of them, merge the PRs, resolve the issues and move to the next, don't stop") — the accepted option is kernel WireGuard on the PC 3 host, outside Kubernetes, as implemented by #97 and relied on by #56. Recorded verbatim; the owner can reverse any of this with a superseding ADR.)
issue: "#9"
---

<!-- REX ADR template, based on MADR 4.0.0 (https://adr.github.io/madr/), licensed MIT OR CC0-1.0. -->

# Terminate analyst VPN on the PC 3 host with kernel WireGuard, outside Kubernetes, with no route from VPN into PC 1 or PC 2

## Context and Problem Statement

The 3-PC lab separates trust boundaries: PC 1 runs the control plane, PC 2 runs hostile samples in
sandboxes (#54), PC 3 is the security gateway (#56) and hosts the isolated target lab. Analysts
sometimes need to reach the target lab from outside the site (or from PC 1) to reproduce findings.
Issue #9 asks whether and how PC 3 terminates a VPN, and what trust relationship that creates with
PC 1/PC 2. This is an open decision that must not be invented: it is drafted as a proposal with
options and trade-offs, and the owner decides. The proposal matters now because #56 (gateway) and
#97 (K3s deployment) need a network layout to implement against.

## Decision Drivers

* Rule 7: the PC 3 gateway enforces destinations, protocols and budgets and never trusts
  worker-supplied values — a VPN is one more ingress the gateway must treat as untrusted.
* Rule 3: deny by default — a VPN into PC 3 must never create a route into PC 1 or PC 2.
* Rule 6: no external target without verified authorization — VPN access to the target lab is
  still target-lab access and lands behind the same gateway policy as worker egress.
* Rule 14: locked supply chain — whatever terminates the VPN must have a licence compatible with
  Apache-2.0 distribution, and the lab must not depend on a proprietary control plane.
* One operator: the VPN must be operable by a single person without a coordination-service fleet.

## Considered Options

* **Kernel WireGuard on the PC 3 host, outside Kubernetes** (recommended).
* **Self-hosted Headscale (Tailscale control) on PC 3.**
* **Nebula mesh overlay.**

## Decision Outcome

Chosen option: **"Kernel WireGuard on the PC 3 host, outside Kubernetes"** (proposed for
ratification), because it has zero userspace daemons to update or trust, the kernel module has been
in mainline Linux since 5.6 (no external supply chain), the config is a handful of static files a
single operator can audit, and the gateway (#56) can apply its destination/protocol/budget policy to
the VPN interface exactly as it does to worker egress — the VPN becomes just another ingress, not a
parallel authority.

### Consequences

* Good, because PC 3 stays the single ingress point: analyst and worker traffic meet the same
  policy engine, one place to audit (rule 7).
* Good, because no control-plane component (Headscale/Nebula lighthouse) runs in Kubernetes, so a
  compromised cluster cannot silently reconfigure the VPN.
* Bad, because peer keys are static files on PC 3 — revoking an analyst means editing config and
  reloading; acceptable at 3-PC scale, revisited if the analyst count grows.
* Bad, because the VPN runs on the host, not in k8s, so it is deployed by host provisioning
  (#97 docs), not by the cluster's GitOps flow.
* Neutral, because routing is deliberately asymmetric: VPN peers reach the target VLAN only;
  no route from VPN to PC 1/PC 2 subnets exists, enforced by `AllowedIPs` and firewall rules.

### Confirmation

* #56's regression tests include forged traffic arriving on the VPN interface: the gateway must
  apply the same policy as worker egress (deny unless a verified permit authorizes the target).
* #97's install docs include a `wg show` sanity check asserting no route to PC 1/PC 2 subnets.
* `scripts/check_docs.py` and the licence policy guard remain green.

## Pros and Cons of the Options

### Kernel WireGuard on the PC 3 host (recommended)

* Good, because mainline kernel since 5.6: nothing to pin, patch or trust beyond the OS.
* Good, because static peer config is auditable in one sitting; secrets stay in host files on
  PC 3, never in the cluster or git (rule 9, rule 11 — vetted crypto only).
* Bad, because no SSO-style onboarding; peers are provisioned by the operator.
* Licence: kernel module GPLv2 — running as an OS component, not linked or distributed with
  REX (docs/security/dependency-licenses.md dev-tool precedent); no exception needed.
* Security: strengthens rule 7 (single ingress) and rule 3 (no implicit routes).

### Self-hosted Headscale (Tailscale control)

* Good, because identity-based peers, easy revocation, ACLs in one place.
* Bad, because it adds a userspace coordination service to operate and update on PC 3, and its
  ACL model overlaps with — but does not compose with — the gateway's permit policy: two policy
  engines that must be kept in agreement (violates the spirit of rule 7's single enforcement point).
* Bad, because the Tailscale client itself is proprietary; only the control server (Headscale,
  BSD-3-Clause, v0.29.x line as of 2026-10) is open, so analyst devices still run closed code.
* Licence: Headscale BSD-3-Clause — compatible; Tailscale client proprietary — not distributed.
* Security: extra coordination surface in the trust boundary; key material in a new store.

### Nebula mesh overlay

* Good, because certificate-based, MIT-licensed, designed for hostile networks; good fit for
  many-node meshes.
* Bad, because a mesh is the wrong shape for a hub: the lab has exactly one trusted ingress
  (PC 3) and no need for peer-to-peer tunnels between analysts or between PCs.
* Bad, because another CA and daemon to operate; the certificate hierarchy duplicates what the
  OIDC provider (#45) and permit chain (#55) already provide.
* Licence: MIT — compatible.
* Security: mesh semantics (any peer may open channels) must be deliberately undone to satisfy
  rule 3; fighting the tool is a smell.

## More Information

* WireGuard in mainline Linux since 5.6 (kernel documentation; whitepaper by Jason A. Donenfeld).
* Headscale v0.29.x line, BSD-3-Clause — checked 2026-12-21 (juanfont/headscale releases).
* Nebula, MIT licence (slackhq/nebula) — checked 2026-12-21; version pinned at ratification.
* Related: ADR-0016 (sandbox on Docker), ADR-0014 (mTLS PKI), #56 (gateway), #97 (K3s topology).
* Revisit if: the analyst count exceeds a handful, SSO-joined devices are required, or a
  second site appears — at that point re-evaluate Headscale.
