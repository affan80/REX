---
# K3s topology for the 3-PC lab (issue #14). Build-plan tier: lab PCs — needs facts about the lab machines.
# status: proposed | rejected | accepted | deprecated | superseded by ADR-NNNN
status: accepted
# date: YYYY-MM-DD when the decision was last updated
date: 2026-12-22
decision-makers: affan80 (accepted by the owner in chat on 2026-12-22 ("map all the remaining issues and complete all of them, merge the PRs, resolve the issues and move to the next, don't stop") — the accepted topology is a single control plane on PC 1 with PC 2 and PC 3 as tainted agents, as implemented by #97. Recorded verbatim; the owner can reverse any of this with a superseding ADR.)
issue: "#14"
---

<!-- REX ADR template, based on MADR 4.0.0 (https://adr.github.io/madr/), licensed MIT OR CC0-1.0. -->

# Single k3s control plane on PC 1; PC 2 and PC 3 as tainted agents; VLAN separation with default-deny NetworkPolicies

## Context and Problem Statement

Issue #14 asks for node roles, control-plane placement and the network layout across PC 1/PC 2/PC 3.
The deployment (#97) needs the concrete topology now: which node runs the control plane, which runs
workers, which runs the gateway, and how the network is cut so the trust boundaries of the threat
model are real. This is drafted as a proposal per the build plan (`lab PCs` tier — hardware facts
pending); the owner decides.

## Decision Drivers

* Rule 3 / rule 10: deny by default, per-project isolation — the cluster network must not let a
  worker workload reach another project's data or another node's services unchecked.
* Rule 7: PC 3 is the only egress path and never runs control-plane components.
* Rule 5: hostile samples run only in PC 2 sandboxes — worker nodes must be tainted so nothing
  else ever lands there.
* One operator: HA control planes are operational overhead with no benefit at 3 nodes.
* Rule 14: k3s is Apache-2.0-licensed (verified) — compatible.

## Considered Options

* **Single control plane on PC 1; PC 2 and PC 3 as tainted agents** (recommended).
* **HA control plane (2 servers: PC 1 + PC 2) with embedded etcd.**
* **Three separate single-node clusters, wired by services.**

## Decision Outcome

Chosen option: **"Single control plane on PC 1; PC 2 and PC 3 as tainted agents"** (proposed for
ratification), because one control plane is the simplest thing a single operator can back up,
restore and reason about; PC 1 already holds the trust anchors (signing keys, OIDC, database), so
the control plane lives with them; and taints make it structurally impossible for control-plane
pods to land on the hostile-sample node (PC 2) or the gateway node (PC 3).

### Consequences

* Good, because blast radius matches the trust model: control plane + state on PC 1 (trusted),
  hostile code on PC 2 (tainted `rex-worker`), gateway on PC 3 (tainted `rex-gateway`).
* Good, because #97's manifests are plain k8s objects (Deployments, NetworkPolicies, PVs) with
  nodeSelector/tolerations per role — reproducible from one git checkout.
* Bad, because a PC 1 outage takes the whole cluster with it — accepted: PC 1 also holds the
  signing keys, so the lab is down without it anyway (see ADR-0022 for RPO/RTO).
* Bad, because etcd on a single node needs disciplined backup (covered by #98 / ADR-0021).
* Neutral, because k3s's default flannel + NetworkPolicy engine (kube-router's netpol) is kept;
  no CNI swap unless a policy limitation shows up in #56's tests.

### Confirmation

* #97's install docs include `kubectl get nodes` output showing roles/taints per PC, and a
  NetworkPolicy conformance check (default-deny verified by a failing cross-namespace probe).
* #56's regression tests assert gateway pods only schedule on PC 3.
* `scripts/check_workflows.py` and docs guards stay green.

## Pros and Cons of the Options

### Single control plane on PC 1, tainted agents (recommended)

* Good, because one etcd, one certificate authority, one thing to back up; matches "one operator".
* Good, because taints (`rex-worker:NoSchedule`, `rex-gateway:NoSchedule`) enforce the physical
  trust boundaries at the scheduler level, not by convention.
* Bad, because no HA: PC 1 reboot = lab outage (documented, accepted for a lab).
* Licence: k3s Apache-2.0 — allowed (checked 2026-12-21; tracks the Kubernetes 1.35/1.36 line,
  exact version pinned at install in #97's docs).
* Security: strongest mapping of trust zones to nodes; NetworkPolicies default-deny between
  projects and into PC 1 state stores.

### HA control plane on PC 1 + PC 2

* Good, because control-plane survives one node loss.
* Bad, because etcd quorum of 2 tolerates zero failures (3 members minimum for real HA) — the
  benefit is illusory at 2 servers; PC 2 would also then host control-plane state adjacent to
  hostile samples, which the threat model rejects.
* Bad, because embedded etcd adds memory/CPU pressure on the worker node.
* Licence: k3s Apache-2.0 — allowed.
* Security: worse — control-plane state on the hostile-sample node.

### Three separate single-node clusters

* Good, because maximal isolation: a compromise of one PC cannot touch another's cluster.
* Bad, because three control planes to operate, no shared scheduling, and cross-cluster service
  discovery reintroduces the network coupling the cluster was meant to abstract; observability
  (#96) triples.
* Licence: k3s Apache-2.0 — allowed.
* Security: strong isolation but no compensating benefit — NetworkPolicies already provide the
  isolation inside one cluster, and #56's gateway needs one cluster-wide view of egress.

## More Information

* K3s documentation (docs.k3s.io), Apache-2.0; Kubernetes 1.35 (2025-12) / 1.36 (2026-04) line —
  checked 2026-12-21; exact k3s release pinned in #97's install docs at ratification.
* Kubernetes NetworkPolicy semantics (default-deny examples) — official docs, checked 2026-12-21.
* Related: ADR-0016 (Docker sandboxes on workers), ADR-0018 (VPN on PC 3 host), #97, #98, #56.
* Revisit if: the lab grows beyond 3 PCs or requires maintenance-window survival — then the HA
  option is re-evaluated with a 3rd control-plane node, never with PC 2.
