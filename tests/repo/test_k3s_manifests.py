"""Tests for the k3s deployment of the 3-PC lab (issue #97, ADR-0020 proposal).

The manifests are validated structurally here — no cluster required. The semantic guarantees
under test are the ADR-0020 topology (one namespace per trust zone, tainted worker/gateway
nodes), the gateway design's network envelope (rule 7: default deny, no worker internet egress,
no worker-to-postgres path), and the supply-chain rules (rule 14: digest-pinned third-party
images; rule 9: no secret literals in git).

A real-cluster smoke test is out of scope for the repo CI: docs/operations/k3s-install.md owns
the lab verification steps.
"""

from __future__ import annotations

import re
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[2]
K3S = REPO / "infrastructure" / "k3s"
INSTALL_DOC = REPO / "docs" / "operations" / "k3s-install.md"

FIRST_PARTY_PREFIX = "ghcr.io/affan80/"
# Documented secret names (docs/operations/k3s-install.md); anything else is a typo or a leak.
ALLOWED_SECRETS = {"rex-postgres", "rex-postgres-api", "rex-valkey", "rex-s3", "rex-nats"}
NAMESPACES = {"rex-control", "rex-workers", "rex-gateway"}


def manifest_files() -> list[Path]:
    return sorted(K3S.rglob("*.yaml"))


def load_docs() -> list[dict]:
    docs: list[dict] = []
    for path in manifest_files():
        for doc in yaml.safe_load_all(path.read_text(encoding="utf-8")):
            if doc is None:
                continue
            docs.append(doc)
    return docs


def containers(doc: dict) -> list[dict]:
    """All containers (regular + init) of any pod-carrying object."""
    podspec = None
    kind = doc.get("kind")
    if kind == "Pod":
        podspec = doc.get("spec")
    elif kind in {"Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob"}:
        spec = doc.get("spec", {})
        template = (
            spec.get("template", {})
            if kind != "CronJob"
            else spec.get("jobTemplate", {}).get("spec", {}).get("template", {})
        )
        podspec = template.get("spec")
    if podspec is None:
        return []
    found: list[dict] = []
    for container in podspec.get("containers", []) + podspec.get("initContainers", []):
        found.append(container)
    return found


def podspecs(doc: dict) -> list[dict]:
    kind = doc.get("kind")
    if kind == "Pod":
        return [doc.get("spec", {})]
    if kind in {"Deployment", "StatefulSet", "DaemonSet"}:
        return [doc.get("spec", {}).get("template", {}).get("spec", {})]
    if kind == "CronJob":
        return [doc.get("spec", {}).get("jobTemplate", {}).get("spec", {}).get("template", {}).get("spec", {})]
    return []


def docs_in_namespace(namespace: str) -> list[dict]:
    return [doc for doc in load_docs() if doc.get("metadata", {}).get("namespace") == namespace]


def test_k3s_files_exist() -> None:
    files = manifest_files()
    assert (K3S / "kustomization.yaml").is_file()
    assert len(files) >= 8


def test_every_yaml_parses() -> None:
    for path in manifest_files():
        documents = list(yaml.safe_load_all(path.read_text(encoding="utf-8")))
        assert documents and documents[0] is not None, f"empty manifest: {path.name}"


def test_kustomization_covers_every_resource_file() -> None:
    kustomization = yaml.safe_load((K3S / "kustomization.yaml").read_text(encoding="utf-8"))
    listed = list(kustomization["resources"])
    on_disk = {
        str(path.relative_to(K3S)).replace("\\", "/")
        for path in manifest_files()
        if path.name != "kustomization.yaml" and path.name != "README.md"
    }
    assert set(listed) == on_disk, (
        f"kustomization vs disk mismatch: missing={on_disk - set(listed)}, extra={set(listed) - on_disk}"
    )


def test_three_trust_zone_namespaces() -> None:
    kinds = {(doc.get("kind"), doc.get("metadata", {}).get("name")) for doc in load_docs()}
    for namespace in NAMESPACES:
        assert ("Namespace", namespace) in kinds


def test_default_deny_in_every_zone() -> None:
    """Rule 7 / rule 3: both directions denied in every namespace before any allow rule."""
    for namespace in NAMESPACES:
        policies = [
            doc
            for doc in docs_in_namespace(namespace)
            if doc.get("kind") == "NetworkPolicy" and doc.get("metadata", {}).get("name") == "default-deny"
        ]
        assert policies, f"{namespace}: default-deny NetworkPolicy missing"
        policy = policies[0]
        assert set(policy["spec"]["policyTypes"]) == {"Ingress", "Egress"}
        assert policy["spec"]["podSelector"] == {}, "default-deny must select every pod"


def test_no_internet_egress_anywhere() -> None:
    """Rule 7: egress only via the PC 3 gateway — no rule may open the world (0.0.0.0/0)."""
    for doc in load_docs():
        if doc.get("kind") != "NetworkPolicy":
            continue
        for direction in ("ingress", "egress"):
            for rule in doc["spec"].get(direction) or []:
                for peer in rule.get("from" if direction == "ingress" else "to") or []:
                    ipblock = peer.get("ipBlock")
                    assert ipblock is None, f"{doc['metadata']['name']}: ipBlock peers are not allowed ({ipblock})"


def test_worker_egress_is_broker_storage_dns_gateway_only() -> None:
    """The worker zone reaches NATS, object storage, DNS and the gateway — nothing else."""
    egress_rules: list[tuple[str, set[int]]] = []
    for doc in docs_in_namespace("rex-workers"):
        if doc.get("kind") != "NetworkPolicy" or doc["metadata"]["name"] == "default-deny":
            continue
        for rule in doc["spec"].get("egress") or []:
            targets = rule.get("to") or []
            namespace_target = any(peer.get("namespaceSelector") for peer in targets)
            ports = {port.get("port") for port in rule.get("ports", [])}
            egress_rules.append(("named" if namespace_target else "other", ports))
    assert egress_rules, "rex-workers must declare its explicit egress allowances"
    flat_ports: set[int] = set()
    for _, ports in egress_rules:
        flat_ports |= ports
    assert flat_ports == {53, 4222, 7070, 8080}, f"unexpected worker egress ports: {flat_ports}"


def test_no_worker_path_to_postgres() -> None:
    """Rule 3: the API is the only database client; no policy may open 5432 to workers."""
    for doc in load_docs():
        if doc.get("kind") != "NetworkPolicy":
            continue
        namespace = doc["metadata"].get("namespace")
        spec = doc["spec"]
        if namespace == "rex-workers":
            # In the worker zone itself, no egress port may be 5432.
            for rule in spec.get("egress") or []:
                ports = {port.get("port") for port in rule.get("ports", [])}
                assert 5432 not in ports, "worker egress to postgres must not exist"
        else:
            # Everywhere else, an ingress rule on 5432 may only come from within rex-control.
            for rule in spec.get("ingress") or []:
                ports = {port.get("port") for port in rule.get("ports", [])}
                if 5432 in ports:
                    peers = rule.get("from") or []
                    for peer in peers:
                        ns = peer.get("namespaceSelector")
                        pod = peer.get("podSelector")
                        assert ns is None or pod is not None, "cross-namespace 5432 ingress must be pod-scoped"
                        if ns is not None:
                            assert ns.get("matchLabels", {}).get("kubernetes.io/metadata.name") == "rex-control", (
                                "5432 ingress from outside rex-control must not exist"
                            )


def test_control_plane_workloads_have_no_tolerations() -> None:
    """ADR-0020: rex-control pods carry no tolerations, so they cannot land on tainted PC 2/3."""
    for doc in docs_in_namespace("rex-control"):
        for podspec in podspecs(doc):
            assert not podspec.get("tolerations"), (
                f"{doc['metadata']['name']}: rex-control pods must not tolerate taints"
            )


def test_worker_and_gateway_taints_declared_in_install_scripts() -> None:
    pc2 = (REPO / "infrastructure" / "pc2-workers" / "install-agent.sh").read_text(encoding="utf-8")
    pc3 = (REPO / "infrastructure" / "pc3-security-gateway" / "install-agent.sh").read_text(encoding="utf-8")
    assert "rex-worker=dedicated:NoSchedule" in pc2
    assert "rex-gateway=dedicated:NoSchedule" in pc3


def test_pc3_wireguard_isolation_rules() -> None:
    """ADR-0018 / rule 3: the VPN forwards into the target VLAN only; PC 1/PC 2 paths DROP."""
    pc3 = (REPO / "infrastructure" / "pc3-security-gateway" / "install-agent.sh").read_text(encoding="utf-8")
    assert "iptables" in pc3 and "DROP" in pc3
    assert pc3.count("DROP") >= 2, "VPN forwarding must explicitly DROP toward PC 1 and PC 2"


def test_containers_hardened() -> None:
    """Rule 5 hygiene: no privileged pods, no privilege escalation, all capabilities dropped."""
    for doc in load_docs():
        podspec_had_pods = False
        for podspec in podspecs(doc):
            podspec_had_pods = True
            for field in ("hostNetwork", "hostPID", "hostIPC"):
                assert not podspec.get(field), f"{doc['metadata']['name']}: {field} must not be used"
        for container in containers(doc):
            name = container.get("name", "?")
            security = container.get("securityContext", {})
            assert security.get("allowPrivilegeEscalation") is False, (
                f"{doc['metadata']['name']}/{name}: allowPrivilegeEscalation"
            )
            drops = security.get("capabilities", {}).get("drop", [])
            assert "ALL" in drops, f"{doc['metadata']['name']}/{name}: capabilities.drop must include ALL"
            assert not security.get("privileged"), f"{doc['metadata']['name']}/{name}: privileged"
        assert podspec_had_pods or doc.get("kind") not in {"Deployment", "StatefulSet"}


def test_resources_declared() -> None:
    for doc in load_docs():
        for container in containers(doc):
            if doc.get("kind") in {"Deployment", "StatefulSet"}:
                resources = container.get("resources", {})
                assert resources.get("requests"), f"{doc['metadata']['name']}/{container['name']}: requests missing"
                assert resources.get("limits"), f"{doc['metadata']['name']}/{container['name']}: limits missing"


def test_third_party_images_digest_pinned() -> None:
    """Rule 14: external images are pinned by digest, same digests as the dev compose stack."""
    compose = yaml.safe_load((REPO / "infrastructure" / "compose" / "compose.yaml").read_text(encoding="utf-8"))
    compose_digests = {
        service["image"].split("@")[0]: service["image"].split("@")[1]
        for service in compose["services"].values()
        if isinstance(service, dict) and "@" in service.get("image", "")
    }
    for doc in load_docs():
        for container in containers(doc):
            image = container.get("image", "")
            if not image.startswith(FIRST_PARTY_PREFIX):
                name = image.split("@")[0]
                assert "@" in image, (
                    f"{doc['metadata']['name']}/{container['name']}: third-party image {name} must be digest-pinned"
                )
                assert compose_digests.get(name) == image.split("@")[1], (
                    f"{name}: digest must match the dev compose stack"
                )


def test_first_party_images_from_ghcr() -> None:
    for doc in load_docs():
        for container in containers(doc):
            image = container.get("image", "")
            if image.startswith(FIRST_PARTY_PREFIX):
                repository, _, tag = image.partition(":")
                assert tag and tag != "latest", f"{image}: first-party images must use a real tag, never latest"
                assert repository.startswith("ghcr.io/affan80/rex-"), f"{image}: unexpected first-party repository"


def test_first_party_images_digest_pinned() -> None:
    """Rule 14 applies to OUR images too (issue #276): a mutable tag on our own
    deployment let a redeploy silently run an unbuilt, older or foreign image —
    the same supply-chain exposure the third-party pinning rule closes."""
    for doc in load_docs():
        for container in containers(doc):
            image = container.get("image", "")
            if image.startswith(FIRST_PARTY_PREFIX):
                assert "@" in image and re.fullmatch(r".*@sha256:[0-9a-f]{64}", image), (
                    f"{doc['metadata']['name']}/{container['name']}: first-party image {image.split('@')[0]} must be digest-pinned (issue #276)"
                )


def test_no_secret_objects_in_git() -> None:
    """Rule 9: no Secret objects committed; every credential is a secretKeyRef."""
    for doc in load_docs():
        assert doc.get("kind") != "Secret", "Secret objects never live in git"
        assert doc.get("stringData") is None


def test_every_secret_ref_is_documented() -> None:
    refs: set[str] = set()
    for doc in load_docs():
        for container in containers(doc):
            for env in container.get("env", []):
                keyref = env.get("valueFrom", {}).get("secretKeyRef")
                if keyref:
                    refs.add(keyref["name"])
    assert refs == ALLOWED_SECRETS, f"unexpected or missing secret refs: {refs ^ ALLOWED_SECRETS}"


def test_install_doc_is_reproducible() -> None:
    """Acceptance criterion: reproducible install docs in docs/operations."""
    text = INSTALL_DOC.read_text(encoding="utf-8")
    for needle in (
        "infrastructure/pc1-control-plane/install-server.sh",
        "infrastructure/pc2-workers/install-agent.sh",
        "infrastructure/pc3-security-gateway/install-agent.sh",
        "kubectl apply -k infrastructure/k3s",
        "rex-postgres-api",
        "rex.dev/role",
    ):
        assert needle in text, f"install doc missing: {needle}"
    for secret in ALLOWED_SECRETS:
        assert secret in text, f"install doc does not document creating {secret}"
