"""P0 documentation reconciliation guard (issue #339).

The ADR layer, the code and the tests are aligned; the narrative documents
drifted behind them. This guard pins the reconciliation done for #339 so the
stale claims cannot come back: accepted decisions must not be described as
open, README must reflect the shipped implementation, the threat model must
keep its target-design-vs-deployed-control distinction with test references
that resolve, and every cross-document claim checked here must point at
files that exist.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]

README = REPO / "README.md"
OVERVIEW = REPO / "docs" / "architecture" / "overview.md"
REGISTER = REPO / "docs" / "architecture" / "decision-register.md"
THREAT_MODEL = REPO / "docs" / "security" / "threat-model.md"
SECURITY_MD = REPO / "SECURITY.md"
API_README = REPO / "docs" / "api" / "README.md"
INFRA_README = REPO / "infrastructure" / "README.md"
CONTRIBUTING = REPO / "CONTRIBUTING.md"
EVIDENCE_PY = REPO / "packages" / "service-kit" / "src" / "rex_service_kit" / "evidence.py"


def text_of(path: Path) -> str:
    assert path.exists(), f"missing document: {path.relative_to(REPO)}"
    return path.read_text(encoding="utf-8")


def assert_absent(text: str, stale: str, doc: str) -> None:
    assert stale not in text, f"{doc} still contains the stale claim {stale!r}; see issue #339"


# --- README -----------------------------------------------------------------


def test_readme_implementation_status_reflects_shipped_areas() -> None:
    text = text_of(README)
    stale_rows = (
        "Placeholder; no Next.js application yet",
        "| AI gateway | services/ai-gateway | Placeholder |",
        "| Scheduler | services/scheduler | Placeholder |",
        "| Integration service | services/integration-service | Placeholder |",
        "| Analysis workers | workers/analysis | Placeholder |",
        "| Python SDK | packages/python-sdk | Placeholder |",
        "| CLI | packages/cli | Placeholder |",
        "| Tool adapters | packages/tool-adapters | Placeholder |",
        "| K3s and three-PC deployment | infrastructure/k3s, infrastructure/pc1-control-plane, infrastructure/pc2-workers, infrastructure/pc3-security-gateway | Placeholder |",
    )
    for row in stale_rows:
        assert_absent(text, row, "README.md implementation status")


def test_readme_security_posture_distinguishes_implementation_from_deployment() -> None:
    text = text_of(README)
    assert_absent(
        text,
        "are architectural requirements, not currently delivered operational protections",
        "README.md security posture",
    )
    # The corrected wording must keep the warning and state what IS implemented
    # in-tree versus what is not yet deployed in the lab.
    assert "sandbox" in text and "evidence" in text, "security posture must still name the controls"
    assert "deployed" in text.lower(), "security posture must distinguish deployed controls"


def test_readme_route_table_includes_artifacts_and_evidence() -> None:
    text = text_of(README)
    assert "/v1/projects/{project_id}/artifacts" in text, (
        "README route table must list the published artifact upload route"
    )
    assert "/v1/projects/{project_id}/evidence" in text, "README route table must list the published evidence route"
    assert_absent(
        text,
        "It does not yet expose artifact upload, analysis jobs, evidence, findings",
        "README.md API section",
    )


def test_readme_migration_description_matches_the_tree() -> None:
    text = text_of(README)
    assert_absent(
        text,
        "The current checked-in application migration is the reference API's notes table",
        "README.md development setup",
    )
    real_migrations = len(list((REPO / "database" / "migrations" / "api").glob("*.up.sql")))
    assert str(real_migrations) in text, f"README must state the actual migration count ({real_migrations})"


def test_readme_roadmap_names_accepted_decisions_as_accepted() -> None:
    text = text_of(README)
    assert_absent(
        text,
        "Examples of unresolved decisions include the identity provider, sandbox technology, PC 3 VPN role",
        "README.md roadmap",
    )
    for adr in ("0013", "0016", "0018", "0019", "0020", "0021", "0022", "0023"):
        pattern = re.compile(rf"ADR-{adr}\b[^|\n]{{0,200}}")
        nearby = " ".join(pattern.findall(text)).lower()
        assert "accept" in nearby or f"{adr}" not in text, f"README must describe ADR-{adr} as accepted"


# --- Architecture overview ---------------------------------------------------


def test_overview_open_decisions_mark_decided_adrs() -> None:
    text = text_of(OVERVIEW)
    for stale_row in (
        "| Sandbox technology | #6 | open |",
        "| PC 3 VPN role | #9 | open |",
        "| External-target authorization proof | #13 | open |",
    ):
        assert_absent(text, stale_row, "overview.md open decisions")
    assert "ADR-0016" in text, "sandbox decision row must cite ADR-0016"
    assert "ADR-0018" in text, "PC 3 VPN decision row must cite ADR-0018"
    assert "ADR-0019" in text, "external-target decision row must cite ADR-0019"


def test_overview_diagrams_cite_adr_numbers_not_issue_numbers() -> None:
    text = text_of(OVERVIEW)
    for stale_label in ("[ADR #6: gVisor / Firecracker / VM]", "VPN role: ADR #9", "verified authorization, ADR #13"):
        assert_absent(text, stale_label, "overview.md diagrams")


def test_overview_location_list_matches_the_tree() -> None:
    text = text_of(OVERVIEW)
    match = re.search(r"infrastructure/\{[^}]+\}", text)
    assert match, "overview must list the infrastructure areas"
    for name in match.group(0).strip("}").split("{", 1)[1].split(","):
        assert (REPO / "infrastructure" / name.strip()).exists(), (
            f"overview lists nonexistent infrastructure area: {name.strip()}"
        )


# --- Decision register -------------------------------------------------------


def test_decision_register_lists_every_self_declared_tier_b_adr() -> None:
    text = text_of(REGISTER)
    assert "[ADR-0016](../adr/0016-sandbox-technology.md)" in text, (
        "ADR-0016 self-declares Tier B and must appear in the decision register"
    )
    # Ratification-pending items must stay marked pending (ADR-0012).
    assert "Ratification pending" in text, "ADR-0012 must remain marked ratification pending"


# --- Threat model ------------------------------------------------------------


def test_threat_model_keeps_target_design_vs_deployed_distinction() -> None:
    text = text_of(THREAT_MODEL)
    assert "target-design" in text.lower() or "not a deployment attestation" in text.lower(), (
        "threat model must keep the target-design vs deployed-control distinction"
    )
    assert_absent(
        text,
        "Technology-specific mitigations (sandbox, identity provider, VPN role) are deliberately open",
        "threat-model.md assumptions",
    )
    for adr in ("ADR-0013", "ADR-0016", "ADR-0018"):
        assert adr in text, f"threat model must record {adr} as accepted"


def test_threat_model_test_references_resolve() -> None:
    text = text_of(THREAT_MODEL)
    refs = re.findall(r"`((?:tests|packages)/[^\s`]+\.py(?:::[a-zA-Z0-9_]+)?)`", text)
    assert len(refs) >= 40, f"threat model rule-to-test matrix lost references ({len(refs)})"
    dead: list[str] = []
    for ref in refs:
        path_part, _, test_part = ref.partition("::")
        target = REPO / path_part
        if not target.is_file():
            dead.append(ref)
            continue
        if test_part:
            source = target.read_text(encoding="utf-8")
            if f"def {test_part}" not in source:
                dead.append(ref)
    assert not dead, f"threat model cites tests that do not exist: {dead}"


# --- SECURITY.md ---------------------------------------------------------------


def test_security_md_supported_versions_reflect_releases() -> None:
    text = text_of(SECURITY_MD)
    assert_absent(text, "There are no tagged releases yet", "SECURITY.md supported versions")
    assert "v1.0.0" in text, "SECURITY.md must name the released version"


# --- docs/api/README.md --------------------------------------------------------


def test_api_readme_documents_the_real_body_limits() -> None:
    text = text_of(API_README)
    assert_absent(text, "`413` (1 MiB body limit) on every operation with a body", "docs/api/README.md")
    assert "2 GiB" in text, "docs/api/README.md must document the 2 GiB artifact upload limit"


# --- infrastructure/README.md --------------------------------------------------


def test_infrastructure_readme_lists_real_directories() -> None:
    text = text_of(INFRA_README)
    line = next(
        (ln for ln in text.splitlines() if "three-machine lab" in ln),
        None,
    )
    assert line, "infrastructure README must describe the lab layout"
    areas = re.findall(r"`([a-z0-9-]+)`", line)
    assert len(areas) >= 3, f"infrastructure README must list its areas: {areas}"
    for name in areas:
        assert (REPO / "infrastructure" / name).is_dir(), f"infrastructure README lists nonexistent area: {name}"


# --- CONTRIBUTING ---------------------------------------------------------------


def test_contributing_does_not_list_accepted_decisions_as_open() -> None:
    text = text_of(CONTRIBUTING)
    assert_absent(
        text,
        "Some choices are deliberately open: identity provider, broker, sandbox technology, policy engine",
        "CONTRIBUTING.md",
    )


# --- evidence.py docstring -------------------------------------------------------


def test_evidence_docstring_matches_the_durable_guarantee() -> None:
    text = text_of(EVIDENCE_PY)
    assert_absent(
        text,
        "checks the jti against PostgreSQL\n  before signing any result",
        "evidence.py docstring",
    )
    assert "UNIQUE" in text or "unique" in text, "evidence.py must describe the UNIQUE permit_jti guarantee"
