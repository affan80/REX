"""Guard for docs/architecture/capability-matrix.md (P0 audit, issue #338).

The capability matrix is the P0 audit deliverable: every material capability
claim in the platform must carry a classification from a closed set and cite
source and test paths that actually exist in the repository. This guard keeps
the matrix from rotting: if an evidence path moves or a row loses its
caveats, CI fails.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
MATRIX = REPO / "docs" / "architecture" / "capability-matrix.md"

ALLOWED_CLASSIFICATIONS = {"implemented", "partial", "scaffolded", "planned", "absent"}
CLASSIFICATIONS_WITH_REQUIRED_CAVEATS = {"partial", "scaffolded", "planned", "absent"}
CLASSIFICATIONS_WITH_REQUIRED_ISSUE = {"planned", "absent", "scaffolded"}

EPIC_NUMBERS = set(range(325, 338))  # phase epics #325-#337

REQUIRED_SECTIONS = (
    "Capability matrix",
    "Classification definitions",
    "Contradictions",
    "Issue mapping",
)

# Rows look like: | Capability | Classification | Source evidence | Test evidence | Caveats |
ROW_RE = re.compile(r"^\|([^|]+)\|([^|]+)\|([^|]+)\|([^|]+)\|([^|]+)\|$")
SECTION_RE = re.compile(r"^###\s+P(\d+)\b.*\(epic #(\d+)\)")
ISSUE_REF_RE = re.compile(r"#(\d+)")


def matrix_rows() -> list[tuple[int, int, list[str]]]:
    """Parse (phase, epic, cells) tuples from every matrix table row."""
    if not MATRIX.exists():
        return []
    rows: list[tuple[int, int, list[str]]] = []
    phase = 0
    epic = 0
    for line in MATRIX.read_text(encoding="utf-8").splitlines():
        section = SECTION_RE.match(line.strip())
        if section:
            phase = int(section.group(1))
            epic = int(section.group(2))
            continue
        stripped = line.strip()
        if not stripped.startswith("|") or set(stripped) <= {"|", "-", " ", ":"}:
            continue
        match = ROW_RE.match(stripped)
        if match:
            cells = [cell.strip() for cell in match.groups()]
            if cells[0].lower() == "capability" and cells[1].lower() == "classification":
                continue  # header row
            rows.append((phase, epic, cells))
    return rows


def evidence_paths(cell: str) -> list[str]:
    """Extract backticked path tokens from an evidence cell."""
    paths: list[str] = []
    for token in re.findall(r"`([^`]+)`", cell):
        token = token.strip()
        if not token:
            continue
        for part in token.split(","):
            part = part.strip()
            if part and (
                "/" in part
                or part.endswith(".py")
                or part.endswith(".md")
                or part.endswith(".json")
                or part.endswith(".sql")
                or part.endswith(".yaml")
                or part.endswith(".ts")
                or part.endswith(".go")
                or "*" in part
            ):
                paths.append(part)
    return paths


def path_exists(repo_relative: str) -> bool:
    """True when a cited path (optionally path::test_id or a glob) resolves on disk."""
    candidate = repo_relative
    if "::" in candidate:
        candidate = candidate.split("::", 1)[0]
    candidate = candidate.split("#", 1)[0].strip()
    if not candidate:
        return False
    target = REPO / candidate
    if candidate.endswith((".py", ".md", ".json", ".sql", ".yaml", ".yml", ".ts", ".go", ".toml")) and target.is_file():
        return True
    if target.exists():  # plain file or directory reference
        return True
    if "*" in candidate:
        matches = list(REPO.glob(candidate))
        return bool(matches)
    return False


def test_matrix_exists() -> None:
    assert MATRIX.exists(), "docs/architecture/capability-matrix.md is missing"


def test_required_sections_present() -> None:
    text = MATRIX.read_text(encoding="utf-8")
    for section in REQUIRED_SECTIONS:
        assert f"## {section}" in text, f"missing section: {section}"


def test_matrix_has_rows_for_every_phase_epic() -> None:
    rows = matrix_rows()
    assert rows, "capability matrix table has no rows"
    phases_with_rows = {phase for phase, _, _ in rows}
    assert phases_with_rows == set(range(1, 13)), (
        f"expected capability rows for P1-P12 epics, found phases {sorted(phases_with_rows)}"
    )


def test_section_headers_map_phase_to_correct_epic() -> None:
    """Phase P<N> must map to epic #325+N (P1 -> #326 ... P12 -> #337)."""
    for line in MATRIX.read_text(encoding="utf-8").splitlines():
        section = SECTION_RE.match(line.strip())
        if section:
            phase, epic = int(section.group(1)), int(section.group(2))
            assert epic == 325 + phase, f"section {line.strip()!r}: phase P{phase} must map to epic #{325 + phase}"


def test_classifications_from_allowed_set() -> None:
    bad = []
    for phase, _epic, cells in matrix_rows():
        classification = cells[1].lower().strip()
        if classification not in ALLOWED_CLASSIFICATIONS:
            bad.append(f"P{phase} {cells[0]!r}: {cells[1]!r}")
    assert not bad, f"classifications outside {sorted(ALLOWED_CLASSIFICATIONS)}: {bad}"


def test_source_evidence_paths_exist() -> None:
    missing: list[str] = []
    for phase, _epic, cells in matrix_rows():
        for path in evidence_paths(cells[2]):
            if not path_exists(path):
                missing.append(f"P{phase} {cells[0]}: {path}")
    assert not missing, f"source evidence paths that do not exist: {missing}"


def test_test_evidence_paths_exist() -> None:
    missing: list[str] = []
    for phase, _epic, cells in matrix_rows():
        for path in evidence_paths(cells[3]):
            if not path_exists(path):
                missing.append(f"P{phase} {cells[0]}: {path}")
    assert not missing, f"test evidence paths that do not exist: {missing}"


def test_nonimplemented_rows_have_caveats() -> None:
    missing: list[str] = []
    for phase, _epic, cells in matrix_rows():
        if cells[1].lower().strip() in CLASSIFICATIONS_WITH_REQUIRED_CAVEATS:
            caveat = cells[4].strip().strip("`")
            if not caveat:
                missing.append(f"P{phase} {cells[0]}")
    assert not missing, f"{sorted(CLASSIFICATIONS_WITH_REQUIRED_CAVEATS)} rows must carry caveats: {missing}"


def test_nonimplemented_rows_cite_tracking_issue() -> None:
    missing: list[str] = []
    for phase, _epic, cells in matrix_rows():
        classification = cells[1].lower().strip()
        if classification in CLASSIFICATIONS_WITH_REQUIRED_ISSUE:
            caveat_cell = cells[4]
            issue_refs = ISSUE_REF_RE.findall(caveat_cell)
            in_scope = {n for n in issue_refs if int(n) in EPIC_NUMBERS or int(n) >= 304}
            if not in_scope:
                missing.append(f"P{phase} {cells[0]}: caveats {caveat_cell!r} cite no tracking issue >= #304")
    assert not missing, f"unimplemented capability rows must cite the roadmap/tracking issue: {missing}"


def test_contradictions_section_has_documented_findings() -> None:
    text = MATRIX.read_text(encoding="utf-8")
    section = text.split("## Contradictions", 1)[1].split("## ", 1)[0]
    findings = [line for line in section.splitlines() if re.match(r"^\d+\.\s", line.strip())]
    assert len(findings) >= 5, f"contradictions register too thin ({len(findings)} findings)"
    docs = ("README", "overview.md", "threat-model", "decision-register", "adr", "SECURITY", "CONTRIBUTING", "docs/api")
    without_doc = [line for line in findings if not any(doc.lower() in line.lower() for doc in docs)]
    assert not without_doc, f"contradiction findings must name the affected document: {without_doc}"


def test_issue_mapping_covers_ui_backlog_and_historical_issues() -> None:
    text = MATRIX.read_text(encoding="utf-8")
    mapping = text.split("## Issue mapping", 1)[1].split("## ", 1)[0]
    assert "#304" in mapping and "#323" in mapping, "UI backlog #304-#323 must be mapped"
    assert "#1" in mapping, "historical issues #1-#101 must be mapped"


def test_no_duplicate_capability_rows() -> None:
    seen: dict[tuple[int, str], int] = {}
    dupes: list[str] = []
    for phase, _epic, cells in matrix_rows():
        key = (phase, cells[0].lower())
        if key in seen:
            dupes.append(f"P{phase} {cells[0]} (rows {seen[key]} and later)")
        seen[key] = seen.get(key, 0) + 1
    assert not dupes, f"duplicate capability rows: {dupes}"


def test_matrix_references_frontend_matrix_without_duplicating_it() -> None:
    text = MATRIX.read_text(encoding="utf-8")
    assert "docs/ui/frontend-capability-matrix.md" in text, (
        "matrix must reference the frontend capability matrix instead of duplicating it"
    )


def test_classification_definitions_match_guard() -> None:
    text = MATRIX.read_text(encoding="utf-8")
    definitions = text.split("## Classification definitions", 1)[1].split("## ", 1)[0].lower()
    for classification in ALLOWED_CLASSIFICATIONS:
        assert classification in definitions, f"classification {classification!r} not defined"
