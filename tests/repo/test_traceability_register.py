"""Guard for docs/architecture/traceability-register.md (issue #340).

The register maps historical issues #1-#101, the frontend backlog
#304-#323 and the roadmap tasks #325-#399 to delivered code, tests and
current status. This guard keeps the register honest: cited paths must
exist, every major subsystem must be covered, flagged follow-ups must
reference a roadmap task instead of reopening closed issues, and every
new task must map to exactly one phase epic (cross-phase dependencies
must be documented explicitly).
"""

from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
REGISTER = REPO / "docs" / "architecture" / "traceability-register.md"

ALLOWED_STATUS = {"delivered", "partial", "scaffold", "planned", "gate"}
MAJOR_SUBSYSTEMS = (
    "API service",
    "Service kit",
    "Scheduler",
    "AI gateway",
    "Integration service",
    "Worker runtime",
    "Tool adapters",
    "Evidence",
    "Execution permits",
    "PC 3 gateway",
    "Contracts and codegen",
    "Migrations and database",
    "Shared configuration",
    "Python SDK",
    "TypeScript SDK",
    "CLI",
    "Plugin SDK",
    "Web application",
    "Infrastructure",
    "CI and supply chain",
    "Security test suite",
    "Documentation and governance",
    "Release",
)

ROW_RE = re.compile(r"^\|([^|]+)\|([^|]+)\|([^|]+)\|([^|]+)\|([^|]+)\|$")
ISSUE_RE = re.compile(r"#(\d+)")


def register_rows() -> list[list[str]]:
    """Parse (subsystem, issues, code, tests, status) rows from the subsystem table."""
    if not REGISTER.exists():
        return []
    rows: list[list[str]] = []
    in_subsystem_table = False
    for line in REGISTER.read_text(encoding="utf-8").splitlines():
        if line.strip().startswith("## Subsystem register"):
            in_subsystem_table = True
            continue
        if in_subsystem_table and line.strip().startswith("## "):
            break
        stripped = line.strip()
        if not in_subsystem_table or not stripped.startswith("|") or set(stripped) <= {"|", "-", " ", ":"}:
            continue
        match = ROW_RE.match(stripped)
        if match:
            cells = [cell.strip() for cell in match.groups()]
            if cells[0].lower() == "subsystem":
                continue
            rows.append(cells)
    return rows


def cited_paths(cell: str) -> list[str]:
    return re.findall(r"`([^`\s]+\.(?:py|ts|tsx|go|sql|yaml|yml|json|md|sh|mjs))`", cell)


def path_exists(relative: str) -> bool:
    if "::" in relative:
        relative = relative.split("::", 1)[0]
    target = REPO / relative
    if target.is_file():
        return True
    if "*" in relative:
        return bool(list(REPO.glob(relative)))
    return False


def test_register_exists() -> None:
    assert REGISTER.exists(), "docs/architecture/traceability-register.md is missing"


def test_required_sections_present() -> None:
    text = REGISTER.read_text(encoding="utf-8")
    for section in (
        "Subsystem register",
        "Historical issues",
        "Frontend backlog",
        "Roadmap tasks",
        "Flagged follow-ups",
    ):
        assert f"## {section}" in text, f"missing section: {section}"


def test_every_major_subsystem_has_a_row() -> None:
    rows = {cells[0] for cells in register_rows()}
    missing = [name for name in MAJOR_SUBSYSTEMS if name not in rows]
    assert not missing, f"major subsystems missing from the register: {missing}"


def test_no_duplicate_subsystem_rows() -> None:
    seen: set[str] = set()
    dupes: list[str] = []
    for cells in register_rows():
        name = cells[0]
        if name in seen:
            dupes.append(name)
        seen.add(name)
    assert not dupes, f"duplicate subsystem rows: {dupes}"


def test_subsystem_rows_have_issues_code_tests_and_status() -> None:
    problems: list[str] = []
    for cells in register_rows():
        name, issues, code, tests, status = cells
        if not ISSUE_RE.search(issues):
            problems.append(f"{name}: no issue reference")
        if not cited_paths(code):
            problems.append(f"{name}: no code path cited")
        if not cited_paths(tests):
            problems.append(f"{name}: no test path cited")
        if status not in ALLOWED_STATUS:
            problems.append(f"{name}: status {status!r} not in {sorted(ALLOWED_STATUS)}")
    assert not problems, f"subsystem rows with gaps: {problems}"


def test_cited_code_paths_exist() -> None:
    missing: list[str] = []
    for cells in register_rows():
        for path in cited_paths(cells[2]):
            if not path_exists(path):
                missing.append(f"{cells[0]}: {path}")
    assert not missing, f"cited code paths that do not exist: {missing}"


def test_cited_test_paths_exist() -> None:
    missing: list[str] = []
    for cells in register_rows():
        for path in cited_paths(cells[3]):
            if not path_exists(path):
                missing.append(f"{cells[0]}: {path}")
    assert not missing, f"cited test paths that do not exist: {missing}"


def test_partial_rows_flag_follow_up_roadmap_task() -> None:
    problems: list[str] = []
    for cells in register_rows():
        name, _issues, _code, _tests, status = cells
        if status in {"partial", "scaffold", "planned"}:
            refs = {int(n) for n in ISSUE_RE.findall(cells[1])}
            roadmap_refs = {n for n in refs if 325 <= n <= 399}
            if not roadmap_refs:
                problems.append(f"{name}: {status!r} but issues {sorted(refs)} cite no roadmap task #325-#399")
    assert not problems, f"non-delivered subsystems must cite their roadmap task: {problems}"


def test_historical_range_mapped() -> None:
    text = REGISTER.read_text(encoding="utf-8")
    historical = text.split("## Historical issues", 1)[1].split("## ", 1)[0]
    assert "#1" in historical and "#101" in historical, "historical issues #1-#101 must be mapped"
    assert "#44" in historical and "#101" in historical, "phase GATE issues must be mapped"


def test_frontend_backlog_mapped_with_merge_evidence() -> None:
    text = REGISTER.read_text(encoding="utf-8")
    frontend = text.split("## Frontend backlog", 1)[1].split("## ", 1)[0]
    for issue in ("#304", "#312", "#317", "#323", "#309"):
        assert issue in frontend, f"frontend backlog entry {issue} missing"
    assert "PR #409" in frontend or "#409" in frontend, "merge evidence must be cited"
    for blocked in ("#318", "#319", "#320", "#321", "#322"):
        assert blocked in frontend, f"blocked frontend issue {blocked} must be listed with its unblocking condition"


def test_roadmap_tasks_cover_every_phase_epic() -> None:
    text = REGISTER.read_text(encoding="utf-8")
    roadmap = text.split("## Roadmap tasks", 1)[1].split("## ", 1)[0]
    for epic in range(325, 338):
        assert f"#{epic}" in roadmap, f"phase epic #{epic} missing from the roadmap mapping"


def test_cross_phase_dependencies_are_documented() -> None:
    text = REGISTER.read_text(encoding="utf-8")
    roadmap = text.split("## Roadmap tasks", 1)[1].split("## ", 1)[0]
    assert re.search(r"[Cc]ross-phase", roadmap), "roadmap section must document cross-phase dependencies"


def test_flagged_followups_reference_roadmap_not_reopen() -> None:
    text = REGISTER.read_text(encoding="utf-8")
    flagged = text.split("## Flagged follow-ups", 1)[1].split("## ", 1)[0]
    assert flagged.strip(), "flagged follow-ups section is empty"
    entries = [line for line in flagged.splitlines() if line.strip().startswith("- ")]
    assert len(entries) >= 5, (
        f"expected flagged follow-ups for the known partial/scaffold subsystems, found {len(entries)}"
    )
    for line in entries:
        refs = {int(n) for n in ISSUE_RE.findall(line)}
        assert refs, f"flagged follow-up without issue reference: {line[:80]}"
        assert any(325 <= n <= 399 for n in refs), (
            f"flagged follow-up must route to a roadmap task (#325-#399), not reopen a closed issue: {line[:80]}"
        )


def test_register_references_capability_matrix_and_ui_matrix() -> None:
    text = REGISTER.read_text(encoding="utf-8")
    assert "docs/architecture/capability-matrix.md" in text, "register must reference the capability matrix"
    assert "docs/ui/frontend-capability-matrix.md" in text, "register must reference the UI capability matrix"
