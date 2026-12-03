"""The ADR index table is generated, so parallel ADR pull requests never fight over it (issue #135).

`scripts/update_adr_index.py` rebuilds the table in `docs/adr/README.md` from the ADR files (status and issue
from the front matter, title from the first heading). `scripts/check_docs.py` fails when the table is stale.
Git conflicts are resolved by re-running the script, never by hand: one test proves that with a real merge.
"""

from __future__ import annotations

import ast
import importlib.util
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "update_adr_index.py"
CHECKER = REPO / "scripts" / "check_docs.py"
SPEC = importlib.util.spec_from_file_location("rex_update_adr_index", SCRIPT)
assert SPEC and SPEC.loader
gen = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gen)

HEADER = "| ADR | Title | Status | Issue |\n|---|---|---|---|\n"


def adr(
    title: str = "Record decisions", status: str = "accepted", issue: str | None = "#39", date: str = "2026-11-27"
) -> str:
    meta = f"status: {status}\ndate: {date}\n" + (f'issue: "{issue}"\n' if issue else "")
    return f"---\n{meta}---\n\n# {title}\n\n## Context\n\nText.\n"


def readme(
    body: str = "",
    before: str = "# Architecture decision records\n\nIntro text.\n\n## Index\n\n",
    after: str = "\nMore text after the table.\n",
) -> str:
    return f"{before}{gen.START}\n\n{body}\n{gen.END}\n{after}"


def make_repo(tmp_path: Path, adrs: dict[str, str], index: str | None = None, name: str = "repo") -> Path:
    root = tmp_path / name
    (root / "docs" / "adr").mkdir(parents=True)
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    subprocess.run(["git", "-C", str(root), "config", "user.email", "t@example.com"], check=True)
    subprocess.run(["git", "-C", str(root), "config", "user.name", "t"], check=True)
    (root / "docs" / "adr" / "0000-template.md").write_text(
        "---\nstatus: proposed\ndate: 2026-01-01\n---\n\n# {title}\n"
    )
    for filename, text in adrs.items():
        (root / "docs" / "adr" / filename).write_text(text, encoding="utf-8")
    (root / "docs" / "adr" / "README.md").write_text(index if index is not None else readme(), encoding="utf-8")
    return root


def run(root: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(SCRIPT), "--root", str(root), *args],
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )


def index_text(root: Path) -> str:
    return (root / "docs" / "adr" / "README.md").read_text(encoding="utf-8")


TWO = {
    "0001-record-decisions.md": adr("Record decisions", "accepted", "#39"),
    "0002-message-broker.md": adr("Choose a message broker", "proposed", "#5"),
}


# --- what the table looks like ----------------------------------------------------


def test_the_table_is_built_from_the_adr_files(tmp_path: Path) -> None:
    root = make_repo(tmp_path, TWO)
    result = run(root)
    assert result.returncode == 0, result.stderr
    assert HEADER + "| [0001](0001-record-decisions.md) | Record decisions | accepted | #39 |\n" in index_text(root)
    assert "| [0002](0002-message-broker.md) | Choose a message broker | proposed | #5 |" in index_text(root)


def test_text_outside_the_markers_is_untouched(tmp_path: Path) -> None:
    root = make_repo(tmp_path, TWO)
    run(root)
    text = index_text(root)
    assert text.startswith("# Architecture decision records\n\nIntro text.\n\n## Index\n\n" + gen.START)
    assert text.endswith(gen.END + "\n\nMore text after the table.\n")


def test_rows_are_sorted_by_number_and_the_template_is_left_out(tmp_path: Path) -> None:
    root = make_repo(tmp_path, {"0003-c.md": adr("C"), "0001-a.md": adr("A"), "0002-b.md": adr("B")})
    run(root)
    text = index_text(root)
    assert text.index("0001-a.md") < text.index("0002-b.md") < text.index("0003-c.md")
    assert "0000-template" not in text and "{title}" not in text


def test_a_missing_issue_gives_an_empty_cell_and_a_pipe_in_a_title_is_escaped(tmp_path: Path) -> None:
    root = make_repo(tmp_path, {"0001-a.md": adr("Either | or", issue=None)})
    run(root)
    assert "| [0001](0001-a.md) | Either \\| or | accepted |  |" in index_text(root)


def test_the_title_is_the_first_heading_after_the_front_matter(tmp_path: Path) -> None:
    text = "---\nstatus: accepted\ndate: 2026-11-27\n---\n\nIntro line\n\n# The real title\n\n# A later heading\n"
    root = make_repo(tmp_path, {"0001-a.md": text})
    run(root)
    assert "| The real title |" in index_text(root) and "A later heading" not in index_text(root)


@pytest.mark.parametrize("status", ["proposed", "accepted", "rejected", "deprecated", "superseded by ADR-0002"])
def test_every_status_is_copied_as_written(tmp_path: Path, status: str) -> None:
    root = make_repo(tmp_path, {"0001-a.md": adr("A", status), "0002-b.md": adr("B")})
    run(root)
    assert f"| A | {status} |" in index_text(root)


# --- running it -------------------------------------------------------------------


def test_running_it_twice_changes_nothing(tmp_path: Path) -> None:
    root = make_repo(tmp_path, TWO)
    run(root)
    first = index_text(root)
    again = run(root)
    assert again.returncode == 0 and index_text(root) == first


def test_check_mode_passes_when_fresh_fails_when_stale_and_never_writes(tmp_path: Path) -> None:
    root = make_repo(tmp_path, TWO)
    stale = index_text(root)
    result = run(root, "--check")
    assert result.returncode == 1 and "ADR-INDEX-STALE" in result.stdout + result.stderr
    assert "update_adr_index.py" in result.stdout + result.stderr
    assert index_text(root) == stale
    run(root)
    assert run(root, "--check").returncode == 0


def test_an_adr_without_a_title_stops_the_run_and_changes_nothing(tmp_path: Path) -> None:
    root = make_repo(tmp_path, {"0001-a.md": "---\nstatus: accepted\ndate: 2026-11-27\n---\n\nNo heading here.\n"})
    before = index_text(root)
    result = run(root)
    assert (
        result.returncode == 2
        and "ADR-TITLE" in result.stdout + result.stderr
        and "0001-a.md" in result.stdout + result.stderr
    )
    assert index_text(root) == before


def test_an_adr_without_a_status_stops_the_run(tmp_path: Path) -> None:
    root = make_repo(tmp_path, {"0001-a.md": "---\ndate: 2026-11-27\n---\n\n# A\n"})
    result = run(root)
    assert result.returncode == 2 and "ADR-STATUS" in result.stdout + result.stderr


def test_a_readme_without_the_markers_is_reported_and_left_alone(tmp_path: Path) -> None:
    root = make_repo(tmp_path, TWO, index="# Index\n\n| ADR | Title |\n|---|---|\n")
    before = index_text(root)
    result = run(root)
    assert (
        result.returncode == 2
        and "ADR-INDEX" in result.stdout + result.stderr
        and gen.START.split(" ")[1] in result.stdout + result.stderr
    )
    assert index_text(root) == before


def test_files_that_are_not_adrs_are_ignored(tmp_path: Path) -> None:
    root = make_repo(
        tmp_path, {**TWO, "notes.md": "# Not an ADR\n", "0003.md": "# bad name\n", "draft-0003-x.md": "# bad\n"}
    )
    assert run(root).returncode == 0
    assert "Not an ADR" not in index_text(root)


# --- the point: a conflict is fixed by running the script -------------------------


def git(root: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, check=check)


def test_two_parallel_adr_branches_merge_by_regenerating_the_index(tmp_path: Path) -> None:
    root = make_repo(tmp_path, {"0001-a.md": adr("A")})
    run(root)
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", "base")
    base = git(root, "branch", "--show-current").stdout.strip()
    for branch, number, title in (("adr-b", "0002-b.md", "B"), ("adr-c", "0003-c.md", "C")):
        git(root, "switch", "-q", "-c", branch, base)
        (root / "docs" / "adr" / number).write_text(adr(title), encoding="utf-8")
        run(root)
        git(root, "add", "-A")
        git(root, "commit", "-q", "-m", title)
    git(root, "switch", "-q", "adr-b")
    merge = git(root, "merge", "adr-c", check=False)
    assert merge.returncode != 0, "the two index edits were expected to conflict"
    assert "<<<<<<<" in index_text(root)

    assert run(root).returncode == 0
    text = index_text(root)
    assert "<<<<<<<" not in text and "=======" not in text and ">>>>>>>" not in text
    assert text.count("| [000") == 3
    git(root, "add", "-A")
    assert git(root, "commit", "-q", "-m", "merge", check=False).returncode == 0
    assert run(root, "--check").returncode == 0


# --- check_docs fails on a stale table ---------------------------------------------


def checker(root: Path) -> subprocess.CompletedProcess:
    git(root, "add", "-A")
    return subprocess.run(
        [sys.executable, str(CHECKER), "--root", str(root)], capture_output=True, text=True, check=False
    )


def test_check_docs_fails_when_the_table_is_stale_and_passes_once_regenerated(tmp_path: Path) -> None:
    files = {
        "0001-record-decisions.md": adr("Record decisions"),
        "0002-message-broker.md": adr("Choose a message broker", "proposed", "#5"),
    }
    root = make_repo(tmp_path, files)
    (root / "README.md").write_text("# Project\n\nSee [the ADRs](docs/adr/README.md).\n")
    stale = checker(root)
    assert stale.returncode == 1 and "ADR-INDEX-STALE" in stale.stdout
    assert "update_adr_index.py" in stale.stdout
    run(root)
    fresh = checker(root)
    assert "ADR-INDEX" not in fresh.stdout, fresh.stdout


def test_check_docs_fails_when_a_row_was_edited_by_hand(tmp_path: Path) -> None:
    files = {
        "0001-record-decisions.md": adr("Record decisions"),
        "0002-message-broker.md": adr("Choose a message broker", "proposed", "#5"),
    }
    root = make_repo(tmp_path, files)
    (root / "README.md").write_text("# Project\n\nSee [the ADRs](docs/adr/README.md).\n")
    run(root)
    path = root / "docs" / "adr" / "README.md"
    path.write_text(path.read_text().replace("Choose a message broker", "Choose a broker"), encoding="utf-8")
    result = checker(root)
    assert result.returncode == 1 and "ADR-INDEX-STALE" in result.stdout


def test_check_docs_names_a_missing_marker(tmp_path: Path) -> None:
    root = make_repo(
        tmp_path,
        {"0001-a.md": adr("A")},
        index="# Index\n\n| ADR | Title | Status | Issue |\n|---|---|---|---|\n| [0001](0001-a.md) | A | accepted | #39 |\n",
    )
    (root / "README.md").write_text("# Project\n\nSee [the ADRs](docs/adr/README.md).\n")
    result = checker(root)
    assert "ADR-INDEX-STALE" in result.stdout and "markers" in result.stdout


# --- the real repository ------------------------------------------------------------


def test_the_real_index_is_up_to_date() -> None:
    result = subprocess.run(
        [sys.executable, str(SCRIPT), "--root", str(REPO), "--check"], capture_output=True, text=True, check=False
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_the_script_uses_only_the_standard_library_and_old_python_syntax() -> None:
    tree = ast.parse(SCRIPT.read_text(encoding="utf-8"), feature_version=(3, 10))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            imported.add(node.module.split(".")[0])
    assert imported <= set(sys.stdlib_module_names) | {"__future__"}


def test_a_just_recipe_and_the_docs_name_the_script() -> None:
    assert "python3 scripts/update_adr_index.py" in (REPO / "justfile").read_text(encoding="utf-8")
    assert "update_adr_index.py" in (REPO / "docs" / "adr" / "README.md").read_text(encoding="utf-8")
    assert "update_adr_index.py" in (REPO / "CONTRIBUTING.md").read_text(encoding="utf-8")
