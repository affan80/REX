"""Scripts that run before anything is installed must work on an old system Python (issue #19).

`python3 scripts/<name>.py` is how the justfile and the CI workflows run the toolchain doctor, the change
detector and the dev-stack helper. That is whatever `python3` the machine has (Ubuntu 24.04 ships 3.12),
not the pinned 3.15. A formatter targeting 3.15 once rewrote `except (A, B):` into the 3.14-only
`except A, B:`, and CI crashed on the runner. This keeps that from happening again.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
OLDEST_SYSTEM_PYTHON = (3, 10)
BARE_PYTHON = re.compile(r"\bpython3\s+(scripts/[A-Za-z0-9_]+\.py)")


def bare_python_scripts() -> list[str]:
    sources = [
        REPO / "justfile",
        REPO / ".pre-commit-config.yaml",
        *(REPO / ".github").rglob("*.yml"),
        *(REPO / ".github").rglob("*.yaml"),
    ]
    found = {m for path in sources for m in BARE_PYTHON.findall(path.read_text(encoding="utf-8"))}
    return sorted(found)


def test_some_scripts_run_with_the_system_python() -> None:
    assert {
        "scripts/check_toolchain.py",
        "scripts/ci_changes.py",
        "scripts/dev_stack.py",
        "scripts/gitleaks.py",
    } <= set(bare_python_scripts())


@pytest.mark.parametrize("script", bare_python_scripts())
def test_script_parses_on_the_oldest_supported_system_python(script: str) -> None:
    source = (REPO / script).read_text(encoding="utf-8")
    try:
        ast.parse(source, filename=script, feature_version=OLDEST_SYSTEM_PYTHON)
    except SyntaxError as error:
        pytest.fail(
            f"{script} line {error.lineno}: {error.msg} (it must run on Python {OLDEST_SYSTEM_PYTHON[0]}.{OLDEST_SYSTEM_PYTHON[1]})"
        )


def test_the_check_would_catch_the_syntax_that_broke_ci() -> None:
    broken = "try:\n    pass\nexcept OSError, ValueError:\n    pass\n"
    with pytest.raises(SyntaxError):
        ast.parse(broken, feature_version=OLDEST_SYSTEM_PYTHON)
