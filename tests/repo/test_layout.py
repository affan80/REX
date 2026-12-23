"""Monorepo layout and .gitignore behaviour (issue #37).

The layout test reads what git tracks. The ignore test asks `git check-ignore`
about paths that are created in a throwaway repository, so no secret-looking
or sample-looking file is ever committed.
"""

from __future__ import annotations

import posixpath
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]

LAYOUT = [
    "apps/web",
    *(f"services/{n}" for n in ("api", "scheduler", "ai-gateway", "integration-service")),
    *(f"workers/{n}" for n in ("analysis", "dynamic", "reverse-engineering", "validation")),
    *(
        f"packages/{n}"
        for n in ("contracts", "python-sdk", "typescript-sdk", "cli", "plugin-sdk", "tool-adapters", "shared-config")
    ),
    *(
        f"infrastructure/{n}"
        for n in (
            "compose",
            "k3s",
            "pc1-control-plane",
            "pc2-workers",
            "pc3-security-gateway",
            "monitoring",
            "backup-recovery",
        )
    ),
    *(f"database/{n}" for n in ("migrations", "schemas", "seed")),
    *(f"docs/{n}" for n in ("architecture", "adr", "api", "security", "operations")),
    *(f"tests/{n}" for n in ("contract", "integration", "security", "end-to-end", "performance")),
    "scripts",
    ".github/workflows",
]
AREAS = ["apps", "services", "workers", "packages", "infrastructure", "database", "docs", "tests", "scripts"]


def tracked() -> set[str]:
    out = subprocess.run(["git", "-C", str(REPO), "ls-files", "-z"], capture_output=True, check=True)
    return {p for p in out.stdout.decode().split("\0") if p}


def tracked_dirs() -> set[str]:
    dirs: set[str] = set()
    for path in tracked():
        parent = posixpath.dirname(path)
        while parent:
            dirs.add(parent)
            parent = posixpath.dirname(parent)
    return dirs


@pytest.mark.parametrize("directory", LAYOUT)
def test_layout_directory_is_tracked(directory: str) -> None:
    assert directory in tracked_dirs()


@pytest.mark.parametrize("area", AREAS)
def test_every_top_level_area_has_a_readme(area: str) -> None:
    assert f"{area}/README.md" in tracked()


@pytest.fixture()
def ignore_repo(tmp_path: Path) -> Path:
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    (tmp_path / ".gitignore").write_text((REPO / ".gitignore").read_text(encoding="utf-8"), encoding="utf-8")
    return tmp_path


def is_ignored(root: Path, rel: str) -> bool:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("x", encoding="utf-8")
    return subprocess.run(["git", "-C", str(root), "check-ignore", "-q", rel], check=False).returncode == 0


@pytest.mark.parametrize(
    "rel",
    [
        ".env",
        ".env.local",
        ".env.production",
        "services/api/.env",
        "apps/web/.env.development.local",
        ".claude/settings.local.json",
        "CLAUDE.local.md",
        ".rex-samples/sample.zip",
        "quarantine/x.bin",
        "tests/quarantine/x.bin",
        "samples/x.bin",
    ],
)
def test_secret_local_and_sample_paths_are_ignored(ignore_repo: Path, rel: str) -> None:
    assert is_ignored(ignore_repo, rel)


@pytest.mark.parametrize(
    "rel",
    [
        ".env.example",
        "services/api/.env.example",
        ".claude/settings.json",
        "README.md",
        "scripts/check_docs.py",
        "uv.lock",
        "pnpm-lock.yaml",
    ],
)
def test_files_that_must_be_committable_are_not_ignored(ignore_repo: Path, rel: str) -> None:
    assert not is_ignored(ignore_repo, rel)
