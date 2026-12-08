"""Release-gate regression tests for issue #31."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
from release import ReleaseError, changelog_text, release_preflight, validate_tag  # noqa: E402


def test_only_stable_semver_tags_are_accepted() -> None:
    assert validate_tag("refs/tags/v1.2.3", "true", True) == "v1.2.3"
    for tag in ("v01.2.3", "v1.2", "v1.2.3-rc.1", "latest"):
        with pytest.raises(ReleaseError):
            validate_tag(f"refs/tags/{tag}", "true", True)


def test_release_requires_a_protected_tag_and_main_ancestry() -> None:
    with pytest.raises(ReleaseError, match="REL-UNPROTECTED"):
        validate_tag("refs/tags/v1.2.3", "false", True)
    with pytest.raises(ReleaseError, match="REL-BRANCH"):
        validate_tag("refs/tags/v1.2.3", "true", False)
    with pytest.raises(ReleaseError, match="REL-REF"):
        validate_tag("refs/heads/main", "true", True)


def git(root: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True, text=True)


def test_changelog_uses_conventional_commits_and_breaking_change_footer(tmp_path: Path) -> None:
    git(tmp_path, "init", "-b", "main")
    git(tmp_path, "config", "user.email", "test@example.invalid")
    git(tmp_path, "config", "user.name", "Test")
    (tmp_path / "file").write_text("one", encoding="utf-8")
    git(tmp_path, "add", "file")
    git(tmp_path, "commit", "-m", "feat(api): add reports")
    (tmp_path / "file").write_text("two", encoding="utf-8")
    git(tmp_path, "commit", "-am", "fix: handle empty response")
    result = changelog_text(tmp_path, "v1.0.0")
    assert "# v1.0.0" in result
    assert "## Added" in result and "add reports" in result
    assert "## Fixed" in result and "handle empty response" in result


def test_changelog_rejects_non_conventional_commit_subjects(tmp_path: Path) -> None:
    git(tmp_path, "init", "-b", "main")
    git(tmp_path, "config", "user.email", "test@example.invalid")
    git(tmp_path, "config", "user.name", "Test")
    (tmp_path / "file").write_text("one", encoding="utf-8")
    git(tmp_path, "add", "file")
    git(tmp_path, "commit", "-m", "misc changes")
    with pytest.raises(ReleaseError, match="REL-COMMIT"):
        changelog_text(tmp_path, "v1.0.0")


def test_release_preflight_fails_closed_for_missing_public_packages(tmp_path: Path) -> None:
    (tmp_path / "services/api/src/rex_api").mkdir(parents=True)
    (tmp_path / "services/api/src/rex_api/app.py").write_text('API_VERSION = "1.0.0"\n', encoding="utf-8")
    problems = release_preflight(tmp_path)
    assert any("TypeScript SDK" in item for item in problems)
    assert any("Python SDK" in item for item in problems)
    assert any("Go CLI" in item for item in problems)


def test_release_preflight_rejects_private_or_unbuilt_typescript_sdk(tmp_path: Path) -> None:
    (tmp_path / "services/api/src/rex_api").mkdir(parents=True)
    (tmp_path / "services/api/src/rex_api/app.py").write_text('API_VERSION = "1.0.0"\n', encoding="utf-8")
    ts = tmp_path / "packages/typescript-sdk"
    ts.mkdir(parents=True)
    (ts / "package.json").write_text(json.dumps({
        "name": "@rex/typescript-sdk", "version": "1.0.0", "private": True, "scripts": {}
    }), encoding="utf-8")
    problems = release_preflight(tmp_path)
    assert any("private" in item for item in problems)
    assert any("build script" in item for item in problems)
