"""Release-gate regression tests for issue #31."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
from release import ReleaseError, changelog_text, release_preflight, validate_tag, write_checksums  # noqa: E402

REPO = Path(__file__).resolve().parents[2]


def test_release_preflight_passes_on_this_repository() -> None:
    """The fail-closed preflight must accept the real tree: #87/#88/#89 shipped all three public
    packages, so a v* tag run is blocked only by the owner-side prerequisites (the protected v*
    tag ruleset and the npm/PyPI trusted publishers, documented in docs/operations/ci.md and
    tracked by #100). A prerequisite this test can see must not silently regress."""
    result = subprocess.run(
        [sys.executable, "scripts/release.py", "preflight"],
        cwd=REPO,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "REL-PREREQUISITE" not in result.stderr, result.stderr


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
    (tmp_path / "file").write_text("three", encoding="utf-8")
    git(tmp_path, "commit", "-am", "feat(api)!: change response contract", "-m", "BREAKING CHANGE: clients must update")
    result = changelog_text(tmp_path, "v1.0.0")
    assert "# v1.0.0" in result
    assert "## Added" in result and "add reports" in result
    assert "## Fixed" in result and "handle empty response" in result
    assert "## Breaking" in result and "change response contract" in result


def test_changelog_rejects_non_conventional_commit_subjects(tmp_path: Path) -> None:
    git(tmp_path, "init", "-b", "main")
    git(tmp_path, "config", "user.email", "test@example.invalid")
    git(tmp_path, "config", "user.name", "Test")
    (tmp_path / "file").write_text("one", encoding="utf-8")
    git(tmp_path, "add", "file")
    git(tmp_path, "commit", "-m", "misc changes")
    with pytest.raises(ReleaseError, match="REL-COMMIT"):
        changelog_text(tmp_path, "v1.0.0")


def test_changelog_skips_generated_merge_commits(tmp_path: Path) -> None:
    """Merge commits are structural, not changelog entries (issue #100): the
    dev→main promotion lands as `Merge dev into main`, and `git log` on main
    walks both parents — the merge subject must not fail the parser."""
    git(tmp_path, "init", "-b", "main")
    git(tmp_path, "config", "user.email", "test@example.invalid")
    git(tmp_path, "config", "user.name", "Test")
    (tmp_path / "file").write_text("one", encoding="utf-8")
    git(tmp_path, "add", "file")
    git(tmp_path, "commit", "-m", "feat(api): add reports")
    git(tmp_path, "checkout", "-b", "dev")
    (tmp_path / "file").write_text("two", encoding="utf-8")
    git(tmp_path, "commit", "-am", "feat(api): add exports")
    git(tmp_path, "checkout", "main")
    git(tmp_path, "merge", "dev", "--no-ff", "-m", "Merge dev into main")
    result = changelog_text(tmp_path, "v1.0.0")
    assert "add reports" in result
    assert "add exports" in result
    assert "Merge dev into main" not in result


def test_changelog_skips_the_root_commit(tmp_path: Path) -> None:
    """The repository's root commit predates the conventional-commit policy
    (issue #100): the real history starts with `first commit`."""
    git(tmp_path, "init", "-b", "main")
    git(tmp_path, "config", "user.email", "test@example.invalid")
    git(tmp_path, "config", "user.name", "Test")
    (tmp_path / "file").write_text("bootstrap", encoding="utf-8")
    git(tmp_path, "add", "file")
    git(tmp_path, "commit", "-m", "first commit")
    (tmp_path / "file").write_text("two", encoding="utf-8")
    git(tmp_path, "commit", "-am", "fix(api): handle empty response")
    result = changelog_text(tmp_path, "v1.0.0")
    assert "handle empty response" in result
    assert "first commit" not in result


def test_changelog_still_rejects_non_conventional_work(tmp_path: Path) -> None:
    """Only generated merges and the root commits are exempt: a stray
    non-conventional commit made after the policy still fails the release."""
    git(tmp_path, "init", "-b", "main")
    git(tmp_path, "config", "user.email", "test@example.invalid")
    git(tmp_path, "config", "user.name", "Test")
    (tmp_path / "file").write_text("one", encoding="utf-8")
    git(tmp_path, "add", "file")
    git(tmp_path, "commit", "-m", "first commit")
    (tmp_path / "file").write_text("two", encoding="utf-8")
    git(tmp_path, "commit", "-am", "misc changes")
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
    (ts / "package.json").write_text(
        json.dumps({"name": "@rex/typescript-sdk", "version": "1.0.0", "private": True, "scripts": {}}),
        encoding="utf-8",
    )
    problems = release_preflight(tmp_path)
    assert any("private" in item for item in problems)
    assert any("build script" in item for item in problems)


def test_release_preflight_accepts_complete_version_aligned_packages(tmp_path: Path) -> None:
    api = tmp_path / "services/api/src/rex_api"
    api.mkdir(parents=True)
    (api / "app.py").write_text('API_VERSION = "1.2.3"  # fixture comment\n', encoding="utf-8")

    ts = tmp_path / "packages/typescript-sdk"
    ts.mkdir(parents=True)
    (ts / "package.json").write_text(
        json.dumps(
            {
                "name": "@rex/typescript-sdk",
                "version": "1.4.0",
                "private": False,
                "scripts": {"build": "tsc"},
                "repository": {"type": "git", "url": "https://github.com/affan80/REX.git"},
            }
        ),
        encoding="utf-8",
    )

    py = tmp_path / "packages/python-sdk"
    py.mkdir(parents=True)
    (py / "pyproject.toml").write_text('[project]\nname = "rex-python-sdk"\nversion = "1.3.0"\n', encoding="utf-8")

    cli = tmp_path / "packages/cli/cmd/rex"
    cli.mkdir(parents=True)
    (tmp_path / "packages/cli/go.mod").write_text("module github.com/affan80/REX/packages/cli\n", encoding="utf-8")
    (cli / "main.go").write_text("package main\nfunc main() {}\n", encoding="utf-8")
    (tmp_path / "packages/cli/version.txt").write_text("1.2.0\n", encoding="utf-8")

    assert release_preflight(tmp_path) == []


def test_release_preflight_rejects_sdk_and_cli_major_drift(tmp_path: Path) -> None:
    api = tmp_path / "services/api/src/rex_api"
    api.mkdir(parents=True)
    (api / "app.py").write_text('API_VERSION = "1.0.1"\n', encoding="utf-8")
    ts = tmp_path / "packages/typescript-sdk"
    ts.mkdir(parents=True)
    (ts / "package.json").write_text(
        json.dumps(
            {
                "name": "@rex/typescript-sdk",
                "version": "2.0.0",
                "private": False,
                "scripts": {"build": "tsc"},
                "repository": "https://github.com/affan80/REX",
            }
        ),
        encoding="utf-8",
    )
    py = tmp_path / "packages/python-sdk"
    py.mkdir(parents=True)
    (py / "pyproject.toml").write_text('[project]\nname = "rex-python-sdk"\nversion = "2.0.0"\n', encoding="utf-8")
    cli = tmp_path / "packages/cli/cmd/rex"
    cli.mkdir(parents=True)
    (tmp_path / "packages/cli/go.mod").write_text("module example.invalid/rex\n", encoding="utf-8")
    (cli / "main.go").write_text("package main\nfunc main() {}\n", encoding="utf-8")
    (tmp_path / "packages/cli/version.txt").write_text("2.0.0\n", encoding="utf-8")
    problems = release_preflight(tmp_path)
    assert any("TypeScript SDK major" in item for item in problems)
    assert any("Python SDK major" in item for item in problems)
    assert any("Go CLI major" in item for item in problems)


def test_checksums_use_flat_release_asset_names(tmp_path: Path) -> None:
    cli = tmp_path / "dist/cli/rex-linux-amd64"
    sbom = tmp_path / "build/sbom/packages-python-sdk-python.cdx.json"
    notes = tmp_path / "build/release/CHANGELOG.md"
    for path, content in ((cli, b"binary"), (sbom, b"sbom"), (notes, b"notes")):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
    output = tmp_path / "build/release/SHA256SUMS"
    write_checksums(tmp_path, output)
    lines = output.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 3
    assert all("/" not in line.split("  ", 1)[1] for line in lines)
    assert {line.split("  ", 1)[1] for line in lines} == {
        "rex-linux-amd64",
        "packages-python-sdk-python.cdx.json",
        "CHANGELOG.md",
    }


def test_checksums_reject_duplicate_release_asset_names(tmp_path: Path) -> None:
    for folder in ("dist/python", "build/sbom"):
        path = tmp_path / folder / "duplicate.txt"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(folder, encoding="utf-8")
    with pytest.raises(ReleaseError, match="REL-CHECKSUM"):
        write_checksums(tmp_path, tmp_path / "build/release/SHA256SUMS")
