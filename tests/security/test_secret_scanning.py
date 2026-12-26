"""Regression tests for secret scanning (issue #21, hard rule 9): a planted fake key must fail the scan.

These run the real pinned gitleaks binary through `scripts/gitleaks.py` against throwaway repositories. Every
secret is generated at run time in a real provider format; nothing secret-looking is committed. Locally the
tests skip when the binary is not installed (`python3 scripts/gitleaks.py install`); in CI a missing binary is
a failure.
"""

from __future__ import annotations

import base64
import importlib.util
import os
import secrets
import string
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "gitleaks.py"
SPEC = importlib.util.spec_from_file_location("rex_gitleaks", SCRIPT)
assert SPEC and SPEC.loader
gitleaks = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gitleaks)

BINARY = gitleaks.binary_path(REPO)
pytestmark = pytest.mark.skipif(
    not BINARY.exists() and not os.environ.get("CI"),
    reason="gitleaks is not installed: run `python3 scripts/gitleaks.py install` (CI requires it)",
)

ALNUM = string.ascii_letters + string.digits


def rand(n: int, alphabet: str = ALNUM) -> str:
    return "".join(secrets.choice(alphabet) for _ in range(n))


def fake_secrets() -> dict[str, str]:
    pem_body = "\n".join(base64.b64encode(secrets.token_bytes(48)).decode() for _ in range(5))
    return {
        "github_pat": "ghp_" + rand(36),
        "aws_access_key": "AKIA" + rand(16, string.ascii_uppercase + "234567"),
        "slack_bot_token": f"xoxb-{rand(12, string.digits)}-{rand(13, string.digits)}-{rand(24)}",
        "stripe_live_key": "sk_live_" + rand(24),
        # Assembled so this file holds no literal key header (scripts/check_repo_files.py scans it).
        "private_key": f"{'-' * 5}BEGIN RSA "
        + f"PRIVATE KEY{'-' * 5}\n{pem_body}\n{'-' * 5}END RSA "
        + f"PRIVATE KEY{'-' * 5}",
    }


# Representative places a secret could land. The configuration has no path allowlist, so each must be found.
PATHS = [
    "tests/test_thing.py",
    "docs/notes.md",
    "scripts/tool.py",
    "README.md",
    "services/api/settings.py",
    ".env.local.example",
]


def run(*args: str, cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args, "--root", str(cwd)], capture_output=True, text=True, check=False
    )


@pytest.fixture
def workspace(tmp_path: Path) -> Path:
    """A throwaway git repository with the real REX gitleaks configuration."""
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    for key, value in {"user.email": "t@example.test", "user.name": "t"}.items():
        subprocess.run(["git", "-C", str(tmp_path), "config", key, value], check=True)
    (tmp_path / ".gitleaks.toml").write_text((REPO / ".gitleaks.toml").read_text(encoding="utf-8"), encoding="utf-8")
    # The scanner binary lives in the real repository; point the throwaway one at it.
    (tmp_path / ".tools").symlink_to(REPO / ".tools")
    return tmp_path


def commit_all(root: Path, message: str = "add files") -> None:
    subprocess.run(["git", "-C", str(root), "add", "-A", "--", ".", ":!.tools"], check=True)
    subprocess.run(["git", "-C", str(root), "commit", "-q", "-m", message], check=True)


def plant(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


# --- the planted key fails the scan -------------------------------------------------------------


@pytest.mark.parametrize("rel", PATHS)
@pytest.mark.parametrize("kind", list(fake_secrets()))
def test_a_planted_secret_is_found_at_every_path(workspace: Path, kind: str, rel: str) -> None:
    secret = fake_secrets()[kind]
    plant(workspace, rel, f"value = '''{secret}'''\n" if kind == "private_key" else f"token = {secret!r}\n")
    commit_all(workspace)
    result = run("scan", cwd=workspace)
    assert result.returncode == 1, f"{kind} at {rel} was not found:\n{result.stdout}{result.stderr}"
    assert rel in result.stdout + result.stderr


def test_the_working_tree_scan_finds_an_uncommitted_secret(workspace: Path) -> None:
    plant(workspace, "docs/notes.md", f"key: {fake_secrets()['github_pat']}\n")
    result = run("dir", cwd=workspace)
    assert result.returncode == 1


def test_dir_suppresses_findings_in_git_ignored_paths(workspace: Path) -> None:
    """A git-ignored untracked file (a local build artifact) can never enter a commit or the history,
    so it does not fail the working-tree scan — but the suppression is printed, never silent."""
    secret = fake_secrets()["github_pat"]
    (workspace / ".gitignore").write_text(".next/\n", encoding="utf-8")
    commit_all(workspace)
    plant(workspace, ".next/cache/.previewinfo", f'{{"previewModeSigningKey":"{secret}"}}\n')
    result = run("dir", cwd=workspace)
    assert result.returncode == 0, f"an ignored build artifact must not fail the scan:\n{result.stdout}{result.stderr}"
    assert ".next/cache/.previewinfo" in result.stdout, "the suppression is reported, not hidden"


def test_dir_still_finds_secrets_in_tracked_files_matching_gitignore(workspace: Path) -> None:
    """Tracking wins over ignoring: a .gitignore pattern can never hide a file git carries."""
    secret = fake_secrets()["github_pat"]
    (workspace / ".gitignore").write_text("vendor/*.txt\n", encoding="utf-8")
    plant(workspace, "vendor/keys.txt", f"token = {secret!r}\n")
    subprocess.run(["git", "-C", str(workspace), "add", "-f", "--", "vendor/keys.txt"], check=True)
    subprocess.run(["git", "-C", str(workspace), "commit", "-q", "-m", "oops"], check=True)
    result = run("dir", cwd=workspace)
    assert result.returncode == 1, (
        f"a tracked file must not be suppressed by its ignore pattern:\n{result.stdout}{result.stderr}"
    )
    assert "vendor/keys.txt" in result.stdout + result.stderr


def test_dir_suppression_reports_no_secret_values(workspace: Path) -> None:
    """The suppressed report (and the JSON path behind it) stays redacted."""
    secret = fake_secrets()["github_pat"]
    (workspace / ".gitignore").write_text(".next/\n", encoding="utf-8")
    commit_all(workspace)
    plant(workspace, ".next/cache/.previewinfo", f"key: {secret}\n")
    result = run("dir", cwd=workspace)
    assert result.returncode == 0
    combined = result.stdout + result.stderr
    assert secret not in combined
    assert secret[4:] not in combined


def test_a_secret_removed_in_a_later_commit_is_still_found_in_history(workspace: Path) -> None:
    plant(workspace, "config.txt", f"token = {fake_secrets()['github_pat']}\n")
    commit_all(workspace, "oops")
    plant(workspace, "config.txt", "token = removed\n")
    commit_all(workspace, "remove it")
    assert run("scan", cwd=workspace).returncode == 1, "deleting a secret does not make it safe: it is still in history"


def test_a_scan_of_a_pull_request_range_finds_the_new_secret(workspace: Path) -> None:
    plant(workspace, "README.md", "hello\n")
    commit_all(workspace, "base")
    base = subprocess.run(
        ["git", "-C", str(workspace), "rev-parse", "HEAD"], capture_output=True, text=True, check=True
    ).stdout.strip()
    plant(workspace, "services/x.py", f"t = {fake_secrets()['aws_access_key']!r}\n")
    commit_all(workspace, "change")
    assert run("scan", "--log-opts", f"{base}..HEAD", cwd=workspace).returncode == 1
    assert run("scan", "--log-opts", f"{base}..{base}", cwd=workspace).returncode == 0


def test_the_default_scan_covers_the_checked_out_history_not_other_branches(workspace: Path) -> None:
    plant(workspace, "README.md", "hello\n")
    commit_all(workspace, "base")
    main = subprocess.run(
        ["git", "-C", str(workspace), "branch", "--show-current"], capture_output=True, text=True, check=True
    ).stdout.strip()
    subprocess.run(["git", "-C", str(workspace), "switch", "-q", "-c", "side"], check=True)
    plant(workspace, "x.py", f"t = {fake_secrets()['github_pat']!r}\n")
    commit_all(workspace, "secret on a side branch")
    subprocess.run(["git", "-C", str(workspace), "switch", "-q", main], check=True)
    assert run("scan", cwd=workspace).returncode == 0, "another branch's commits are not this checkout's history"
    subprocess.run(["git", "-C", str(workspace), "switch", "-q", "side"], check=True)
    assert run("scan", cwd=workspace).returncode == 1


def test_findings_are_redacted_in_the_output(workspace: Path) -> None:
    secret = fake_secrets()["github_pat"]
    plant(workspace, "a.txt", f"token = {secret}\n")
    commit_all(workspace)
    result = run("scan", cwd=workspace)
    assert secret not in result.stdout + result.stderr
    assert secret[4:] not in result.stdout + result.stderr


# --- clean code passes ---------------------------------------------------------------------------


def test_a_clean_repository_passes(workspace: Path) -> None:
    plant(workspace, "README.md", "# Title\n\nSet your password and token in .env. Never commit them.\n")
    plant(
        workspace,
        "services/api/settings.py",
        "password = os.environ['REX_POSTGRES_PASSWORD']\nsecret_name = 'api_token'\n",
    )
    plant(workspace, "docs/a.md", "Example: `ghp_` followed by letters is a GitHub token format.\n")
    commit_all(workspace)
    result = run("scan", cwd=workspace)
    assert result.returncode == 0, result.stdout + result.stderr


# --- the configuration cannot hide a path ---------------------------------------------------------


def test_the_configuration_has_no_allowlist() -> None:
    config = tomllib.loads((REPO / ".gitleaks.toml").read_text(encoding="utf-8"))
    assert config["extend"]["useDefault"] is True
    assert not any(key in config for key in ("allowlist", "allowlists")), "an allowlist could hide a path from the scan"
    for rule in config.get("rules", []):
        assert "allowlist" not in rule and "allowlists" not in rule, f"rule {rule.get('id')} has an allowlist"


def test_a_later_allowlist_would_make_the_planted_key_test_fail(workspace: Path) -> None:
    """The point of testing at several paths: a config that hides `tests/` is caught."""
    (workspace / ".gitleaks.toml").write_text(
        "[extend]\nuseDefault = true\n\n[[allowlists]]\npaths = ['''tests/.*''']\n", encoding="utf-8"
    )
    plant(workspace, "tests/test_thing.py", f"token = {fake_secrets()['github_pat']!r}\n")
    commit_all(workspace)
    assert run("scan", cwd=workspace).returncode == 0, (
        "the allowlist hid the secret, which is what the test above guards against"
    )


# --- the pre-commit hook ----------------------------------------------------------------------


def stage(root: Path, rel: str, text: str) -> None:
    plant(root, rel, text)
    subprocess.run(["git", "-C", str(root), "add", rel], check=True)


def test_the_pre_commit_hook_blocks_a_staged_secret(workspace: Path) -> None:
    stage(workspace, "services/api/x.py", f"token = {fake_secrets()['github_pat']!r}\n")
    result = run("staged", cwd=workspace)
    assert result.returncode == 1, result.stdout + result.stderr


def test_the_pre_commit_hook_allows_clean_changes(workspace: Path) -> None:
    stage(workspace, "docs/a.md", "nothing secret here\n")
    assert run("staged", cwd=workspace).returncode == 0


def test_the_pre_commit_hook_ignores_an_unstaged_secret(workspace: Path) -> None:
    stage(workspace, "docs/a.md", "clean\n")
    plant(workspace, "services/api/x.py", f"token = {fake_secrets()['github_pat']!r}\n")  # not staged
    assert run("staged", cwd=workspace).returncode == 0


# --- the real repository ------------------------------------------------------------------------


def test_the_repository_history_has_no_secrets() -> None:
    result = run("scan", cwd=REPO)
    assert result.returncode == 0, result.stdout + result.stderr


def test_the_working_tree_of_the_repository_has_no_secrets() -> None:
    result = run("dir", cwd=REPO)
    assert result.returncode == 0, result.stdout + result.stderr


# --- the one allowed escape hatch is narrow --------------------------------------------------------


def test_the_ignore_file_holds_only_exact_findings_with_a_reason() -> None:
    lines = (REPO / ".gitleaksignore").read_text(encoding="utf-8").splitlines()
    entries = [(i, line) for i, line in enumerate(lines) if line.strip() and not line.startswith("#")]
    assert len(entries) <= 10, (
        "the ignore file is for a handful of reviewed false positives, not a way around the scanner"
    )
    for index, entry in entries:
        parts = entry.split(":")
        assert len(parts) == 4, f"{entry!r}: use <commit>:<file>:<rule>:<line>"
        commit, file, rule, line = parts
        assert len(commit) == 40 and all(c in "0123456789abcdef" for c in commit), f"{entry!r}: a full commit hash"
        assert line.isdigit() and rule and file and not any(c in file for c in "*?["), (
            f"{entry!r}: an exact file and line, no pattern"
        )
        assert any(previous.startswith("#") for previous in lines[max(0, index - 3) : index]), (
            f"{entry!r} has no comment saying why"
        )


# --- the installed git hook, end to end ---------------------------------------------------------


@pytest.fixture
def hooked(workspace: Path, tmp_path_factory: pytest.TempPathFactory) -> Path:
    """The throwaway repository with REX's real pre-commit configuration installed as a git hook."""
    (workspace / "scripts").mkdir()
    (workspace / "scripts" / "gitleaks.py").write_text(SCRIPT.read_text(encoding="utf-8"), encoding="utf-8")
    # The other hooks in .pre-commit-config.yaml that run on these commits (the lint hooks see no Python or TS files).
    for name in ("check_repo_files.py", "check_commit_msg.py"):
        own = REPO / "scripts" / name
        (workspace / "scripts" / name).write_text(own.read_text(encoding="utf-8"), encoding="utf-8")
    (workspace / ".pre-commit-config.yaml").write_text(
        (REPO / ".pre-commit-config.yaml").read_text(encoding="utf-8"), encoding="utf-8"
    )
    env = {**os.environ, "PRE_COMMIT_HOME": str(tmp_path_factory.mktemp("pre-commit-home"))}
    installed = subprocess.run(
        [sys.executable, "-m", "pre_commit", "install"],
        cwd=workspace,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert installed.returncode == 0, installed.stdout + installed.stderr
    workspace_env[str(workspace)] = env
    return workspace


workspace_env: dict[str, dict[str, str]] = {}


def git_commit(root: Path, message: str = "docs: change") -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(root), "commit", "-m", message],
        capture_output=True,
        text=True,
        env=workspace_env[str(root)],
        check=False,
    )


def test_git_refuses_a_commit_that_contains_a_secret(hooked: Path) -> None:
    stage(hooked, "services/api/x.py", f"token = {fake_secrets()['github_pat']!r}\n")
    result = git_commit(hooked)
    assert result.returncode != 0, "the commit went through"
    head = subprocess.run(
        ["git", "-C", str(hooked), "rev-parse", "--verify", "HEAD"], capture_output=True, text=True, check=False
    )
    assert head.returncode != 0, "a commit was created despite the secret"


def test_git_accepts_a_clean_commit(hooked: Path) -> None:
    stage(hooked, "docs/a.md", "nothing secret\n")
    result = git_commit(hooked)
    assert result.returncode == 0, result.stdout + result.stderr


def test_git_refuses_a_commit_whose_message_is_not_conventional(hooked: Path) -> None:
    """Issue #33: `pre-commit install` also installs the commit-msg hook, and it stops a non-conventional subject."""
    stage(hooked, "docs/a.md", "nothing secret\n")
    result = git_commit(hooked, "change")
    assert result.returncode != 0, "the commit went through"
    assert "COMMIT-MSG" in result.stdout + result.stderr
    head = subprocess.run(
        ["git", "-C", str(hooked), "rev-parse", "--verify", "HEAD"], capture_output=True, text=True, check=False
    )
    assert head.returncode != 0, "a commit was created despite the message"
