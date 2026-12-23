"""The pull request policy guard: agent configuration needs the owner, security changes need a security test (#135).

`scripts/check_pr_policy.py` decides; the workflow only feeds it. Unit tests cover the decisions with a fake
GitHub; the command line tests run the real script against a real git repository and a real local HTTP
server standing in for the GitHub API, so the whole path (git diff, environment, HTTP, exit code) is exercised.
"""

from __future__ import annotations

import http.server
import importlib.util
import json
import os
import subprocess
import sys
import threading
from collections.abc import Iterator
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "check_pr_policy.py"
SPEC = importlib.util.spec_from_file_location("rex_check_pr_policy", SCRIPT)
assert SPEC and SPEC.loader
policy = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(policy)

SLUG = "owner-login/REX"
OWNER = "owner-login"


def comment(*, author: str = OWNER, association: str = "OWNER", issue: int = 135) -> dict:
    return {
        "user": {"login": author},
        "author_association": association,
        "issue_url": f"https://api.github.com/repos/{SLUG}/issues/{issue}",
    }


def link(issue: int = 135, cid: int = 777, slug: str = SLUG) -> str:
    return f"https://github.com/{slug}/issues/{issue}#issuecomment-{cid}"


class FakeGitHub:
    """Stands in for the API: returns canned comments by id and records every request."""

    def __init__(self, comments: dict[int, dict] | None = None, error: Exception | None = None) -> None:
        self.comments = comments or {}
        self.error = error
        self.requested: list[int] = []

    def __call__(self, comment_id: int) -> dict | None:
        self.requested.append(comment_id)
        if self.error:
            raise self.error
        return self.comments.get(comment_id)


def codes(findings: list) -> list[str]:
    return [f[1] for f in findings]


# --- which files need the owner ------------------------------------------------------------


@pytest.mark.parametrize(
    "path",
    [
        ".claude/settings.json",
        ".claude/hooks/guard_samples.py",
        ".mcp.json",
        "CLAUDE.md",
        ".github/workflows/ci.yml",
        ".github/actions/setup/action.yml",
        ".github/repo-files-allowlist.txt",
        "scripts/check_pr_policy.py",
        "scripts/ci_passed.py",
        "scripts/ci_changes.py",
        ".Claude/settings.json",
        "claude.md",
        ".GITHUB/Workflows/ci.yml",
    ],
)
def test_agent_configuration_paths_are_protected(path: str) -> None:
    assert policy.agent_config_files([path]) == [path]


@pytest.mark.parametrize(
    "path",
    [
        "docs/CLAUDE.md",
        "docs/.claude/notes.md",
        ".mcp.json.bak",
        ".github/dependabot.yml",
        ".github/workflows-notes.md",
        "claude.md.txt",
        "scripts/check_docs.py",
        "src/.github/workflows/x.yml",
    ],
)
def test_other_paths_are_not_protected(path: str) -> None:
    assert policy.agent_config_files([path]) == []


# --- the linked issue and the approval link -------------------------------------------------


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ("Closes #12", [12]),
        ("refs #135\n\nfixes #7 and Resolves #8", [7, 8, 135]),
        ("Refs: #5", []),
        ("see #5", []),
        ("Closes owner/other#9", []),
        ("", []),
        ("closes #12 closes #12", [12]),
    ],
)
def test_linked_issues(body: str, expected: list[int]) -> None:
    assert policy.linked_issues(body) == expected


def test_approval_links_only_count_for_this_repository() -> None:
    body = f"{link(135, 1)} and {link(135, 2, 'attacker/REX')} and {link(136, 3, SLUG.lower())}"
    assert policy.approval_links(body, SLUG) == [(135, 1), (136, 3)]


def test_a_link_to_a_pull_request_comment_is_not_an_approval() -> None:
    body = f"https://github.com/{SLUG}/pull/135#issuecomment-5"
    assert policy.approval_links(body, SLUG) == []


# --- agent configuration decisions ------------------------------------------------------------


def agent_check(body: str, files: list[str], gh: FakeGitHub, author: str = "someone") -> list:
    return policy.check_agent_config(files, body, SLUG, OWNER, gh, author)


def test_no_protected_change_needs_nothing_and_asks_github_nothing() -> None:
    gh = FakeGitHub()
    assert agent_check("no link at all", ["scripts/check_docs.py"], gh) == []
    assert gh.requested == []


def test_protected_change_without_a_linked_issue_fails() -> None:
    assert codes(agent_check(link(), [".mcp.json"], FakeGitHub({777: comment()}))) == ["PR-AGENT-ISSUE"]


def test_protected_change_without_an_approval_link_fails() -> None:
    assert codes(agent_check("Refs #135", [".mcp.json"], FakeGitHub())) == ["PR-AGENT-LINK"]


def test_a_comment_written_by_the_owner_on_the_linked_issue_is_accepted() -> None:
    gh = FakeGitHub({777: comment()})
    assert agent_check(f"Refs #135\n\nApproved: {link()}", [".claude/settings.json"], gh) == []
    assert gh.requested == [777]


def test_owner_login_is_compared_without_regard_to_case() -> None:
    gh = FakeGitHub({777: comment(author="OWNER-login")})
    assert agent_check(f"Refs #135 {link()}", ["CLAUDE.md"], gh) == []


@pytest.mark.parametrize(
    "bad",
    [
        comment(author="someone-else", association="NONE"),
        comment(author="someone-else"),  # right association label, wrong login
        comment(association="CONTRIBUTOR"),  # right login, not stamped as the owner by GitHub
        comment(issue=999),  # the owner wrote it, but on another issue
    ],
)
def test_a_comment_that_is_not_the_owners_approval_on_the_linked_issue_fails(bad: dict) -> None:
    findings = agent_check(f"Refs #135 {link()}", [".mcp.json"], FakeGitHub({777: bad}))
    assert codes(findings) == ["PR-AGENT-APPROVAL"]


def test_the_issue_in_the_link_text_is_not_trusted_the_api_answer_is() -> None:
    # The link says issue 135 (the linked one); GitHub says the comment lives on issue 999.
    gh = FakeGitHub({777: comment(issue=999)})
    assert codes(agent_check(f"Refs #135 {link(135, 777)}", [".mcp.json"], gh)) == ["PR-AGENT-APPROVAL"]


def test_a_link_to_an_unlinked_issue_fails_even_if_the_owner_wrote_it() -> None:
    gh = FakeGitHub({777: comment(issue=50)})
    assert codes(agent_check(f"Refs #135 {link(50, 777)}", [".mcp.json"], gh)) == ["PR-AGENT-APPROVAL"]


def test_a_comment_that_does_not_exist_fails() -> None:
    assert codes(agent_check(f"Refs #135 {link()}", [".mcp.json"], FakeGitHub())) == ["PR-AGENT-APPROVAL"]


def test_one_good_link_among_bad_ones_is_enough() -> None:
    gh = FakeGitHub({1: comment(author="x", association="NONE"), 2: comment()})
    assert agent_check(f"Refs #135 {link(135, 1)} {link(135, 2)}", [".mcp.json"], gh) == []


def test_a_github_failure_is_an_error_not_a_pass() -> None:
    gh = FakeGitHub(error=policy.ApiError("GitHub answered 500"))
    with pytest.raises(policy.ApiError):
        agent_check(f"Refs #135 {link()}", [".mcp.json"], gh)


def test_dependabot_may_update_workflow_pins_without_an_issue() -> None:
    files = [".github/workflows/ci.yml", ".github/actions/setup/action.yml"]
    assert agent_check("", files, FakeGitHub(), author="dependabot[bot]") == []


@pytest.mark.parametrize(
    ("author", "files"),
    [
        ("dependabot[bot]", [".github/workflows/ci.yml", ".claude/settings.json"]),
        ("dependabot[bot]", [".mcp.json"]),
        ("dependabot[bot]", ["scripts/check_pr_policy.py"]),
        ("dependabot", [".github/workflows/ci.yml"]),
        ("Dependabot[bot]x", [".github/workflows/ci.yml"]),
        ("", [".github/workflows/ci.yml"]),
    ],
)
def test_the_dependabot_exemption_is_only_for_its_own_login_and_only_workflow_files(
    author: str, files: list[str]
) -> None:
    assert codes(agent_check("", files, FakeGitHub(), author=author)) == ["PR-AGENT-ISSUE"]


def test_findings_never_repeat_the_pull_request_text() -> None:
    body = "Refs #135 SECRET-BODY-TEXT " + link()
    findings = agent_check(body, [".mcp.json"], FakeGitHub({777: comment(author="x", association="NONE")}))
    assert "SECRET-BODY-TEXT" not in repr(findings)


# --- unconditional skips ------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("import pytest\n@pytest.mark.skip\ndef test_a(): pass\n", {"test_a"}),
        ("import pytest\n@pytest.mark.skip(reason='later')\ndef test_a(): pass\n", {"test_a"}),
        ("import pytest\n@pytest.mark.skipif(True, reason='x')\ndef test_a(): pass\n", {"test_a"}),
        ("import unittest\n@unittest.skip('x')\ndef test_a(): pass\n", {"test_a"}),
        ("import pytest\ndef test_a():\n    pytest.skip('x')\n    assert 1\n", {"test_a"}),
        ("import pytest\nclass TestX:\n    def test_a(self):\n        pytest.skip('x')\n", {"TestX.test_a"}),
        ("import pytest\n@pytest.mark.skip\nclass TestX:\n    def test_a(self): pass\n", {"TestX"}),
        ("import pytest\npytestmark = pytest.mark.skip\ndef test_a(): pass\n", {"<module>"}),
        ("import pytest\npytestmark = [pytest.mark.skip(reason='x')]\n", {"<module>"}),
        ("import pytest\npytest.skip('x', allow_module_level=True)\n", {"<module>"}),
        ("from pytest import mark\n@mark.skip\ndef test_a(): pass\n", {"test_a"}),
        (
            "import unittest\nclass T(unittest.TestCase):\n    def test_a(self):\n        raise unittest.SkipTest('x')\n",
            {"T.test_a"},
        ),
    ],
)
def test_unconditional_skips_are_found(source: str, expected: set[str]) -> None:
    assert policy.unconditional_skips(source) == expected


@pytest.mark.parametrize(
    "source",
    [
        "import pytest, os\n@pytest.mark.skipif(os.name == 'nt', reason='x')\ndef test_a(): pass\n",
        "import pytest\n@pytest.mark.skipif(not __import__('shutil').which('git'), reason='x')\ndef test_a(): pass\n",
        "import pytest, os\ndef test_a():\n    if not os.environ.get('X'):\n        pytest.skip('x')\n",
        "import pytest\n@pytest.mark.xfail\ndef test_a(): pass\n",
        "import pytest\n@pytest.mark.parametrize('x', [1])\ndef test_a(x): pass\n",
        "def test_a():\n    assert True\n",
    ],
)
def test_conditional_skips_and_other_marks_are_not_flagged(source: str) -> None:
    assert policy.unconditional_skips(source) == set()


# --- security test decisions ------------------------------------------------------------------------


def security_check(
    labels: list[str],
    changes: list[tuple[str, str]],
    base: dict[str, str] | None = None,
    head: dict[str, str] | None = None,
) -> list:
    base = base or {}
    head = head or {}
    return policy.check_security_tests(labels, changes, base.get, head.get)


TEST_FILE = "tests/security/test_new.py"
OK_SOURCE = "def test_a():\n    assert True\n"


def test_no_security_label_asks_nothing() -> None:
    assert security_check([], [("M", "services/api/x.py")]) == []


def test_security_label_with_a_new_security_test_passes() -> None:
    assert security_check(["security"], [("A", TEST_FILE)], head={TEST_FILE: OK_SOURCE}) == []


def test_security_label_with_a_changed_security_test_passes() -> None:
    assert (
        security_check(
            ["security"], [("M", TEST_FILE)], base={TEST_FILE: OK_SOURCE}, head={TEST_FILE: OK_SOURCE + "\n"}
        )
        == []
    )


def test_label_matching_ignores_case_and_surrounding_space() -> None:
    assert codes(security_check([" Security "], [("M", "services/api/x.py")])) == ["PR-SEC-TEST"]


@pytest.mark.parametrize(
    "changes",
    [
        [("M", "services/api/x.py")],
        [("D", TEST_FILE)],  # deleting a security test is not adding one
        [("A", "tests/security/README.md")],
        [("A", "tests/security/helpers.py")],
        [("A", "tests/repo/test_new.py")],
        [("A", "docs/tests/security/test_new.py")],
    ],
)
def test_security_label_without_a_security_test_fails(changes: list[tuple[str, str]]) -> None:
    assert codes(security_check(["security"], changes)) == ["PR-SEC-TEST"]


def test_a_new_unconditional_skip_fails() -> None:
    skip = "import pytest\n@pytest.mark.skip\ndef test_a(): pass\n"
    findings = security_check(["security"], [("A", TEST_FILE)], head={TEST_FILE: skip})
    assert codes(findings) == ["PR-SEC-SKIP"]
    assert findings[0][0] == TEST_FILE


def test_a_skip_that_was_already_there_is_not_new() -> None:
    skip = "import pytest\n@pytest.mark.skip\ndef test_a(): pass\n"
    changed = skip + "\ndef test_b():\n    assert 1\n"
    assert security_check(["security"], [("M", TEST_FILE)], base={TEST_FILE: skip}, head={TEST_FILE: changed}) == []


def test_skipping_a_second_test_in_a_file_that_already_skips_one_fails() -> None:
    one = "import pytest\n@pytest.mark.skip\ndef test_a(): pass\n"
    two = one + "@pytest.mark.skip\ndef test_b(): pass\n"
    findings = security_check(["security"], [("M", TEST_FILE)], base={TEST_FILE: one}, head={TEST_FILE: two})
    assert codes(findings) == ["PR-SEC-SKIP"]


def test_skips_are_checked_in_every_changed_security_test_not_only_the_first() -> None:
    other = "tests/security/test_other.py"
    skip = "import pytest\npytest.skip('x', allow_module_level=True)\n"
    findings = security_check(["security"], [("A", TEST_FILE), ("A", other)], head={TEST_FILE: OK_SOURCE, other: skip})
    assert [f[0] for f in findings] == [other]


def test_a_security_test_that_does_not_parse_fails() -> None:
    findings = security_check(["security"], [("A", TEST_FILE)], head={TEST_FILE: "def broken(:\n"})
    assert codes(findings) == ["PR-SEC-SKIP"]


def test_the_skip_check_applies_to_every_security_test_change_even_without_the_label() -> None:
    skip = "import pytest\n@pytest.mark.skip\ndef test_a(): pass\n"
    assert codes(security_check([], [("A", TEST_FILE)], head={TEST_FILE: skip})) == ["PR-SEC-SKIP"]


# --- command line, end to end -----------------------------------------------------------------------


class Api(http.server.BaseHTTPRequestHandler):
    comments: dict[int, dict] = {}
    status: int = 200
    seen: list[tuple[str, str | None]] = []

    def do_GET(self) -> None:  # noqa: N802
        Api.seen.append((self.path, self.headers.get("Authorization")))
        comment_id = int(self.path.rsplit("/", 1)[1])
        found = Api.comments.get(comment_id)
        status = Api.status if Api.status != 200 else (200 if found else 404)
        body = json.dumps(found if status == 200 else {"message": "x"}).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: object) -> None:
        pass


@pytest.fixture
def api() -> Iterator[str]:
    Api.comments, Api.status, Api.seen = {}, 200, []
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Api)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


def git(root: Path, *args: str) -> str:
    result = subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True, text=True)
    return result.stdout.strip()


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    git(root, "init", "-q")
    git(root, "config", "user.email", "t@example.com")
    git(root, "config", "user.name", "t")
    (root / "README.md").write_text("base\n")
    git(root, "add", "-A")
    git(root, "commit", "-qm", "base")
    return root


def change(root: Path, files: dict[str, str | None]) -> tuple[str, str]:
    """Commit `files` (None deletes) on top of the current commit; returns (base sha, head sha)."""
    base = git(root, "rev-parse", "HEAD")
    for name, text in files.items():
        path = root / name
        if text is None:
            path.unlink()
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
    git(root, "add", "-A")
    git(root, "commit", "-qm", "change")
    return base, git(root, "rev-parse", "HEAD")


# --- the flag on the check (replaces a label: owner decision on #135) ---------------------------------


def review(body: str, files: list[str], gh: FakeGitHub, author: str = "someone"):
    return policy.review_agent_config(files, body, SLUG, OWNER, gh, author)


def test_the_review_names_the_comment_that_approved() -> None:
    result = review(f"Refs #135 {link(135, 777)}", [".mcp.json", "CLAUDE.md"], FakeGitHub({777: comment()}))
    assert result.files == [".mcp.json", "CLAUDE.md"]
    assert result.findings == []
    assert result.approval == (135, 777)


def test_the_summary_lists_the_files_and_links_the_verified_approval() -> None:
    result = review(f"Refs #135 {link(135, 777)}", [".mcp.json", "CLAUDE.md"], FakeGitHub({777: comment()}))
    text = policy.summary_markdown(result, SLUG)
    assert "Agent configuration changed" in text
    assert ".mcp.json\nCLAUDE.md" in text
    assert f"verified: [comment on #135]({link(135, 777)})" in text


def test_the_summary_says_when_the_approval_is_missing() -> None:
    result = review("Refs #135", [".mcp.json"], FakeGitHub())
    assert result.approval is None
    assert "not verified" in policy.summary_markdown(result, SLUG)


def test_the_summary_says_when_dependabot_needs_no_approval() -> None:
    result = review("", [".github/workflows/ci.yml"], FakeGitHub(), author="dependabot[bot]")
    assert "not needed" in policy.summary_markdown(result, SLUG)


def test_nothing_is_flagged_when_no_agent_configuration_changed() -> None:
    assert policy.summary_markdown(review("", ["docs/a.md"], FakeGitHub()), SLUG) == ""


def test_file_names_in_the_summary_cannot_become_markup() -> None:
    hostile = ".claude/```\n<img src=x onerror=alert(1)>[link](https://evil.example)"
    text = policy.summary_markdown(review("Refs #135", [hostile], FakeGitHub()), SLUG)
    fence = text.split("\n")[text.split("\n").index("Files:") + 1]
    assert set(fence) == {"`"} and len(fence) > 3  # a fence longer than any backtick run in a name
    body = text.split(fence)[1]
    assert "<img" in body and "](https://evil.example)" in body  # inside the code block, shown as text


def run_cli(root: Path, base: str, head: str, api_url: str, **env: str) -> subprocess.CompletedProcess:
    full = {
        "PATH": os.environ["PATH"],
        "EVENT_NAME": "pull_request",
        "PR_BODY": "",
        "PR_LABELS": "[]",
        "GITHUB_REPOSITORY": SLUG,
        "GITHUB_REPOSITORY_OWNER": OWNER,
        "GITHUB_TOKEN": "test-token",
        "GITHUB_API_URL": api_url,
        **env,
    }
    return subprocess.run(
        [sys.executable, str(SCRIPT), "--base", base, "--head", head],
        cwd=root,
        env=full,
        capture_output=True,
        text=True,
        timeout=60,
    )


def test_cli_ignores_events_that_are_not_pull_requests(repo: Path, api: str) -> None:
    base, head = change(repo, {".mcp.json": "{}\n"})
    result = run_cli(repo, base, head, api, EVENT_NAME="push")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "not a pull request" in result.stdout


def test_cli_passes_an_ordinary_change(repo: Path, api: str) -> None:
    base, head = change(repo, {"docs/a.md": "x\n"})
    result = run_cli(repo, base, head, api)
    assert result.returncode == 0, result.stdout + result.stderr
    assert Api.seen == []


def test_cli_fails_agent_configuration_without_the_owner_and_never_echoes_the_body(repo: Path, api: str) -> None:
    base, head = change(repo, {".mcp.json": "{}\n"})
    result = run_cli(repo, base, head, api, PR_BODY="Refs #135 BODY-MARKER-12345")
    assert result.returncode == 1
    assert ".mcp.json: PR-AGENT-LINK" in result.stdout
    assert "BODY-MARKER-12345" not in result.stdout + result.stderr


def test_cli_passes_agent_configuration_with_the_owners_comment(repo: Path, api: str) -> None:
    Api.comments = {777: comment()}
    base, head = change(repo, {".github/workflows/x.yml": "name: x\n"})
    result = run_cli(repo, base, head, api, PR_BODY=f"Refs #135\n{link()}")
    assert result.returncode == 0, result.stdout + result.stderr
    assert Api.seen == [("/repos/owner-login/REX/issues/comments/777", "Bearer test-token")]


def test_cli_flags_agent_configuration_on_the_run_page(repo: Path, api: str, tmp_path: Path) -> None:
    Api.comments = {777: comment()}
    summary = tmp_path / "summary.md"
    base, head = change(repo, {".mcp.json": "{}\n"})
    result = run_cli(repo, base, head, api, PR_BODY=f"Refs #135\n{link()}", GITHUB_STEP_SUMMARY=str(summary))
    assert result.returncode == 0, result.stdout + result.stderr
    assert "::notice title=Agent configuration changed::1 file(s); owner approval verified" in result.stdout
    text = summary.read_text()
    assert ".mcp.json" in text and "verified" in text


def test_cli_flag_is_an_error_annotation_when_the_approval_is_missing(repo: Path, api: str, tmp_path: Path) -> None:
    summary = tmp_path / "summary.md"
    base, head = change(repo, {".mcp.json": "{}\n"})
    result = run_cli(repo, base, head, api, PR_BODY="Refs #135", GITHUB_STEP_SUMMARY=str(summary))
    assert result.returncode == 1
    assert "::error title=Agent configuration changed::1 file(s); no verified owner approval" in result.stdout
    assert "not verified" in summary.read_text()


def test_cli_writes_no_flag_for_an_ordinary_change(repo: Path, api: str, tmp_path: Path) -> None:
    summary = tmp_path / "summary.md"
    base, head = change(repo, {"docs/a.md": "x\n"})
    result = run_cli(repo, base, head, api, GITHUB_STEP_SUMMARY=str(summary))
    assert result.returncode == 0
    assert not summary.exists()
    assert "::" not in result.stdout


def test_cli_a_summary_that_cannot_be_written_fails_the_check(repo: Path, api: str, tmp_path: Path) -> None:
    Api.comments = {777: comment()}
    base, head = change(repo, {".mcp.json": "{}\n"})
    result = run_cli(repo, base, head, api, PR_BODY=f"Refs #135\n{link()}", GITHUB_STEP_SUMMARY=str(tmp_path))
    assert result.returncode == 2
    assert "PR-ERROR" in result.stdout


def test_cli_rejects_a_comment_from_someone_else(repo: Path, api: str) -> None:
    Api.comments = {777: comment(author="stranger", association="NONE")}
    base, head = change(repo, {"CLAUDE.md": "x\n"})
    result = run_cli(repo, base, head, api, PR_BODY=f"Refs #135\n{link()}")
    assert result.returncode == 1
    assert "PR-AGENT-APPROVAL" in result.stdout


def test_cli_dependabot_workflow_update_passes_and_a_human_one_does_not(repo: Path, api: str) -> None:
    base, head = change(repo, {".github/workflows/ci.yml": "name: x\n"})
    assert run_cli(repo, base, head, api, PR_AUTHOR="dependabot[bot]").returncode == 0
    assert run_cli(repo, base, head, api, PR_AUTHOR="someone").returncode == 1


def test_cli_deleting_a_protected_file_also_needs_the_owner(repo: Path, api: str) -> None:
    change(repo, {".claude/settings.json": "{}\n"})
    base, head = change(repo, {".claude/settings.json": None})
    assert run_cli(repo, base, head, api).returncode == 1


def test_cli_a_github_outage_fails_the_check(repo: Path, api: str) -> None:
    Api.status = 500
    base, head = change(repo, {".mcp.json": "{}\n"})
    result = run_cli(repo, base, head, api, PR_BODY=f"Refs #135\n{link()}")
    assert result.returncode == 2
    assert "PR-ERROR" in result.stdout


def test_cli_security_label_needs_a_security_test(repo: Path, api: str) -> None:
    base, head = change(repo, {"services/api/x.py": "x = 1\n"})
    result = run_cli(repo, base, head, api, PR_LABELS='["security"]')
    assert result.returncode == 1
    assert "PR-SEC-TEST" in result.stdout


def test_cli_security_label_with_a_real_security_test_passes(repo: Path, api: str) -> None:
    base, head = change(repo, {"services/api/x.py": "x = 1\n", TEST_FILE: OK_SOURCE})
    result = run_cli(repo, base, head, api, PR_LABELS='["security", "other"]')
    assert result.returncode == 0, result.stdout + result.stderr


def test_cli_a_new_skipped_security_test_fails(repo: Path, api: str) -> None:
    source = "import pytest\n@pytest.mark.skip\ndef test_a(): pass\n"
    base, head = change(repo, {TEST_FILE: source})
    result = run_cli(repo, base, head, api, PR_LABELS='["security"]')
    assert result.returncode == 1
    assert f"{TEST_FILE}: PR-SEC-SKIP" in result.stdout


def test_cli_skip_in_a_file_that_was_already_skipping_is_not_new(repo: Path, api: str) -> None:
    source = "import pytest\n@pytest.mark.skip\ndef test_a(): pass\n"
    change(repo, {TEST_FILE: source})
    base, head = change(repo, {TEST_FILE: source + "\ndef test_b():\n    assert 1\n"})
    assert run_cli(repo, base, head, api, PR_LABELS='["security"]').returncode == 0


@pytest.mark.parametrize("labels", ["not json", '{"a": 1}', "[1, 2]", ""])
def test_cli_unreadable_labels_stop_the_run(repo: Path, api: str, labels: str) -> None:
    base, head = change(repo, {"docs/a.md": "x\n"})
    result = run_cli(repo, base, head, api, PR_LABELS=labels)
    assert result.returncode == 2
    assert "PR-ERROR" in result.stdout


@pytest.mark.parametrize("missing", ["GITHUB_REPOSITORY", "GITHUB_REPOSITORY_OWNER", "PR_LABELS"])
def test_cli_missing_inputs_stop_the_run(repo: Path, api: str, missing: str) -> None:
    base, head = change(repo, {"docs/a.md": "x\n"})
    env = {
        "PATH": os.environ["PATH"],
        "EVENT_NAME": "pull_request",
        "PR_BODY": "",
        "PR_LABELS": "[]",
        "GITHUB_REPOSITORY": SLUG,
        "GITHUB_REPOSITORY_OWNER": OWNER,
        "GITHUB_TOKEN": "t",
        "GITHUB_API_URL": api,
    }
    del env[missing]
    result = subprocess.run(
        [sys.executable, str(SCRIPT), "--base", base, "--head", head],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 2
    assert "PR-ERROR" in result.stdout


def test_cli_a_bad_commit_stops_the_run(repo: Path, api: str) -> None:
    result = run_cli(repo, "0" * 40, "f" * 40, api)
    assert result.returncode == 2
    assert "PR-ERROR" in result.stdout


def test_cli_refuses_a_plain_http_api_that_is_not_local(repo: Path) -> None:
    base, head = change(repo, {".mcp.json": "{}\n"})
    result = run_cli(repo, base, head, "http://example.com", PR_BODY=f"Refs #135\n{link()}")
    assert result.returncode == 2
    assert "PR-ERROR" in result.stdout


# --- the workflow job -------------------------------------------------------------------------------------


def ci_workflow() -> dict:
    import yaml

    return yaml.safe_load((REPO / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))


def test_ci_runs_the_policy_job_and_ci_passed_waits_for_it() -> None:
    workflow = ci_workflow()
    assert "pr-policy" in workflow["jobs"]["ci-ok"]["needs"]
    assert {"edited", "labeled", "unlabeled", "synchronize"} <= set(workflow[True]["pull_request"]["types"])


def test_the_policy_job_reads_untrusted_text_only_through_env_and_has_read_rights_only() -> None:
    job = ci_workflow()["jobs"]["pr-policy"]
    step = next(s for s in job["steps"] if "check_pr_policy.py" in s.get("run", ""))
    assert "${{" not in step["run"]
    assert {"PR_BODY", "PR_LABELS", "PR_AUTHOR", "EVENT_NAME"} <= set(step["env"])
    assert set(job["permissions"].values()) == {"read"}
