#!/usr/bin/env python3
"""Pull request policy guard (issue #135). Standard library only.

Two rules that a pull request can break without any test failing. The workflow passes the pull request's
body and labels through environment variables (never through a script expression), and this script decides:

  PR-AGENT-ISSUE     agent configuration changed and the body links no issue (`Refs #N`, `Closes #N` ...)
  PR-AGENT-LINK      agent configuration changed and the body has no link to a comment on the linked issue
  PR-AGENT-APPROVAL  the linked comment is not the repository owner's, or is not on the linked issue
  PR-SEC-TEST        the `security` label is set, but no `tests/security/test_*.py` file was added or changed
  PR-SEC-SKIP        a changed security test is newly skipped for good (or cannot be read)
  PR-ERROR           the check could not run (bad input, git or GitHub failed): the run fails, never passes

Agent configuration is `.claude/`, `.mcp.json`, `CLAUDE.md`, `.github/workflows/`, `.github/actions/`, the
repository-file allowlist, this script and the two scripts that decide CI (`ci_changes.py`, `ci_passed.py`).
CLAUDE.md: agent config needs the owner's approval of the plan. Such a change is flagged on the run page (job
summary and annotation): the files, and whether the approval was verified. That flag replaces a label, which
would need a write token (owner decision on #135).
The approval is a comment on the linked issue that GitHub itself says the repository owner wrote: the script asks
the read-only GitHub API, so a pasted URL or a comment by anyone else proves nothing. Findings name files and
codes only; they never repeat the pull request text.

Limit: the check runs from the pull request's own checkout, so a pull request that removes the guard also removes
the check. This script is on the protected list so that edit needs the owner's comment; the `dev` ruleset requires
`CI passed`, and review of protected-file changes is the real boundary.

Dependabot's own pull requests may change workflow and action files (version pins) without an issue.

Exit codes: 0 fine (or not a pull request), 1 findings, 2 the check could not run.
Run (CI): python3 scripts/check_pr_policy.py --base <sha> --head <sha>
Environment: EVENT_NAME, PR_BODY, PR_LABELS (JSON list of names), GITHUB_REPOSITORY, GITHUB_REPOSITORY_OWNER,
PR_AUTHOR, GITHUB_TOKEN (read-only), GITHUB_API_URL (default https://api.github.com), GITHUB_STEP_SUMMARY (set by Actions).
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

PROTECTED_PREFIXES = (".claude/", ".github/workflows/", ".github/actions/")
DEPENDABOT = "dependabot[bot]"
DEPENDABOT_PREFIXES = (".github/workflows/", ".github/actions/")
PROTECTED_FILES = {
    ".mcp.json",
    "claude.md",
    ".github/repo-files-allowlist.txt",
    "scripts/check_pr_policy.py",
    "scripts/ci_changes.py",
    "scripts/ci_passed.py",
}
SECURITY_TESTS = "tests/security/"
LINKED_ISSUE = re.compile(r"(?<![\w/#])(?:close[sd]?|fix(?:e[sd]?)?|resolve[sd]?|refs?)\s+#(\d+)(?!\d)", re.IGNORECASE)
SLUG = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}
MAX_LINKS = 5
MAX_LISTED = 200
TIMEOUT_SECONDS = 20

Finding = tuple[str, str, str]  # (path, code, detail)
Fetch = Callable[[int], "dict[str, Any] | None"]
Read = Callable[[str], "str | None"]


class ApiError(RuntimeError):
    """GitHub could not be asked, or answered something unusable. The check fails: it never passes on a guess."""


class GitError(RuntimeError):
    pass


def show(text: str) -> str:
    """A path or name made safe to print: control characters and odd bytes are escaped."""
    return text if text.isprintable() else text.encode("unicode_escape").decode("ascii")


# --- agent configuration ------------------------------------------------------------------------


def agent_config_files(paths: Iterable[str]) -> list[str]:
    """The paths that are agent or CI configuration (compared without regard to case: macOS and Windows checkouts)."""
    found = []
    for path in paths:
        lower = path.lower()
        if lower in PROTECTED_FILES or lower.startswith(PROTECTED_PREFIXES):
            found.append(path)
    return found


def linked_issues(body: str) -> list[int]:
    """Issue numbers named by `Refs #N`, `Closes #N`, `Fixes #N`, `Resolves #N` in the body, ascending."""
    return sorted({int(number) for number in LINKED_ISSUE.findall(body)})


def approval_links(body: str, slug: str) -> list[tuple[int, int]]:
    """(issue, comment id) for each link to an issue comment in this repository, in order, once each."""
    pattern = re.compile(rf"https://github\.com/{re.escape(slug)}/issues/(\d+)#issuecomment-(\d+)(?!\d)", re.IGNORECASE)
    seen: list[tuple[int, int]] = []
    for issue, comment_id in pattern.findall(body):
        pair = (int(issue), int(comment_id))
        if pair not in seen:
            seen.append(pair)
    return seen


def is_owners_approval(comment: dict[str, Any], slug: str, owner: str, issues: list[int], linked_to: int) -> bool:
    """True if GitHub says the owner wrote this comment, on the issue the link named, and that issue is linked."""
    user = comment.get("user")
    login = user.get("login") if isinstance(user, dict) else None
    issue_url = comment.get("issue_url")
    if not isinstance(login, str) or not isinstance(issue_url, str):
        return False
    path = urllib.parse.urlparse(issue_url).path.rstrip("/").lower()
    expected = f"/repos/{slug}/issues/{linked_to}".lower()
    return (
        login.lower() == owner.lower()
        and comment.get("author_association") == "OWNER"
        and path.endswith(expected)
        and linked_to in issues
    )


@dataclass
class AgentReview:
    files: list[str] = field(default_factory=list)  # protected files the pull request changes
    findings: list[Finding] = field(default_factory=list)
    approval: tuple[int, int] | None = None  # (issue, comment id) GitHub confirmed as the owner's
    exempt: bool = False  # Dependabot's workflow-pin update


def review_agent_config(
    files: list[str], body: str, slug: str, owner: str, fetch: Fetch, author: str = ""
) -> AgentReview:
    protected = agent_config_files(files)
    if not protected:
        return AgentReview()
    # Dependabot bumps the pinned action versions; its login cannot be taken by a person (GitHub does not allow
    # brackets in logins). Anything beyond workflow and action files from it still needs the owner.
    if author == DEPENDABOT and all(path.lower().startswith(DEPENDABOT_PREFIXES) for path in protected):
        return AgentReview(protected, exempt=True)
    where = show(protected[0])
    changed = f"{len(protected)} agent configuration file(s) changed"
    issues = linked_issues(body)
    if not issues:
        finding = (where, "PR-AGENT-ISSUE", f"{changed}; link the issue with `Refs #N` in the pull request body")
        return AgentReview(protected, [finding])
    links = approval_links(body, slug)
    if not links:
        detail = (
            f"{changed}; the body must link the owner's approval, a comment on the linked issue "
            f"(https://github.com/{slug}/issues/N#issuecomment-ID)"
        )
        return AgentReview(protected, [(where, "PR-AGENT-LINK", detail)])
    for linked_to, comment_id in links[:MAX_LINKS]:
        if linked_to not in issues:
            continue
        comment = fetch(comment_id)
        if comment is not None and is_owners_approval(comment, slug, owner, issues, linked_to):
            return AgentReview(protected, approval=(linked_to, comment_id))
    detail = (
        f"{changed}; no linked comment is one the repository owner wrote on a linked issue "
        "(the owner's login is read from GitHub, not from the pull request)"
    )
    return AgentReview(protected, [(where, "PR-AGENT-APPROVAL", detail)])


def check_agent_config(
    files: list[str], body: str, slug: str, owner: str, fetch: Fetch, author: str = ""
) -> list[Finding]:
    return review_agent_config(files, body, slug, owner, fetch, author).findings


def summary_markdown(review: AgentReview, slug: str) -> str:
    """The flag for the run page; empty when no agent configuration changed. File names go in a code block whose
    fence is longer than any backtick run in them, so a name can never turn into links, images or HTML."""
    if not review.files:
        return ""
    names = [show(path) for path in review.files[:MAX_LISTED]]
    if len(review.files) > MAX_LISTED:
        names.append(f"... and {len(review.files) - MAX_LISTED} more")
    longest = max((len(run) for name in names for run in re.findall(r"`+", name)), default=0)
    fence = "`" * max(4, longest + 1)
    if review.exempt:
        approval = "not needed (Dependabot updating pinned workflow actions)"
    elif review.approval:
        issue, comment_id = review.approval
        approval = (
            f"verified: [comment on #{issue}](https://github.com/{slug}/issues/{issue}#issuecomment-{comment_id})"
        )
    else:
        approval = "not verified, so this check fails (the log says why)"
    lines = [
        "### Agent configuration changed",
        "",
        f"{len(review.files)} file(s) that need the owner's approval. Owner approval: {approval}",
        "",
        "Files:",
        fence,
        *names,
        fence,
        "",
    ]
    return "\n".join(lines)


def annotation(review: AgentReview) -> str:
    """One workflow-command line; fixed words and a count only, never a name from the pull request."""
    if not review.files:
        return ""
    count = f"{len(review.files)} file(s)"
    if review.exempt:
        return (
            f"::notice title=Agent configuration changed::{count}; Dependabot workflow-pin update, no approval needed"
        )
    if review.approval:
        return f"::notice title=Agent configuration changed::{count}; owner approval verified"
    return f"::error title=Agent configuration changed::{count}; no verified owner approval"


def write_summary(text: str) -> None:
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not text or not path:
        return
    try:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(text)
    except OSError as exc:
        raise ValueError(f"cannot write the job summary: {type(exc).__name__}") from exc


# --- security tests ---------------------------------------------------------------------------------


def dotted(node: ast.AST) -> list[str]:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return parts[::-1]


def is_skip_marker(node: ast.AST) -> bool:
    """`pytest.mark.skip`, `unittest.skip(...)` or `skipif(True, ...)`: a skip that no condition can lift."""
    call = node if isinstance(node, ast.Call) else None
    name = dotted(call.func if call else node)
    if not name:
        return False
    if name[-1] == "skip" and (len(name) == 1 or name[-2] in {"mark", "unittest"}):
        return True
    if name[-1] == "skipif" and call is not None:
        condition = call.args[0] if call.args else next((k.value for k in call.keywords if k.arg == "condition"), None)
        return isinstance(condition, ast.Constant) and condition.value is True
    return False


def skips_at_top_level(body: list[ast.stmt]) -> bool:
    """A statement that always runs and skips: `pytest.skip(...)`, `raise unittest.SkipTest(...)`."""
    for statement in body:
        if isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Call):
            name = dotted(statement.value.func)
            if name[-2:] == ["pytest", "skip"]:
                return True
        if isinstance(statement, ast.Raise) and statement.exc is not None:
            raised = statement.exc.func if isinstance(statement.exc, ast.Call) else statement.exc
            if dotted(raised)[-1:] == ["SkipTest"]:
                return True
    return False


def has_skip_mark(value: ast.AST) -> bool:
    items = value.elts if isinstance(value, (ast.List, ast.Tuple)) else [value]
    return any(is_skip_marker(item) for item in items)


def pytestmark_skips(body: list[ast.stmt]) -> bool:
    for statement in body:
        if isinstance(statement, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == "pytestmark" for target in statement.targets
        ):
            if has_skip_mark(statement.value):
                return True
    return False


def unconditional_skips(source: str) -> set[str]:
    """Names of tests (or classes, or `<module>`) in `source` that are skipped whatever the environment. May raise SyntaxError."""
    tree = ast.parse(source)
    found: set[str] = set()
    if pytestmark_skips(tree.body) or skips_at_top_level(tree.body):
        found.add("<module>")

    def walk(body: list[ast.stmt], prefix: str) -> None:
        for node in body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if any(is_skip_marker(d) for d in node.decorator_list) or skips_at_top_level(node.body):
                    found.add(prefix + node.name)
            elif isinstance(node, ast.ClassDef):
                if any(is_skip_marker(d) for d in node.decorator_list) or pytestmark_skips(node.body):
                    found.add(prefix + node.name)
                walk(node.body, f"{prefix}{node.name}.")

    walk(tree.body, "")
    return found


def skips_or_none(source: str) -> set[str] | None:
    """unconditional_skips, or None when the source does not parse (separate clauses: see test_script_compat.py)."""
    try:
        return unconditional_skips(source)
    except SyntaxError:
        return None
    except ValueError:  # e.g. a null byte in the source
        return None


def is_security_test(path: str) -> bool:
    name = path.rsplit("/", 1)[-1]
    return path.startswith(SECURITY_TESTS) and name.startswith("test_") and name.endswith(".py")


def check_security_tests(
    labels: list[str], changes: list[tuple[str, str]], read_base: Read, read_head: Read
) -> list[Finding]:
    """`changes` is (git status letter, path). Deleting a test never counts as adding one."""
    findings: list[Finding] = []
    tests = sorted(path for status, path in changes if status in {"A", "M", "T"} and is_security_test(path))
    if "security" in {label.strip().lower() for label in labels} and not tests:
        findings.append(
            (
                SECURITY_TESTS.rstrip("/"),
                "PR-SEC-TEST",
                "the `security` label is set but no tests/security/test_*.py file was added or changed; "
                "a security change needs a regression test that fails without it",
            )
        )
    for path in tests:
        head = read_head(path)
        if head is None:
            findings.append((show(path), "PR-SEC-SKIP", "the changed test file cannot be read"))
            continue
        now = skips_or_none(head)
        if now is None:
            findings.append(
                (show(path), "PR-SEC-SKIP", "the changed test file does not parse, so its skips cannot be checked")
            )
            continue
        before_text = read_base(path)
        before = skips_or_none(before_text) if before_text is not None else set()
        before = before or set()
        added = sorted(now - before)
        if added:
            names = ", ".join(show(name) for name in added)
            findings.append(
                (
                    show(path),
                    "PR-SEC-SKIP",
                    f"newly skipped with no condition: {names}; a skipped security test proves nothing",
                )
            )
    return findings


# --- git and GitHub -------------------------------------------------------------------------------


def git(*args: str) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(["git", *args], capture_output=True, check=False)


def changed_files(base: str, head: str) -> list[tuple[str, str]]:
    """(status letter, path) per changed file, renames split into a delete and an add so both paths count."""
    result = git("diff", "--no-renames", "--name-status", "-z", base, head)
    if result.returncode != 0:
        raise GitError("git diff failed: are the base and head commits present (fetch-depth: 0)?")
    parts = result.stdout.decode("utf-8", errors="surrogateescape").split("\0")
    changes = []
    for index in range(0, len(parts) - 1, 2):
        changes.append((parts[index][:1], parts[index + 1]))
    return changes


def file_at(rev: str) -> Read:
    def read(path: str) -> str | None:
        result = git("show", f"{rev}:{path}")
        if result.returncode != 0:
            return None
        try:
            return result.stdout.decode("utf-8")
        except UnicodeDecodeError:
            return None

    return read


class NoRedirects(urllib.request.HTTPRedirectHandler):
    """The token goes to the API host only: a redirect elsewhere is an error, not something to follow."""

    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def comment_fetcher(api_url: str, slug: str, token: str) -> Fetch:
    parsed = urllib.parse.urlparse(api_url)
    if parsed.scheme != "https" and not (parsed.scheme == "http" and parsed.hostname in LOCAL_HOSTS):
        raise ApiError("GITHUB_API_URL must be https (plain http only for a local test server)")
    opener = urllib.request.build_opener(NoRedirects)

    def fetch(comment_id: int) -> dict[str, Any] | None:
        if not token:
            raise ApiError("GITHUB_TOKEN is not set, so the approval comment cannot be checked")
        request = urllib.request.Request(
            f"{api_url.rstrip('/')}/repos/{slug}/issues/comments/{comment_id}",
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "rex-pr-policy-check",
            },
        )
        try:
            with opener.open(request, timeout=TIMEOUT_SECONDS) as response:
                data = json.loads(response.read(1_000_000))
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return None
            raise ApiError(f"GitHub answered HTTP {exc.code} for the approval comment") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise ApiError(f"GitHub could not be reached: {type(exc).__name__}") from exc
        except ValueError as exc:
            raise ApiError("GitHub answered something that is not JSON") from exc
        if not isinstance(data, dict):
            raise ApiError("GitHub answered something unexpected for the approval comment")
        return data

    return fetch


# --- command line -------------------------------------------------------------------------------------


def parse_labels(raw: str) -> list[str]:
    try:
        value = json.loads(raw)
    except ValueError as exc:
        raise ValueError("PR_LABELS is not JSON") from exc
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ValueError("PR_LABELS must be a JSON list of label names")
    return value


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="REX pull request policy guard")
    parser.add_argument("--base", required=True)
    parser.add_argument("--head", required=True)
    args = parser.parse_args(argv)
    env = os.environ
    if env.get("EVENT_NAME") != "pull_request":
        print("PR policy: not a pull request, nothing to check")
        return 0
    try:
        slug = env.get("GITHUB_REPOSITORY", "")
        owner = env.get("GITHUB_REPOSITORY_OWNER", "")
        raw_labels = env.get("PR_LABELS")
        if not SLUG.match(slug) or not owner or raw_labels is None:
            raise ValueError("GITHUB_REPOSITORY, GITHUB_REPOSITORY_OWNER and PR_LABELS must be set")
        labels = parse_labels(raw_labels)
        changes = changed_files(args.base, args.head)
        fetch = comment_fetcher(env.get("GITHUB_API_URL", "https://api.github.com"), slug, env.get("GITHUB_TOKEN", ""))
        agent = review_agent_config(
            [path for _, path in changes], env.get("PR_BODY", ""), slug, owner, fetch, env.get("PR_AUTHOR", "")
        )
        findings = agent.findings + check_security_tests(labels, changes, file_at(args.base), file_at(args.head))
        write_summary(summary_markdown(agent, slug))
    except (ValueError, ApiError, GitError) as exc:
        print(f"PR-ERROR {exc}")
        return 2
    if agent.files:
        print(annotation(agent))
    if findings:
        print("\n".join(f"{path}: {code} {detail}" for path, code, detail in findings))
        return 1
    print("PR policy: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
