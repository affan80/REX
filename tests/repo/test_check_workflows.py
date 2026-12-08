"""Red/green tests for scripts/check_workflows.py (issue #18, hard rule 14 supply chain).

Each case copies the real workflows into a temp repository, breaks exactly one rule and expects
the checker to name it. The real workflows must pass.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
CHECKER = REPO / "scripts" / "check_workflows.py"
SHA = "0123456789abcdef0123456789abcdef01234567"


def build(root: Path, mutate: Callable[[str], str] | None = None, composite: str | None = None) -> Path:
    shutil.copytree(REPO / ".github", root / ".github", ignore=shutil.ignore_patterns("dependency-review-config.yml"))
    ci = root / ".github" / "workflows" / "ci.yml"
    if mutate:
        mutated = mutate(ci.read_text(encoding="utf-8"))
        assert mutated != ci.read_text(encoding="utf-8"), "the mutation changed nothing: the test is wrong"
        ci.write_text(mutated, encoding="utf-8")
    if composite is not None:
        action = root / ".github" / "actions" / "setup" / "action.yml"
        action.write_text(composite, encoding="utf-8")
    return root


def run(root: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(CHECKER), "--root", str(root)], capture_output=True, text=True, check=False
    )


def codes(result: subprocess.CompletedProcess[str]) -> set[str]:
    return {
        parts[1] for line in result.stdout.splitlines() if len(parts := line.split()) >= 2 and parts[0].endswith(":")
    }


def test_the_real_workflows_pass() -> None:
    result = run(REPO)
    assert result.returncode == 0, result.stdout + result.stderr


def test_a_copy_of_the_real_workflows_passes(tmp_path: Path) -> None:
    result = run(build(tmp_path))
    assert result.returncode == 0, result.stdout


def sub(pattern: str, replacement: str, count: int = 1) -> Callable[[str], str]:
    return lambda text: re.sub(pattern, replacement, text, count=count, flags=re.MULTILINE)


BREAKS: list[tuple[str, str, Callable[[str], str]]] = [
    # default permissions and least privilege
    ("no_default_permissions", "WF-PERMISSIONS", sub(r"^permissions: \{\}\n", "")),
    (
        "default_permissions_not_empty",
        "WF-PERMISSIONS",
        sub(r"^permissions: \{\}\n", "permissions:\n  contents: read\n"),
    ),
    ("write_all", "WF-PERMISSIONS", sub(r"^permissions: \{\}\n", "permissions: write-all\n")),
    ("job_without_permissions", "WF-PERMISSIONS", sub(r"^    permissions:\n      contents: read\n", "")),
    ("job_with_write_permission", "WF-PERMISSIONS", sub(r"^      contents: read\n", "      contents: write\n")),
    # pinning
    ("tag_instead_of_sha", "WF-PIN", sub(r"@[0-9a-f]{40}", "@v7")),
    ("branch_instead_of_sha", "WF-PIN", sub(r"@[0-9a-f]{40}", "@main")),
    ("short_sha", "WF-PIN", sub(r"@[0-9a-f]{40}", "@3d3c42e")),
    ("uppercase_sha_is_not_a_commit_id_form", "WF-PIN", sub(r"@[0-9a-f]{40}", "@" + SHA.upper())),
    ("no_ref_at_all", "WF-PIN", sub(r"(uses: actions/checkout)@[0-9a-f]{40}", r"\1")),
    ("docker_without_digest", "WF-PIN", sub(r"(- uses: actions/checkout)@", r"- uses: docker://alpine:3.20 #")),
    # concurrency
    ("no_concurrency", "WF-CONCURRENCY", sub(r"^concurrency:\n(?:  .*\n)+", "")),
    ("never_cancels", "WF-CONCURRENCY", sub(r"cancel-in-progress: .*", "cancel-in-progress: false")),
    ("no_cancel_setting", "WF-CONCURRENCY", sub(r"^  cancel-in-progress: .*\n", "")),
    # triggers and secrets
    ("pull_request_target", "WF-TRIGGER", sub(r"^on:\n", "on:\n  pull_request_target:\n    branches: [dev]\n")),
    ("workflow_run", "WF-TRIGGER", sub(r"^on:\n", "on:\n  workflow_run:\n    workflows: [CI]\n")),
    ("a_secret", "WF-SECRETS", sub(r"^(    steps:\n)", "    env:\n      TOKEN: ${{ secrets.DEPLOY_TOKEN }}\n\\1")),
    ("secrets_inherit", "WF-SECRETS", sub(r"^(    runs-on: .*\n)", "\\1    secrets: inherit\n")),
    # checkout safety
    ("checkout_keeps_credentials", "WF-CHECKOUT", sub(r"persist-credentials: false", "persist-credentials: true")),
    ("checkout_without_the_setting", "WF-CHECKOUT", sub(r"^ +persist-credentials: false\n", "", count=100)),
    # script injection
    (
        "pr_title_in_run",
        "WF-INJECTION",
        sub(r"^(      - id: areas\n)", '      - run: echo "${{ github.event.pull_request.title }}"\n\\1'),
    ),
    (
        "head_ref_in_run",
        "WF-INJECTION",
        sub(r"^(      - id: areas\n)", "      - run: git checkout ${{ github.head_ref }}\n\\1"),
    ),
    (
        "comment_body_in_run",
        "WF-INJECTION",
        sub(r"^(      - id: areas\n)", "      - run: echo '${{ github.event.comment.body }}'\n\\1"),
    ),
    # a pipe hides the failure of the command before it
    (
        "pipe_without_pipefail",
        "WF-PIPEFAIL",
        sub(r"^(      - id: areas\n)", "      - run: python3 scripts/ci_changes.py | tee -a out.txt\n\\1"),
    ),
    # timeouts
    ("job_without_timeout", "WF-TIMEOUT", sub(r"^    timeout-minutes: \d+\n", "")),
]


@pytest.mark.parametrize(("name", "code", "mutate"), BREAKS, ids=[b[0] for b in BREAKS])
def test_each_broken_rule_is_reported(tmp_path: Path, name: str, code: str, mutate: Callable[[str], str]) -> None:
    result = run(build(tmp_path, mutate))
    assert result.returncode == 1, result.stdout
    assert code in codes(result), result.stdout


def test_a_pipe_is_fine_when_the_step_uses_bash_explicitly(tmp_path: Path) -> None:
    """`shell: bash` makes GitHub run the script with `-e -o pipefail`."""
    mutate = sub(
        r"^(      - id: areas\n)",
        "      - shell: bash\n        run: python3 scripts/ci_changes.py | tee -a out.txt\n\\1",
    )
    assert "WF-PIPEFAIL" not in codes(run(build(tmp_path, mutate)))


def test_a_pipe_is_fine_when_the_script_sets_pipefail(tmp_path: Path) -> None:
    mutate = sub(
        r"^(      - id: areas\n)", "      - run: |\n          set -o pipefail\n          echo hi | tee -a out.txt\n\\1"
    )
    assert "WF-PIPEFAIL" not in codes(run(build(tmp_path, mutate)))


def test_or_in_an_expression_or_script_is_not_a_pipe(tmp_path: Path) -> None:
    mutate = sub(r"^(      - id: areas\n)", "      - run: test -f a || echo ${{ github.sha || 'x' }}\n\\1")
    assert "WF-PIPEFAIL" not in codes(run(build(tmp_path, mutate)))


def test_the_github_token_secret_is_allowed(tmp_path: Path) -> None:
    result = run(build(tmp_path, sub(r"^(    steps:\n)", "    env:\n      T: ${{ secrets.GITHUB_TOKEN }}\n\\1")))
    assert "WF-SECRETS" not in codes(result)


def test_security_events_write_is_allowed_for_sarif_upload(tmp_path: Path) -> None:
    """`security-events: write` is required by upload-sarif (issue #25) and is safe:
    it only posts alerts, and fork pull requests get a read-only token so the step is skipped."""
    mutate = sub(r"^      contents: read\n", "      contents: read\n      security-events: write\n")
    result = run(build(tmp_path, mutate))
    assert "WF-PERMISSIONS" not in codes(result), result.stdout



def test_contents_write_is_rejected_outside_the_release_job(tmp_path: Path) -> None:
    root = build(tmp_path)
    ci = root / ".github" / "workflows" / "ci.yml"
    original = ci.read_text(encoding="utf-8")
    changed = re.sub(
        r"(^    permissions:\\n      contents: )read$",
        r"\\1write",
        original,
        count=1,
        flags=re.MULTILINE,
    )
    assert changed != original
    ci.write_text(changed, encoding="utf-8")
    result = run(root)
    assert result.returncode == 1, result.stdout
    assert "WF-PERMISSIONS" in codes(result), result.stdout


def test_release_workflow_may_write_contents_only_for_github_release(tmp_path: Path) -> None:
    result = run(build(tmp_path))
    assert result.returncode == 0, result.stdout + result.stderr

def test_other_write_permissions_are_still_rejected(tmp_path: Path) -> None:
    """Only `security-events` write is allowed; `contents: write` still fails (issue #25)."""
    mutate = sub(r"^      contents: read\n", "      contents: write\n")
    result = run(build(tmp_path, mutate))
    assert "WF-PERMISSIONS" in codes(result), result.stdout


def test_id_token_write_is_allowed_for_cosign_keyless(tmp_path: Path) -> None:
    """`id-token: write` is required by cosign keyless signing (issue #27) and is safe:
    it mints an ephemeral OIDC token; no stored key. Only runs on push to dev/main."""
    mutate = sub(r"^      contents: read\n", "      contents: read\n      id-token: write\n")
    result = run(build(tmp_path, mutate))
    assert "WF-PERMISSIONS" not in codes(result), result.stdout


def test_packages_write_is_allowed_for_ghcr_push(tmp_path: Path) -> None:
    """`packages: write` is required to push images to GitHub Container Registry (issue #27).
    It only affects the ghcr.io namespace, not repository code."""
    mutate = sub(r"^      contents: read\n", "      contents: read\n      packages: write\n")
    result = run(build(tmp_path, mutate))
    assert "WF-PERMISSIONS" not in codes(result), result.stdout


def test_an_expression_in_env_is_not_injection(tmp_path: Path) -> None:
    """The safe pattern: pass untrusted values through env and read them as shell variables."""
    result = run(
        build(tmp_path, sub(r"^(    steps:\n)", "    env:\n      TITLE: ${{ github.event.pull_request.title }}\n\\1"))
    )
    assert "WF-INJECTION" not in codes(result)


COMPOSITE_UNPINNED = """\
name: setup
description: x
runs:
  using: composite
  steps:
    - uses: astral-sh/setup-uv@v10
"""


def test_a_composite_action_must_pin_its_actions_too(tmp_path: Path) -> None:
    result = run(build(tmp_path, composite=COMPOSITE_UNPINNED))
    assert result.returncode == 1
    assert "WF-PIN" in codes(result)


def test_local_actions_need_no_pin(tmp_path: Path) -> None:
    result = run(build(tmp_path, sub(r"^(      - id: areas\n)", "      - uses: ./.github/actions/setup\n\\1")))
    assert "WF-PIN" not in codes(result)


def test_docker_images_pinned_by_digest_are_accepted(tmp_path: Path) -> None:
    digest = "sha256:" + "a" * 64
    result = run(build(tmp_path, sub(r"^(      - id: areas\n)", f"      - uses: docker://alpine@{digest}\n\\1")))
    assert "WF-PIN" not in codes(result)


def test_missing_workflows_directory_is_an_error(tmp_path: Path) -> None:
    result = run(tmp_path)
    assert result.returncode == 1
    assert "WF-FILES" in codes(result)


@pytest.mark.parametrize("text", ["", "{not yaml: [", "- a\n- b\n", "just a string\n"])
def test_unreadable_workflow_is_a_finding_not_a_crash(tmp_path: Path, text: str) -> None:
    root = build(tmp_path)
    (root / ".github" / "workflows" / "ci.yml").write_text(text, encoding="utf-8")
    result = run(root)
    assert result.returncode == 1
    assert "WF-YAML" in codes(result)
    assert "Traceback" not in result.stderr


def test_every_workflow_in_the_folder_is_checked(tmp_path: Path) -> None:
    root = build(tmp_path)
    shutil.copy(root / ".github/workflows/ci.yml", root / ".github/workflows/other.yaml")
    other = root / ".github/workflows/other.yaml"
    other.write_text(re.sub(r"@[0-9a-f]{40}", "@v1", other.read_text(encoding="utf-8")), encoding="utf-8")
    result = run(root)
    assert result.returncode == 1
    assert "other.yaml: WF-PIN" in result.stdout
