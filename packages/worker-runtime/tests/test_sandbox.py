"""SandboxSpec: every hardening flag and the env allowlist (issue #54, TDD).

The sandbox is the trust boundary for hostile samples (hard rules 5, 6). The docker
argv builder is pure, so every escape-attempt guarantee is asserted here without Docker:
if a future change drops a flag (``--network none``, ``--read-only`` ...), CI fails here
before anything ships.
"""

from __future__ import annotations

import inspect
import json
from pathlib import Path

import pytest
from rex_worker_runtime.sandbox import (
    ALLOWED_ENV_KEYS,
    SANDBOX_INPUT_MOUNT,
    SANDBOX_OUTPUT_MOUNT,
    SANDBOX_USER,
    SandboxLimits,
    SandboxSpec,
    build_spec,
)


def make_spec(**overrides: object) -> SandboxSpec:
    """A spec for one analysis job: the defaults the runtime itself would pick."""
    args: dict[str, object] = {
        "image": "ghcr.io/affan80/rex-analysis-worker:dev",
        "argv": ["python", "-m", "rex_analysis_worker"],
        "job_id": "job-1",
        "project_id": "11111111-2222-3333-4444-555555555555",
        "artifact_sha256": "ab" * 32,
        "input_dir": Path("/tmp/rex/input"),
        "output_dir": Path("/tmp/rex/output"),
    }
    args.update(overrides)
    return build_spec(**args)  # type: ignore[arg-type]


def test_spec_is_frozen() -> None:
    spec = make_spec()
    with pytest.raises(Exception, match="assign"):
        spec.job_id = "job-2"  # type: ignore[misc]


def test_every_hardening_flag_is_present() -> None:
    argv = make_spec().to_docker_args()
    for flag in (
        "--network",
        "none",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--user",
        SANDBOX_USER,
        "--pids-limit",
        "--memory",
        "--cpus",
    ):
        assert flag in argv, f"missing hardening flag {flag!r} in {argv}"


def test_tmpfs_is_noexec_and_nosuid() -> None:
    argv = make_spec().to_docker_args()
    tmpfs = [argv[i + 1] for i, v in enumerate(argv) if v == "--tmpfs"]
    assert tmpfs, "the sandbox must mount /tmp as a size-limited tmpfs"
    for mount in tmpfs:
        assert "noexec" in mount, f"/tmp must be noexec: {mount}"
        assert "nosuid" in mount, f"/tmp must be nosuid: {mount}"
        assert "size=" in mount, f"/tmp must be size-limited: {mount}"


def test_input_is_read_only_and_output_is_separate() -> None:
    argv = make_spec().to_docker_args()
    binds = [argv[i + 1] for i, v in enumerate(argv) if v in {"-v", "--volume"}]
    assert f"{Path('/tmp/rex/input')}:{SANDBOX_INPUT_MOUNT}:ro" in binds, binds
    output_bind = [b for b in binds if SANDBOX_OUTPUT_MOUNT in b]
    assert output_bind, "the sandbox needs exactly one writable output mount"
    assert ":rw" in output_bind[0], "only the output mount may be writable"


def test_output_mount_is_noexec_and_nosuid() -> None:
    """Issue #257: the writable output bind mount must not allow exec or suid —
    nothing in a pipeline executes from output today, and this flag removes the
    whole class if a future tool change ever gains an exec path from
    attacker-influenced data."""
    argv = make_spec().to_docker_args()
    binds = [argv[i + 1] for i, v in enumerate(argv) if v in {"-v", "--volume"}]
    output_bind = [b for b in binds if SANDBOX_OUTPUT_MOUNT in b]
    assert output_bind, "the sandbox needs exactly one writable output mount"
    mount = output_bind[0]
    assert mount.endswith(":rw,noexec,nosuid"), f"the output mount must be rw,noexec,nosuid: {mount}"
    assert "noexec" in mount and "nosuid" in mount


def test_env_is_allowlisted_only() -> None:
    spec = make_spec()
    env = dict(spec.env)
    assert set(env) == ALLOWED_ENV_KEYS
    assert env["REX_JOB_ID"] == "job-1"
    assert env["REX_PROJECT_ID"] == "11111111-2222-3333-4444-555555555555"
    assert env["REX_ARTIFACT_SHA256"] == "ab" * 32
    assert json.loads(json.dumps(env))  # values are plain strings


def test_env_never_carries_credentials() -> None:
    """No token, key, secret or password may reach the sandbox env (acceptance: no
    control-plane credentials in workers)."""
    spec = make_spec()
    env = dict(spec.env)
    for key, value in env.items():
        assert "token" not in key.lower() and "key" not in key.lower() and "secret" not in key.lower()
        assert "paseto" not in value.lower()[:20]
        assert "BEGIN PRIVATE KEY" not in value
    assert len(env) == 5  # the five job fields, nothing else


def test_limits_propagate() -> None:
    limits = SandboxLimits(memory_mb=256, cpus=0.5, pids_limit=32, time_seconds=60)
    argv = make_spec(limits=limits).to_docker_args()

    def value_after(flag: str) -> str:
        return argv[argv.index(flag) + 1]

    assert value_after("--memory") == "256m"
    assert value_after("--cpus") == "0.5"
    assert value_after("--pids-limit") == "32"


def test_image_and_argv_come_last() -> None:
    argv = make_spec().to_docker_args()
    assert argv[-4:] == [
        "ghcr.io/affan80/rex-analysis-worker:dev",
        "python",
        "-m",
        "rex_analysis_worker",
    ]


def test_docker_socket_is_never_mounted() -> None:
    argv = make_spec().to_docker_args()
    binds = [argv[i + 1] for i, v in enumerate(argv) if v in {"-v", "--volume"}]
    for bind in binds:
        assert "docker.sock" not in bind, "the sandbox must never see the docker socket"


def test_spec_never_accepts_arbitrary_env() -> None:
    """build_spec takes no env parameter: the allowlist cannot be bypassed by a caller."""
    params = inspect.signature(build_spec).parameters
    assert "env" not in params and "environment" not in params


def test_spec_requires_absolute_dirs() -> None:
    with pytest.raises(ValueError, match="absolute"):
        make_spec(input_dir=Path("relative/input"))
    with pytest.raises(ValueError, match="absolute"):
        make_spec(output_dir=Path("relative/output"))
