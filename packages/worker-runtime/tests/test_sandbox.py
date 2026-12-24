"""SandboxSpec: every hardening flag and the env allowlist (issue #54, TDD).

The sandbox is the trust boundary for hostile samples (hard rules 5, 6). The docker
argv builder is pure, so every escape-attempt guarantee is asserted here without Docker:
if a future change drops a flag (``--network none``, ``--read-only`` ...), CI fails here
before anything ships.

Issues #257/#275 sharpen the output story: the writable output surface is a noexec,
nosuid, size-capped tmpfs inside the container (never a host bind — docker's ``-v``
cannot express noexec/nosuid), and the launcher persists it with ``docker cp``. The
container therefore runs NAMED (no ``--rm``): the launcher needs the name to copy the
output out and to clean the container up.
"""

from __future__ import annotations

import inspect
import json
import re
from pathlib import Path

import pytest
from rex_worker_runtime.sandbox import (
    ALLOWED_ENV_KEYS,
    SANDBOX_GRACE_SECONDS,
    SANDBOX_INPUT_MOUNT,
    SANDBOX_OUTPUT_MOUNT,
    SANDBOX_READY_MARKER,
    SANDBOX_USER,
    SANDBOX_WRAPPER_ARG0,
    SANDBOX_WRAPPER_SH,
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


def test_the_only_bind_is_the_read_only_input() -> None:
    """Issue #257: the output is a tmpfs, not a bind — no writable bind may exist at all
    (docker's ``-v`` mode syntax cannot carry noexec/nosuid, so a writable bind would be
    an exec-capable surface)."""
    argv = make_spec().to_docker_args()
    binds = [argv[i + 1] for i, v in enumerate(argv) if v in {"-v", "--volume"}]
    assert binds == [f"{Path('/tmp/rex/input')}:{SANDBOX_INPUT_MOUNT}:ro"], binds


def test_output_tmpfs_is_noexec_nosuid_and_size_capped() -> None:
    """Issue #257: the writable output is kernel-enforced noexec/nosuid and size-capped
    like /tmp. mode=1777 (world-writable inside the per-run, single-tenant container):
    CI proved the daemon does not honour uid= on --tmpfs, so a 0o750 root-owned mount
    locked the sandbox user out; the #275 boundary is the host-side 0o700 directory."""
    argv = make_spec().to_docker_args()
    tmpfs = [argv[i + 1] for i, v in enumerate(argv) if v == "--tmpfs"]
    output = [mount for mount in tmpfs if mount.startswith(f"{SANDBOX_OUTPUT_MOUNT}:")]
    assert len(output) == 1, tmpfs
    options = output[0].split(":", 1)[1].split(",")
    assert "rw" in options
    assert "noexec" in options, f"the output tmpfs must be noexec: {output[0]}"
    assert "nosuid" in options, f"the output tmpfs must be nosuid: {output[0]}"
    assert "mode=1777" in options
    assert any(option.startswith("size=") for option in options), "the output must be size-capped"


def test_the_container_is_detached_and_named_not_auto_removed() -> None:
    """Issues #257/#275: the output tmpfs dies with the container's mount namespace, so
    the launcher copies the output out of the RUNNING container: the run is detached and
    named, never --rm (the wrapper holds it open until the stop marker arrives)."""
    spec = make_spec()
    argv = spec.to_docker_args()
    assert "--detach" in argv
    assert "--rm" not in argv, "--rm would destroy the tmpfs before the output is copied out"
    assert argv[argv.index("--name") + 1] == spec.container_name


def test_the_tool_runs_under_the_persistence_wrapper() -> None:
    """The wrapper runs the tool argv ("$@"), drops the ready marker into the live
    tmpfs, waits for the launcher's stop marker, and exits with the tool's code."""
    spec = make_spec(argv=["python", "-m", "rex_analysis_worker"])
    argv = spec.to_docker_args()
    entry = argv.index("--entrypoint")
    assert argv[entry + 1] == "/bin/sh"
    image_index = argv.index("ghcr.io/affan80/rex-analysis-worker:dev")
    assert argv[image_index + 1 : image_index + 3] == ["-c", SANDBOX_WRAPPER_SH]
    assert argv[image_index + 3] == SANDBOX_WRAPPER_ARG0
    assert argv[image_index + 4 :] == ["python", "-m", "rex_analysis_worker"]
    assert "rex-sh" in SANDBOX_WRAPPER_SH or SANDBOX_WRAPPER_ARG0 == "rex-sh"
    assert SANDBOX_READY_MARKER in SANDBOX_WRAPPER_SH and SANDBOX_OUTPUT_MOUNT in SANDBOX_WRAPPER_SH
    assert f"sleep {SANDBOX_GRACE_SECONDS}" in SANDBOX_WRAPPER_SH, "the wrapper holds the tmpfs open for the copy"


def test_container_names_are_safe_and_unique() -> None:
    """The container name is generated per run, docker-valid, and derived from the job id."""
    docker_name = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]*$")
    first = make_spec(job_id="job-1")
    second = make_spec(job_id="job-1")
    third = make_spec(job_id="../../etc/passwd with spaces")
    for spec in (first, second, third):
        assert docker_name.fullmatch(spec.container_name), spec.container_name
        assert spec.container_name.startswith("rex-sbx-"), spec.container_name
    assert first.container_name != second.container_name, "each run gets its own container"
    assert "/" not in third.container_name and " " not in third.container_name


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
    assert argv[-7:] == [
        "ghcr.io/affan80/rex-analysis-worker:dev",
        "-c",
        SANDBOX_WRAPPER_SH,
        SANDBOX_WRAPPER_ARG0,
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
