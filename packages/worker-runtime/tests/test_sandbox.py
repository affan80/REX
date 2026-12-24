"""SandboxSpec: every hardening flag and the env allowlist (issue #54, TDD).

The sandbox is the trust boundary for hostile samples (hard rules 5, 6). The docker
argv builder is pure, so every escape-attempt guarantee is asserted here without Docker:
if a future change drops a flag (``--network none``, ``--read-only`` ...), CI fails here
before anything ships.

Issues #257/#275 sharpen the output story: the writable output is a per-run local
volume bound to the host output directory with kernel-enforced ``noexec``/``nosuid``
(docker's ``-v`` mode syntax cannot carry those flags — the daemon rejects them), and
the launcher transfers the host directory's ownership to the sandbox user (or runs the
sandbox as the directory's owner) so the directory is never world-writable.
"""

from __future__ import annotations

import inspect
import json
import re
from pathlib import Path

import pytest
from rex_worker_runtime.sandbox import (
    ALLOWED_ENV_KEYS,
    OUTPUT_VOLUME_OPTIONS,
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


def test_the_input_is_the_only_direct_bind() -> None:
    """The read-only artifact mount is the only direct ``-v`` bind. The writable output
    rides on a NAMED volume (issues #257/#275): its kernel flags come from the volume's
    bind options, because docker's ``-v`` mode syntax rejects noexec/nosuid on every
    daemon — a host-path bind would be an exec-capable surface."""
    argv = make_spec().to_docker_args()
    binds = [argv[i + 1] for i, v in enumerate(argv) if v in {"-v", "--volume"}]
    assert f"{Path('/tmp/rex/input')}:{SANDBOX_INPUT_MOUNT}:ro" in binds, binds
    for bind in binds:
        assert not bind.startswith(str(Path("/tmp/rex/output"))), (
            "the host output dir must not be bind-mounted directly"
        )


def test_output_is_a_per_run_local_volume() -> None:
    """Issues #257/#275: the writable output is the spec's per-run volume, mounted at
    the output mount point, writable — the kernel flags come from the volume's bind
    options, which the launcher applies at create time."""
    spec = make_spec()
    argv = spec.to_docker_args()
    mounts = [argv[i + 1] for i, v in enumerate(argv) if v in {"-v", "--volume"}]
    output = [m for m in mounts if m.startswith(f"{spec.output_volume}:")]
    assert len(output) == 1, mounts
    assert output[0] == f"{spec.output_volume}:{SANDBOX_OUTPUT_MOUNT}:rw"
    assert OUTPUT_VOLUME_OPTIONS == ("type=none", "o=bind,noexec,nosuid")


def test_container_and_volume_names_are_safe_and_unique() -> None:
    """The container and volume names are generated per run, docker-valid, and derived
    from the job id."""
    docker_name = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]*$")
    first = make_spec(job_id="job-1")
    second = make_spec(job_id="job-1")
    third = make_spec(job_id="../../etc/passwd with spaces")
    for spec in (first, second, third):
        assert docker_name.fullmatch(spec.container_name), spec.container_name
        assert docker_name.fullmatch(spec.output_volume), spec.output_volume
        assert spec.container_name.startswith("rex-sbx-"), spec.container_name
        assert spec.output_volume.startswith("rex-out-"), spec.output_volume
    assert first.container_name != second.container_name, "each run gets its own container"
    assert first.output_volume != second.output_volume, "each run gets its own volume"
    assert "/" not in third.container_name and " " not in third.container_name


def test_the_spec_keeps_the_pinned_user_until_ownership_cannot_transfer() -> None:
    """The spec's user is the pinned non-root nobody; only the launcher substitutes the
    output directory's owner when the chown is impossible (issue #275)."""
    spec = make_spec()
    assert spec.user == SANDBOX_USER
    argv = spec.to_docker_args()
    assert argv[argv.index("--user") + 1] == SANDBOX_USER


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
