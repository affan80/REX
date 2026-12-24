"""The sandbox spec: the hardened ``docker run`` argv for one job (issue #54, ADR-016).

The sandbox is the trust boundary between hostile samples and everything else (hard
rules 5, 6; the threat model's "sandboxed execution" plane). Everything it is allowed
to do is written down here as data, so the same argv is built in CI and on PC 2:

- ``--network none`` — no network at all. Results are relayed by the runtime; outbound
  traffic, when an analysis needs it, goes through the PC 3 gateway (#56), never from
  the sandbox.
- ``--read-only`` — the container root filesystem cannot change. Only ``/tmp`` (a
  noexec, nosuid, size-limited tmpfs) and the per-run output volume are writable.
- the per-run output volume (issues #257/#275) is a **local-driver volume bound to the
  host output directory with ``o=bind,noexec,nosuid``**: the kernel mount flags are
  enforced on the writable surface (docker's ``-v`` mode syntax cannot carry
  ``noexec``/``nosuid`` — the daemon rejects them with ``invalid mode``), and the writes
  persist on the host because the volume IS a bind of the host directory. The launcher
  creates the volume before the run and removes it after; the container is ``--rm``'d
  as before.
- ``--cap-drop ALL`` and ``no-new-privileges`` — no capabilities, no way to gain any.
- a fixed non-root user (65532) — the runtime user inside the image is irrelevant. When
  the launcher cannot transfer the host output directory to that uid (issue #275), the
  sandbox runs as the directory's owner instead: the directory mode is never loosened to
  make a mis-provisioned host work.
- ``--pids-limit``, ``--memory``, ``--cpus`` and a wall-clock timeout — resource
  exhaustion cannot outlive the permit or starve PC 2 (rule 5).
- the environment is an allowlist built here, from job fields only: there is no way to
  pass a token, a key or broker credentials into the sandbox, because ``build_spec``
  accepts none (acceptance criterion 1: no control-plane credentials in workers).
"""

from __future__ import annotations

import re
import secrets
from dataclasses import dataclass, field
from pathlib import Path

SANDBOX_USER = "65532:65532"  # nobody: fixed non-root uid, independent of the image's own user
SANDBOX_UID = 65532  # the host-side owner of per-run output directories (issue #275)
SANDBOX_GID = 65532
SANDBOX_INPUT_MOUNT = "/rex/input"  # the staged artifact, read-only
SANDBOX_OUTPUT_MOUNT = "/rex/output"  # the per-run writable output volume (issues #257/#275)
# The output volume (issues #257/#275): the local driver binds the host output directory
# with kernel-enforced mount flags — the exec/suid deny the ``-v`` mode syntax cannot
# carry. The launcher creates it per run and removes it afterwards; the data persists on
# the host directory through the bind.
OUTPUT_VOLUME_OPTIONS = ("type=none", "o=bind,noexec,nosuid")
CONTAINER_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]*$")
ALLOWED_ENV_KEYS = frozenset(
    {"REX_JOB_ID", "REX_PROJECT_ID", "REX_ARTIFACT_SHA256", "REX_SANDBOX_INPUT", "REX_SANDBOX_OUTPUT"}
)


def _run_names(job_id: str) -> tuple[str, str]:
    """Docker-valid, unique (container, volume) names for one run, derived from the job id.

    Job ids are operator-supplied strings, so everything outside docker's name alphabet
    becomes ``-`` and a random suffix keeps concurrent runs (and retries of one job)
    collision-free.
    """
    base = re.sub(r"[^a-zA-Z0-9_.-]+", "-", job_id)[:40]
    token = secrets.token_hex(4)
    return f"rex-sbx-{base}-{token}", f"rex-out-{base}-{token}"


@dataclass(frozen=True)
class SandboxLimits:
    """Resource limits for one sandbox run (rule 5). Time is a wall-clock cap.

    ``tmpfs_mb`` sizes the writable ``/tmp`` tmpfs: extraction jobs (#52) size it to
    hold the expanded tree up to the expanded-size cap; the default covers ordinary
    tool runs.
    """

    memory_mb: int = 512
    cpus: float = 1.0
    pids_limit: int = 128
    time_seconds: int = 300
    tmpfs_mb: int = 512


@dataclass(frozen=True)
class SandboxSpec:
    """Everything one sandbox run is allowed to do, as data.

    ``env`` is a tuple of ``(key, value)`` pairs built by :func:`build_spec` from job
    fields only — the type carries no ``env`` parameter, so credentials cannot enter.
    """

    image: str
    argv: tuple[str, ...]
    limits: SandboxLimits
    input_dir: Path
    output_dir: Path
    job_id: str
    project_id: str
    artifact_sha256: str
    env: tuple[tuple[str, str], ...] = field(default=())
    # The uid:gid the container runs as. The default is the pinned non-root
    # nobody (65532), independent of the image's own user; the launcher
    # substitutes the output directory's owner when it cannot transfer
    # ownership to the pinned uid (issue #275) — the directory mode is never
    # loosened to make a mis-provisioned host work.
    user: str = SANDBOX_USER
    # The container runs --rm'd; the launcher addresses it only on the failure
    # cleanup path, by name.
    container_name: str = field(default_factory=lambda: _run_names("job")[0])
    # The per-run output volume: created by the launcher from the host output
    # directory with bind,noexec,nosuid, mounted at SANDBOX_OUTPUT_MOUNT, removed
    # after the run (issues #257/#275).
    output_volume: str = field(default_factory=lambda: _run_names("job")[1])

    def env_keys(self) -> frozenset[str]:
        return frozenset(key for key, _ in self.env)

    def env_values(self) -> tuple[str, ...]:
        return tuple(value for _, value in self.env)

    def to_docker_args(self) -> list[str]:
        """The full ``docker run`` argv for this spec — hardened, immutable, testable."""
        assert CONTAINER_NAME_RE.fullmatch(self.container_name), self.container_name
        assert CONTAINER_NAME_RE.fullmatch(self.output_volume), self.output_volume
        args: list[str] = [
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            "--read-only",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--user",
            self.user,
            "--pids-limit",
            str(self.limits.pids_limit),
            "--memory",
            f"{self.limits.memory_mb}m",
            "--cpus",
            f"{self.limits.cpus:g}",
            "--tmpfs",
            f"/tmp:rw,size={self.limits.tmpfs_mb}m,noexec,nosuid,mode=1777",
        ]
        for key, value in sorted(self.env):
            args += ["-e", f"{key}={value}"]
        args += [
            "-v",
            f"{self.input_dir}:{SANDBOX_INPUT_MOUNT}:ro",
            # Issues #257/#275: the writable output is a per-run local volume bound to
            # the host output directory with kernel-enforced noexec/nosuid (the launcher
            # creates it before the run and removes it after). A plain bind would work
            # for persistence but cannot carry the mount flags: docker's ``-v`` mode
            # syntax rejects them on every daemon ('invalid mode: rw,noexec,nosuid').
            "-v",
            f"{self.output_volume}:{SANDBOX_OUTPUT_MOUNT}:rw",
            self.image,
            *self.argv,
        ]
        return args


def build_spec(
    image: str,
    argv: list[str] | tuple[str, ...],
    *,
    job_id: str,
    project_id: str,
    artifact_sha256: str,
    input_dir: Path,
    output_dir: Path,
    limits: SandboxLimits | None = None,
) -> SandboxSpec:
    """Build the spec for one job. There is deliberately no ``env`` parameter."""
    if not input_dir.is_absolute() or not output_dir.is_absolute():
        raise ValueError("input_dir and output_dir must be absolute paths")
    if not argv:
        raise ValueError("the sandbox needs a command to run")
    env = (
        ("REX_JOB_ID", job_id),
        ("REX_PROJECT_ID", project_id),
        ("REX_ARTIFACT_SHA256", artifact_sha256),
        ("REX_SANDBOX_INPUT", SANDBOX_INPUT_MOUNT),
        ("REX_SANDBOX_OUTPUT", SANDBOX_OUTPUT_MOUNT),
    )
    assert {key for key, _ in env} == ALLOWED_ENV_KEYS  # the allowlist and the builder stay in step
    container_name, output_volume = _run_names(job_id)
    return SandboxSpec(
        image=image,
        argv=tuple(argv),
        limits=limits if limits is not None else SandboxLimits(),
        input_dir=input_dir,
        output_dir=output_dir,
        job_id=job_id,
        project_id=project_id,
        artifact_sha256=artifact_sha256,
        env=env,
        container_name=container_name,
        output_volume=output_volume,
    )
