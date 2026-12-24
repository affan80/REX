"""The sandbox spec: the hardened ``docker run`` argv for one job (issue #54, ADR-016).

The sandbox is the trust boundary between hostile samples and everything else (hard
rules 5, 6; the threat model's "sandboxed execution" plane). Everything it is allowed
to do is written down here as data, so the same argv is built in CI and on PC 2:

- ``--network none`` — no network at all. Results are relayed by the runtime; outbound
  traffic, when an analysis needs it, goes through the PC 3 gateway (#56), never from
  the sandbox.
- ``--read-only`` — the container root filesystem cannot change. Only ``/tmp`` and the
  per-run output directory are writable, both as size-capped tmpfs mounts.
- the output directory (issues #257/#275) is a **tmpfs** — ``noexec``/``nosuid`` are
  kernel-enforced and it is the only writable surface besides /tmp. It is deliberately not a
  host bind: docker's ``-v`` mode syntax cannot carry ``noexec``/``nosuid``, so a bind
  would be an exec-capable surface. A tmpfs dies with the container's mount namespace,
  so the container runs DETACHED under a wrapper shell (SANDBOX_WRAPPER_SH) that drops a
  ready marker into the live tmpfs and waits for a stop marker; the launcher copies the
  output out of the RUNNING container, then releases it and reads the tool's exit code
  and streams.
- ``--cap-drop ALL`` and ``no-new-privileges`` — no capabilities, no way to gain any.
- a fixed non-root user (65532) — the runtime user inside the image is irrelevant.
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
SANDBOX_INPUT_MOUNT = "/rex/input"  # the staged artifact, read-only
SANDBOX_OUTPUT_MOUNT = "/rex/output"  # the per-run writable output tmpfs (issues #257/#275)
CONTAINER_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]*$")
# The persistence protocol (issues #257/#275): the output lives in an in-container tmpfs,
# which is destroyed when the container's mount namespace dies. The launcher therefore
# runs the container DETACHED, wraps the tool argv in a shell that (a) runs the tool, (b)
# drops a ready marker into the live tmpfs so the launcher can copy the output OUT of the
# running container, and (c) waits for a stop marker (the launcher copies it IN) before
# exiting with the tool's exit code. The markers are runtime metadata, never tool output.
SANDBOX_READY_MARKER = ".rex-ready"  # dropped into the output tmpfs after the tool exits
SANDBOX_STOP_MARKER = ".rex-stop"  # copied in by the launcher to release the container
SANDBOX_WRAPPER_SH = f'"$@"; code=$?; : > {SANDBOX_OUTPUT_MOUNT}/{SANDBOX_READY_MARKER}; '
SANDBOX_WRAPPER_SH += f"while [ ! -e {SANDBOX_OUTPUT_MOUNT}/{SANDBOX_STOP_MARKER} ]; do sleep 0.05; done; exit $code"
SANDBOX_WRAPPER_ARG0 = "rex-sh"  # $0 for the wrapper shell; the tool argv follows as "$@"
ALLOWED_ENV_KEYS = frozenset(
    {"REX_JOB_ID", "REX_PROJECT_ID", "REX_ARTIFACT_SHA256", "REX_SANDBOX_INPUT", "REX_SANDBOX_OUTPUT"}
)


def _container_name(job_id: str) -> str:
    """A docker-valid, unique container name for one run, derived from the job id.

    Job ids are operator-supplied strings, so everything outside docker's name alphabet
    becomes ``-`` and a random suffix keeps concurrent runs (and retries of one job)
    collision-free.
    """
    base = re.sub(r"[^a-zA-Z0-9_.-]+", "-", job_id)[:40]
    return f"rex-sbx-{base}-{secrets.token_hex(4)}"


@dataclass(frozen=True)
class SandboxLimits:
    """Resource limits for one sandbox run (rule 5). Time is a wall-clock cap.

    ``tmpfs_mb`` sizes BOTH writable tmpfs mounts — the ``/tmp`` scratch and the per-run
    output tmpfs (issues #257/#275): extraction jobs (#52) size them to hold the expanded
    tree up to the expanded-size cap; the default covers ordinary tool runs.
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
    # The container runs named, not --rm: the launcher copies the output tmpfs out of
    # the exited container and removes it (issues #257/#275). build_spec derives the
    # name from the job id plus a random suffix.
    container_name: str = field(default_factory=lambda: _container_name("job"))

    def env_keys(self) -> frozenset[str]:
        return frozenset(key for key, _ in self.env)

    def env_values(self) -> tuple[str, ...]:
        return tuple(value for _, value in self.env)

    def to_docker_args(self) -> list[str]:
        """The full ``docker run`` argv for this spec — hardened, immutable, testable.

        The container runs DETACHED (the launcher persists the output tmpfs out of the
        RUNNING container — issues #257/#275) and NAMED (the launcher addresses it for
        the copies and the cleanup), and the tool argv runs under the persistence
        wrapper shell (see SANDBOX_WRAPPER_SH), as the pinned non-root user.
        """
        assert CONTAINER_NAME_RE.fullmatch(self.container_name), self.container_name
        args: list[str] = [
            "docker",
            "run",
            "--detach",
            "--name",
            self.container_name,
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
            # Issues #257/#275: the writable output is a tmpfs — kernel-enforced noexec
            # and nosuid, size-capped like /tmp. It is not a host bind: docker's ``-v``
            # mode syntax cannot carry noexec/nosuid, so a bind would be an exec-capable
            # surface; the launcher persists this tmpfs to the host output dir with
            # ``docker cp`` while the container runs. The mount is mode=1777 (world
            # writable inside the container, like /tmp): per-run, single-tenant, and the
            # #275 boundary is the host-side 0o700 directory only the launcher writes —
            # CI proved a uid=/gid=-restricted 0o750 tmpfs is not writable by the
            # sandbox user (the daemon does not honour uid= on --tmpfs).
            "--tmpfs",
            f"{SANDBOX_OUTPUT_MOUNT}:rw,noexec,nosuid,mode=1777,size={self.limits.tmpfs_mb}m",
            # The persistence wrapper: runs the tool as "$@", then holds the container
            # open for the output copy and the stop marker.
            "--entrypoint",
            "/bin/sh",
            self.image,
            "-c",
            SANDBOX_WRAPPER_SH,
            SANDBOX_WRAPPER_ARG0,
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
        container_name=_container_name(job_id),
    )
