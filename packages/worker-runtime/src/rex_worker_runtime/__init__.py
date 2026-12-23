"""The worker runtime (issue #54): hostile samples run only inside hardened sandboxes.

Three pieces:

- ``sandbox`` — the pure ``SandboxSpec`` and its hardened ``docker run`` argv builder:
  no network, read-only rootfs, no capabilities, fixed non-root user, pid/memory/cpu
  limits, noexec tmpfs, an allowlisted env (job fields only — never credentials).
- ``launcher`` — the ``SandboxLauncher`` protocol, the real ``DockerLauncher`` and the
  ``FakeLauncher`` for tests.
- ``worker`` — ``WorkerRuntime``: verifies the PASETO v4.public execution permit (#55)
  and binds every claim to the job before anything runs (deny by default, hard rule 3);
  runs the sandbox; relays a structured ``ToolResult`` (#60) as ``rex.job.result.v1``
  on the broker (#53). The sandbox itself has no network and holds no credentials.
"""

from rex_worker_runtime.launcher import DockerLauncher, FakeLauncher, SandboxLauncher, SandboxResult
from rex_worker_runtime.sandbox import ALLOWED_ENV_KEYS, SandboxLimits, SandboxSpec, build_spec
from rex_worker_runtime.worker import WorkerJob, WorkerRuntime

__all__ = [
    "ALLOWED_ENV_KEYS",
    "DockerLauncher",
    "FakeLauncher",
    "SandboxLauncher",
    "SandboxLimits",
    "SandboxResult",
    "SandboxSpec",
    "WorkerJob",
    "WorkerRuntime",
    "build_spec",
]
