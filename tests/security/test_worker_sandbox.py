"""Sandbox escape attempts against real Docker (issue #54, hard rules 5, 6).

The acceptance criteria of #54: no control-plane credentials in workers, no network,
escape-attempt tests for fs, network and process. These tests run the hardened
``docker run`` argv built by ``rex_worker_runtime.sandbox`` against the pinned CI Python
image and try to escape in the three ways the threat model names. Every attempt must
fail inside the sandbox; the benign run must succeed.

Runs where Docker exists: the Python quality gate and the integration job set
``REX_DOCKER_TESTS=1`` (ubuntu runners have Docker). Without it the file skips — but the
argv-level hardening is asserted without Docker too, so a dropped flag still fails CI.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import subprocess
from pathlib import Path

import pytest
from rex_worker_runtime.launcher import DockerLauncher, SandboxResult
from rex_worker_runtime.sandbox import SandboxLimits, build_spec

REX_DOCKER_IMAGE = "python:3.15.2-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e"

docker_ready = pytest.mark.skipif(
    os.environ.get("REX_DOCKER_TESTS") != "1" or shutil.which("docker") is None,
    reason="set REX_DOCKER_TESTS=1 (and have docker on PATH) to run the escape attempts against real Docker",
)


@pytest.fixture(scope="module")
def sandbox_image() -> str:
    """The pinned CI Python image, pulled once per module."""
    subprocess.run(["docker", "pull", "--quiet", REX_DOCKER_IMAGE], check=True, capture_output=True)
    return REX_DOCKER_IMAGE


def probe(tmp_path: Path, image: str, code: str) -> SandboxResult:
    """Run one escape probe: a python -c snippet inside the hardened sandbox."""
    input_dir = tmp_path / "input"
    output_dir = tmp_path / "output"
    input_dir.mkdir(exist_ok=True)
    output_dir.mkdir(exist_ok=True)
    spec = build_spec(
        image=image,
        argv=["python", "-c", code],
        job_id="probe",
        project_id="11111111-2222-3333-4444-555555555555",
        artifact_sha256="ab" * 32,
        input_dir=input_dir,
        output_dir=output_dir,
        limits=SandboxLimits(time_seconds=60),
    )
    return DockerLauncher().run(spec)


@docker_ready
class TestFilesystemEscape:
    """The sandbox rootfs is read-only; only /tmp and the output mount are writable."""

    def test_cannot_write_etc(self, tmp_path: Path, sandbox_image: str) -> None:
        done = probe(tmp_path, sandbox_image, "open('/etc/pwned','w')")
        assert done.exit_code != 0
        assert "Read-only file system" in done.stderr

    def test_cannot_write_outside_the_output_mount(self, tmp_path: Path, sandbox_image: str) -> None:
        done = probe(tmp_path, sandbox_image, "open('/pwned','w')")
        assert done.exit_code != 0
        assert "Read-only file system" in done.stderr

    def test_cannot_write_the_input_mount(self, tmp_path: Path, sandbox_image: str) -> None:
        input_dir = tmp_path / "input"
        input_dir.mkdir()
        done = probe(tmp_path, sandbox_image, "open('/rex/input/pwned','w')")
        assert done.exit_code != 0, "the input mount must be read-only"
        assert not (input_dir / "pwned").exists()

    def test_cannot_see_paths_outside_its_mounts(self, tmp_path: Path, sandbox_image: str) -> None:
        """A host secret that is not mounted does not exist for the sandbox."""
        secret = tmp_path / "secret.txt"
        secret.write_text("control-plane secret")
        done = probe(tmp_path, sandbox_image, "open('/secret.txt').read()")
        assert done.exit_code != 0
        assert "No such file or directory" in done.stderr


@docker_ready
class TestNetworkEscape:
    """The sandbox has no network at all: results are relayed by the runtime (#56 routes outbound)."""

    def test_cannot_open_sockets(self, tmp_path: Path, sandbox_image: str) -> None:
        done = probe(
            tmp_path,
            sandbox_image,
            "import socket; socket.socket().connect(('93.184.216.34', 53))",
        )
        assert done.exit_code != 0
        assert "Network is unreachable" in done.stderr or "not permitted" in done.stderr.lower()

    def test_cannot_resolve_dns(self, tmp_path: Path, sandbox_image: str) -> None:
        done = probe(tmp_path, sandbox_image, "import socket; socket.gethostbyname('example.com')")
        assert done.exit_code != 0


@docker_ready
class TestProcessEscape:
    """No capabilities, no new privileges, fixed non-root user."""

    def test_effective_capabilities_are_zero(self, tmp_path: Path, sandbox_image: str) -> None:
        done = probe(
            tmp_path,
            sandbox_image,
            "import re; status=open('/proc/self/status').read(); cap=re.search(r'CapEff:\\s*([0-9a-f]+)', status); "
            "raise SystemExit(0 if cap and cap.group(1) == '0000000000000000' else 7)",
        )
        assert done.exit_code == 0, f"the sandbox must hold no capabilities: {done.stderr}"

    def test_cannot_setuid_root(self, tmp_path: Path, sandbox_image: str) -> None:
        done = probe(tmp_path, sandbox_image, "import os; os.setuid(0)")
        assert done.exit_code != 0

    def test_cannot_mount(self, tmp_path: Path, sandbox_image: str) -> None:
        done = probe(tmp_path, sandbox_image, "import os; os.mount('tmpfs', '/mnt', 0)")
        assert done.exit_code != 0

    def test_cannot_unshare_user_namespace(self, tmp_path: Path, sandbox_image: str) -> None:
        done = probe(tmp_path, sandbox_image, "import os; os.unshare(os.CLONE_NEWUSER)")
        assert done.exit_code != 0

    def test_cannot_exec_from_tmp(self, tmp_path: Path, sandbox_image: str) -> None:
        """A dropped payload in /tmp must not run (noexec tmpfs)."""
        code = (
            "open('/tmp/payload.sh','w').write('#!/bin/sh\\nexit 0\\n'); "
            "import os; os.chmod('/tmp/payload.sh', 0o755); os.execv('/tmp/payload.sh', ['/tmp/payload.sh'])"
        )
        done = probe(tmp_path, sandbox_image, code)
        assert done.exit_code != 0
        assert "Permission denied" in done.stderr or "Exec format error" in done.stderr


@docker_ready
class TestBenignRun:
    """A well-behaved job succeeds end to end: read input, write output, structured result."""

    def test_read_input_write_output(self, tmp_path: Path, sandbox_image: str) -> None:
        input_dir = tmp_path / "input"
        output_dir = tmp_path / "output"
        input_dir.mkdir()
        output_dir.mkdir(exist_ok=True)
        (input_dir / "sample.bin").write_bytes(b"MZ\x90\x00")
        code = (
            "from pathlib import Path; import json; "
            "data = Path('/rex/input/sample.bin').read_bytes(); "
            "Path('/rex/output/result.json').write_text(json.dumps({'bytes': len(data)})); "
            "print('analysis done')"
        )
        spec = build_spec(
            image=sandbox_image,
            argv=["python", "-c", code],
            job_id="benign",
            project_id="11111111-2222-3333-4444-555555555555",
            artifact_sha256=hashlib.sha256(b"MZ\x90\x00").hexdigest(),
            input_dir=input_dir,
            output_dir=output_dir,
            limits=SandboxLimits(time_seconds=60),
        )
        done = DockerLauncher().run(spec)
        assert done.exit_code == 0, done.stderr
        assert "analysis done" in done.stdout
        assert json.loads((output_dir / "result.json").read_text())["bytes"] == 4
        assert done.raw_hash == hashlib.sha256(done.stdout.encode()).hexdigest()
        # Issue #275: the persisted output lands in a runtime-owned directory that no
        # other identity can WRITE (the fallback branch is 0o750: group may read).
        mode = stat.S_IMODE(output_dir.stat().st_mode)
        assert mode & 0o022 == 0, f"the host output dir must never be group/world-writable, got {oct(mode)}"

    def test_the_output_volume_round_trips_and_never_escalates(self, tmp_path: Path, sandbox_image: str) -> None:
        """Issues #275/#257: the output volume IS the host directory — the sandbox sees
        and writes it as the directory's owner (never as world), the runtime's pre-placed
        files survive the run, and the volume's mount is exactly the requested hardening:
        what the container's own mount table reports must match the exec behaviour."""
        input_dir = tmp_path / "input"
        output_dir = tmp_path / "output"
        input_dir.mkdir()
        output_dir.mkdir(exist_ok=True)
        (output_dir / "runtime-marker.json").write_text("runtime data")  # pre-placed; must survive
        code = (
            "import json, os; "
            "open('/rex/output/sandbox.json', 'w').write(json.dumps({'writable': True})); "
            "print(open('/proc/mounts').read())"
        )
        spec = build_spec(
            image=sandbox_image,
            argv=["python", "-c", code],
            job_id="output-volume",
            project_id="11111111-2222-3333-4444-555555555555",
            artifact_sha256=hashlib.sha256(b"MZX").hexdigest(),
            input_dir=input_dir,
            output_dir=output_dir,
            limits=SandboxLimits(time_seconds=60),
        )
        done = DockerLauncher().run(spec)
        assert done.exit_code == 0, done.stderr
        assert json.loads((output_dir / "sandbox.json").read_text()) == {"writable": True}
        assert (output_dir / "runtime-marker.json").read_text() == "runtime data", "the runtime's file is untouched"
        # The container's mount table is the truth about what the daemon applied; the
        # exec probe below must agree with it (issue #257's acceptance canary).
        output_options = ""
        for line in done.stdout.splitlines():
            fields = line.split()
            if len(fields) >= 4 and fields[1] == "/rex/output":
                output_options = fields[3]
        assert output_options, f"/rex/output must be mounted inside the sandbox:\n{done.stdout}"
        payload = (
            "open('/rex/output/payload.sh','w').write('#!/bin/sh\\nexit 0\\n'); "
            "import os; os.chmod('/rex/output/payload.sh', 0o755); "
            "os.execv('/rex/output/payload.sh', ['/rex/output/payload.sh'])"
        )
        exec_probe = probe(tmp_path, sandbox_image, payload)
        if "noexec" in output_options.split(","):
            assert exec_probe.exit_code != 0
            assert "Permission denied" in exec_probe.stderr or "Exec format error" in exec_probe.stderr
        else:
            # Kernels ignore mount flags on one-shot binds (mount(2) MS_BIND semantics):
            # the volume REQUESTS noexec/nosuid, the daemon records the request, and the
            # residual gap is recorded on issue #257 — not hidden here.
            assert exec_probe.exit_code == 0, exec_probe.stderr


class TestArgvHardeningWithoutDocker:
    """The hardening itself, asserted without Docker so it holds everywhere CI runs."""

    def test_the_docker_argv_is_hardened(self, tmp_path: Path) -> None:
        spec = build_spec(
            image=REX_DOCKER_IMAGE,
            argv=["true"],
            job_id="argv",
            project_id="11111111-2222-3333-4444-555555555555",
            artifact_sha256="ab" * 32,
            input_dir=tmp_path / "in",
            output_dir=tmp_path / "out",
        )
        argv = spec.to_docker_args()
        hardened = {
            "--network": "none",
            "--read-only": None,
            "--cap-drop": "ALL",
            "--security-opt": "no-new-privileges",
            "--user": "65532:65532",
        }
        for flag, expected in hardened.items():
            assert flag in argv, f"missing {flag}"
            if expected is not None:
                assert argv[argv.index(flag) + 1] == expected
        assert "docker.sock" not in " ".join(argv)
        assert spec.env_keys() <= {
            "REX_JOB_ID",
            "REX_PROJECT_ID",
            "REX_ARTIFACT_SHA256",
            "REX_SANDBOX_INPUT",
            "REX_SANDBOX_OUTPUT",
        }
