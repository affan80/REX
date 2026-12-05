"""The service image builds, runs as a non-root user and reports health (REX_STACK_TESTS=1; needs Docker + network)."""

from __future__ import annotations

import json
import os
import secrets
import subprocess
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
pytestmark = pytest.mark.skipif(
    os.environ.get("REX_STACK_TESTS") != "1", reason="set REX_STACK_TESTS=1 to build the image with Docker"
)


def docker(*args: str, timeout: int = 600) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout, check=False)


@pytest.fixture(scope="module")
def image() -> Iterator[str]:
    tag = f"rex-api-test:{secrets.token_hex(4)}"
    built = docker("build", "-f", "services/api/Dockerfile", "-t", tag, str(REPO))
    assert built.returncode == 0, built.stdout[-2000:] + built.stderr[-3000:]
    yield tag
    docker("rmi", "--force", tag)


def test_the_image_runs_as_a_non_root_user_and_has_a_healthcheck(image: str) -> None:
    config = json.loads(docker("image", "inspect", image).stdout)[0]["Config"]
    assert config["User"] == "10001:10001"
    assert config["Healthcheck"]["Test"][0] == "CMD"
    uid = docker("run", "--rm", "--entrypoint", "id", image, "-u").stdout.strip()
    assert uid == "10001"


def test_the_base_images_are_pinned_by_digest() -> None:
    lines = [ln for ln in (REPO / "services/api/Dockerfile").read_text().splitlines() if ln.startswith("FROM ")]
    assert lines and all("@sha256:" in ln for ln in lines)


def test_a_running_container_becomes_healthy(image: str) -> None:
    name = f"rex-api-health-{secrets.token_hex(4)}"
    started = docker("run", "-d", "--name", name, "--health-interval=1s", "--health-start-period=1s", image)
    assert started.returncode == 0, started.stderr
    try:
        status = ""
        for _ in range(40):
            status = docker("inspect", "--format", "{{.State.Health.Status}}", name).stdout.strip()
            if status == "healthy":
                break
            time.sleep(1)
        assert status == "healthy", docker("logs", name).stdout + docker("logs", name).stderr
    finally:
        docker("rm", "--force", name)
