"""The nightly upload performance baseline (issue #30).

Boots the compose subset the API needs (PostgreSQL, NATS, Versity, the collector), runs the real
API process, and measures how long artifact uploads take through the whole HTTP path: body limit
middleware, streaming SHA-256, S3 write, JetStream publish (the ack the API waits for).

Gated behind ``REX_PERF_TESTS=1`` and the registered ``perf`` marker: normal suites never run it
(the compose stack is slow to boot), and the PR gates deselect the marker (``-m 'not perf'``) so a
collected-but-skipped test cannot trip the fail-on-skip rule (conftest.py, REX_FAIL_ON_SKIP). The
nightly workflow (.github/workflows/performance.yml) runs the path for real.
Every duration is compared against the committed budget in ``baselines/upload.json``; with
``REX_PERF_OUT`` set, the measured values are written as JSON for the nightly workflow artifact.

The measurements are wall-clock seconds on one CI runner: budgets are generous upper bounds, not
SLOs (ADR on RPO/RTO targets is issue #16, a different concern).
"""

from __future__ import annotations

import json
import os
import secrets
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
PERF_TESTS = os.environ.get("REX_PERF_TESTS") == "1"

pytestmark = [
    pytest.mark.perf,  # the PR gates deselect this marker; the nightly workflow runs it
    pytest.mark.skipif(not PERF_TESTS, reason="set REX_PERF_TESTS=1 to run the performance suite"),
]

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:  # the walking-skeleton harness lives in tests/end-to-end
    sys.path.insert(0, str(REPO_ROOT / "tests" / "end-to-end"))

BASELINE = json.loads((Path(__file__).parent / "baselines" / "upload.json").read_text(encoding="utf-8"))

RUNS_PER_SIZE = 8
SIZES = {"1mb": 1 * 1024 * 1024, "8mb": 8 * 1024 * 1024}


def _percentile(values: list[float], fraction: float) -> float:
    """Nearest-rank percentile of a small sample (8 runs per size)."""
    ordered = sorted(values)
    index = max(0, min(len(ordered) - 1, round(fraction * (len(ordered) - 1))))
    return ordered[index]


def _measure_uploads(api_url: str, project: str) -> dict[str, float]:
    """Upload RUNS_PER_SIZE artifacts per size through the real API; return p50/p95 seconds."""
    import urllib.request

    durations: dict[str, list[float]] = {size: [] for size in SIZES}
    for _ in range(RUNS_PER_SIZE):
        for size, payload_size in SIZES.items():
            body = secrets.token_bytes(payload_size)
            request = urllib.request.Request(
                f"{api_url}/v1/projects/{project}/artifacts",
                data=body,
                method="POST",
                headers={"x-rex-artifact-id": f"perf-{uuid.uuid4()}", "Content-Type": "application/octet-stream"},
            )
            start = time.monotonic()
            with urllib.request.urlopen(request, timeout=120) as response:
                assert response.status == 201, response.read()
            durations[size].append(time.monotonic() - start)
    measured: dict[str, float] = {}
    for size in SIZES:
        measured[f"upload_{size}_p50_seconds"] = round(statistics.median(durations[size]), 3)
        measured[f"upload_{size}_p95_seconds"] = round(_percentile(durations[size], 0.95), 3)
    return measured


def test_upload_stays_within_the_stored_baseline() -> None:
    """The whole upload path stays inside the committed budget; measured values land in REX_PERF_OUT."""
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "rex_test_walking_skeleton", REPO / "tests" / "end-to-end" / "test_walking_skeleton.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    root = Path(tempfile.mkdtemp(prefix="rex-perf-"))
    shutil.copytree(REPO / "infrastructure" / "compose", root / "infrastructure" / "compose")
    ports = {name: _free_port() for name in module.PORT_NAMES}
    stack = module.SkeletonStack(root, f"rex-perf-{secrets.token_hex(4)}", ports)
    result = stack.script("up", "--services", "postgres", "versitygw", "nats", "otel-collector")
    assert result.returncode == 0, result.stdout + result.stderr
    try:
        creds = stack.credentials()
        migrated = subprocess.run(
            [sys.executable, "-m", "rex_migrations", "up", "--context", "api"],
            cwd=REPO,
            env={
                **stack.env,
                "REX_POSTGRES_HOST": "127.0.0.1",
                "REX_POSTGRES_PORT": str(ports["REX_POSTGRES_PORT"]),
                "REX_POSTGRES_USER": creds["REX_POSTGRES_USER"],
                "REX_POSTGRES_PASSWORD": creds["REX_POSTGRES_PASSWORD"],
                "REX_POSTGRES_DB": creds["REX_POSTGRES_DB"],
            },
            capture_output=True,
            text=True,
            check=False,
        )
        assert migrated.returncode == 0, migrated.stdout + migrated.stderr
        stack.start_api(creds)

        project = str(uuid.uuid4())
        measured = _measure_uploads(stack.api_url(), project)
        for key, value in measured.items():
            budget = BASELINE.get(f"{key}_under")
            assert budget is not None, f"no baseline for {key}: {BASELINE}"
            assert value < budget, f"{key}: {value}s is not under the stored budget {budget}s"

        if os.environ.get("REX_PERF_OUT"):
            Path(os.environ["REX_PERF_OUT"]).write_text(json.dumps(measured, indent=2) + "\n", encoding="utf-8")
    finally:
        stack.stop()
        stack.script("down", "--volumes")


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]
