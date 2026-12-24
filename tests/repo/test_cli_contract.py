"""The CLI-to-API contract (issue #269).

The red-team assessment found every CLI route 404-ing against the real API: the Go
CLI called PUT /v1/artifacts and GET /v1/projects/{id}/findings|reports|artifacts/{id}
while the API serves POST /v1/projects/{project_id}/artifacts and
GET /v1/projects/{project_id}/evidence (plus notes). Nothing pinned the two sides, so
the drift shipped. The pin: every /v1/ route literal in the CLI's Go sources must
exist in the published OpenAPI document, and the generated client must be fresh.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
CLI = REPO / "packages" / "cli"

ROUTE_LITERAL = re.compile(r'"(/v1/[a-zA-Z0-9{}/_.%-]+)"')
UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")


def _openapi_paths() -> set[str]:
    doc = json.loads((REPO / "docs" / "api" / "openapi.json").read_text(encoding="utf-8"))
    return set(doc["paths"])


def _go_sources() -> list[Path]:
    return sorted(CLI.rglob("*.go"))


def _skeleton(route: str) -> str:
    """Collapse route params to %s: Sprintf args, concrete UUIDs and {braces} alike."""
    route = UUID.sub("%s", route)
    route = route.replace("%s", "%s")
    return re.sub(r"\{[a-z_]+\}", "%s", route)


def test_every_v1_route_literal_in_the_cli_exists_in_the_contract() -> None:
    skeletons = {_skeleton(path) for path in _openapi_paths()}
    offenders: list[str] = []
    for source in _go_sources():
        text = source.read_text(encoding="utf-8")
        for match in ROUTE_LITERAL.finditer(text):
            route = _skeleton(match.group(1))
            # A literal may be a full path or a Sprintf/concatenation PREFIX of one
            # (the conformance matrix builds "/v1/projects/" + id + "/notes"); both
            # are valid as long as some published path is (or starts with) it.
            if route not in skeletons and not any(path.startswith(route) for path in skeletons):
                offenders.append(f"{source.relative_to(REPO)}: {match.group(1)}")
    assert not offenders, "CLI routes that the API does not publish: " + "; ".join(offenders)


def test_the_generated_client_is_fresh() -> None:
    """client.go must be byte-identical to what the current contract generates."""
    import subprocess
    import sys

    result = subprocess.run(
        [sys.executable, str(REPO / "scripts" / "gen_go_client.py"), "--check", "--root", str(REPO)],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr or "the generated Go client is stale"


def test_the_cli_no_longer_dispatches_the_dead_routes() -> None:
    """The exact routes the assessment found dead must not reappear anywhere."""
    dead = ("/v1/artifacts", "/v1/artifacts/", "/findings", "/reports")
    for source in _go_sources():
        text = source.read_text(encoding="utf-8")
        for literal in dead:
            assert literal + '"' not in text, f"{source.name} still references the dead route {literal}"


@pytest.mark.parametrize(
    ("command_file", "expected_route"),
    [
        ("upload.go", "/v1/projects/{project_id}/artifacts"),
        ("evidence.go", "/v1/projects/{project_id}/evidence"),
    ],
)
def test_each_command_targets_its_published_route(command_file: str, expected_route: str) -> None:
    """Every CLI command's documentation names the route it actually drives."""
    source = (CLI / "cmd" / command_file).read_text(encoding="utf-8")
    assert expected_route in source, f"{command_file} must drive {expected_route} (and say so)"
