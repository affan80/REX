"""Red/green tests for scripts/check_licenses.py (issue #23, hard rule 14).

Every dependency REX uses (Python packages, JavaScript packages, container images) needs a licence the owner's
policy allows. The checker reads what is installed: fake dist-info directories stand in for Python packages, a
`pnpm` shim for the JavaScript listing, and fixture files for images. Each case breaks one thing and expects
the checker to name it. The real repository must pass.
"""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
CHECKER = REPO / "scripts" / "check_licenses.py"
NOTICE = "REX\nCopyright 2026 The REX Authors\n\nThis product includes software developed by the REX Authors.\n"


def dist(site: Path, name: str, version: str = "1.0", **metadata: str | list[str]) -> None:
    folder = site / f"{name.replace('-', '_')}-{version}.dist-info"
    folder.mkdir(parents=True)
    lines = ["Metadata-Version: 2.4", f"Name: {name}", f"Version: {version}"]
    for key, value in metadata.items():
        for item in value if isinstance(value, list) else [value]:
            lines.append(f"{key.replace('_', '-')}: {item}")
    (folder / "METADATA").write_text("\n".join(lines) + "\n", encoding="utf-8")


def root_with(
    tmp: Path, exceptions: list[str] | None = None, image_rows: list[dict] | None = None, notice: str | None = NOTICE
) -> Path:
    root = tmp / "repo"
    (root / ".github").mkdir(parents=True)
    config = yaml.safe_load((REPO / ".github" / "dependency-review-config.yml").read_text(encoding="utf-8"))
    config["allow-dependencies-licenses"] = exceptions or []
    (root / ".github" / "dependency-review-config.yml").write_text(yaml.safe_dump(config), encoding="utf-8")
    if notice is not None:
        (root / "NOTICE").write_text(notice, encoding="utf-8")
    compose = root / "infrastructure" / "compose"
    compose.mkdir(parents=True)
    (compose / "compose.yaml").write_text(
        "services:\n  db:\n    image: example/db:1.2@sha256:" + "a" * 64 + "\n", encoding="utf-8"
    )
    rows = (
        image_rows
        if image_rows is not None
        else [{"image": "example/db", "version": "1.2", "license": "MIT", "source": "https://example.test/db"}]
    )
    (compose / "image-licenses.yaml").write_text(yaml.safe_dump({"images": rows}), encoding="utf-8")
    return root


def pnpm_shim(directory: Path, output: object, exit_code: int = 0) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    shim = directory / "pnpm"
    shim.write_text(f"#!/bin/sh\ncat <<'JSON'\n{json.dumps(output)}\nJSON\nexit {exit_code}\n", encoding="utf-8")
    shim.chmod(shim.stat().st_mode | stat.S_IXUSR)
    return directory


def run(root: Path, site: Path, *args: str, path: Path | None = None) -> subprocess.CompletedProcess[str]:
    env = {**os.environ}
    if path is not None:
        env["PATH"] = f"{path}{os.pathsep}{env['PATH']}"
    return subprocess.run(
        [sys.executable, str(CHECKER), "--root", str(root), "--site-packages", str(site), *args],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )


def codes(result: subprocess.CompletedProcess[str]) -> set[str]:
    return {
        parts[1] for line in result.stdout.splitlines() if len(parts := line.split()) >= 2 and parts[0].endswith(":")
    }


@pytest.fixture
def env(tmp_path: Path) -> tuple[Path, Path]:
    site = tmp_path / "site"
    site.mkdir()
    return root_with(tmp_path), site


# --- the real repository -------------------------------------------------------------------------------


def pinned_pnpm_available() -> bool:
    """True when `pnpm` is on PATH and is the version pinned in .tool-versions (a different one refuses to run)."""
    if shutil.which("pnpm") is None:
        return False
    pinned = next(
        line.split()[1]
        for line in (REPO / ".tool-versions").read_text(encoding="utf-8").splitlines()
        if line.startswith("pnpm ")
    )
    found = subprocess.run(["pnpm", "--version"], capture_output=True, text=True, check=False).stdout.strip()
    return found == pinned


HAS_PNPM = pinned_pnpm_available()


@pytest.mark.skipif(
    not HAS_PNPM and not os.environ.get("CI"), reason="the pinned pnpm is not installed (CI requires it)"
)
def test_the_real_repository_passes() -> None:
    result = subprocess.run([sys.executable, str(CHECKER)], capture_output=True, text=True, cwd=REPO, check=False)
    assert result.returncode == 0, result.stdout + result.stderr


def test_the_real_python_environment_and_images_pass_without_javascript() -> None:
    result = subprocess.run(
        [sys.executable, str(CHECKER), "--skip-js"], capture_output=True, text=True, cwd=REPO, check=False
    )
    assert result.returncode == 0, result.stdout + result.stderr


# --- Python packages -------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "expression",
    [
        "MIT",
        "Apache-2.0",
        "BSD-3-Clause",
        "ISC",
        "MPL-2.0",
        "MIT OR Apache-2.0",
        "MIT OR GPL-3.0-only",
        "(MIT AND BSD-3-Clause)",
    ],
)
def test_allowed_licences_pass(env: tuple[Path, Path], expression: str) -> None:
    root, site = env
    dist(site, "goodpkg", License_Expression=expression)
    result = run(root, site, "--skip-js")
    assert result.returncode == 0, result.stdout


@pytest.mark.parametrize(
    "expression",
    [
        "GPL-3.0-only",
        "AGPL-3.0-or-later",
        "LGPL-2.1-only",
        "SSPL-1.0",
        "BUSL-1.1",
        "MIT AND GPL-3.0-only",
        "CC-BY-NC-4.0",
    ],
)
def test_disallowed_licences_fail(env: tuple[Path, Path], expression: str) -> None:
    root, site = env
    dist(site, "badpkg", License_Expression=expression)
    result = run(root, site, "--skip-js")
    assert result.returncode == 1
    assert "LIC-DISALLOWED" in codes(result)
    assert "badpkg" in result.stdout


@pytest.mark.parametrize(
    "metadata",
    [
        {},
        {"License": "UNKNOWN"},
        {"License_Expression": "LicenseRef-custom"},
        {"License_Expression": "not a licence ((("},
        {"License": ""},
    ],
)
def test_unknown_licences_fail(env: tuple[Path, Path], metadata: dict) -> None:
    root, site = env
    dist(site, "mystery", **metadata)
    result = run(root, site, "--skip-js")
    assert result.returncode == 1
    assert "LIC-UNKNOWN" in codes(result)


@pytest.mark.parametrize(
    ("classifier", "passes"),
    [
        ("License :: OSI Approved :: MIT License", True),
        ("License :: OSI Approved :: Apache Software License", True),
        ("License :: OSI Approved :: Mozilla Public License 2.0 (MPL 2.0)", True),
        ("License :: OSI Approved :: Python Software Foundation License", True),
        ("License :: OSI Approved :: ISC License (ISCL)", True),
        ("License :: OSI Approved :: GNU General Public License v3 (GPLv3)", False),
        ("License :: OSI Approved :: GNU Affero General Public License v3", False),
        ("License :: OSI Approved :: BSD License", False),  # which BSD? the metadata does not say
    ],
)
def test_classifiers_are_mapped_when_there_is_no_spdx_expression(
    env: tuple[Path, Path], classifier: str, passes: bool
) -> None:
    root, site = env
    dist(site, "oldstyle", Classifier=classifier)
    assert (run(root, site, "--skip-js").returncode == 0) is passes


def test_the_licence_field_is_used_when_it_is_an_spdx_id(env: tuple[Path, Path]) -> None:
    root, site = env
    dist(site, "fieldpkg", License="BSD-3-Clause")
    assert run(root, site, "--skip-js").returncode == 0


def test_a_conflicting_classifier_and_expression_uses_the_expression(env: tuple[Path, Path]) -> None:
    root, site = env
    dist(
        site,
        "both",
        License_Expression="MIT",
        Classifier="License :: OSI Approved :: GNU General Public License v3 (GPLv3)",
    )
    assert run(root, site, "--skip-js").returncode == 0


@pytest.mark.parametrize("name", ["jinja2", "Jinja2", "nodeenv", "grimp", "import-linter", "import_linter"])
def test_reviewed_overrides_resolve_an_ambiguous_bsd_classifier(env: tuple[Path, Path], name: str) -> None:
    root, site = env
    dist(site, name, Classifier="License :: OSI Approved :: BSD License")
    assert run(root, site, "--skip-js").returncode == 0


def test_an_override_does_not_cover_other_packages(env: tuple[Path, Path]) -> None:
    root, site = env
    dist(site, "somethingelse", Classifier="License :: OSI Approved :: BSD License")
    assert "LIC-UNKNOWN" in codes(run(root, site, "--skip-js"))


def test_an_override_cannot_hide_a_real_spdx_expression(env: tuple[Path, Path]) -> None:
    """If jinja2 ever declared GPL, the override must not paper over it."""
    root, site = env
    dist(site, "jinja2", License_Expression="GPL-3.0-only")
    assert "LIC-DISALLOWED" in codes(run(root, site, "--skip-js"))


def test_workspace_packages_are_checked_like_any_other(env: tuple[Path, Path]) -> None:
    root, site = env
    dist(site, "rex-thing", License_Expression="Apache-2.0")
    assert run(root, site, "--skip-js").returncode == 0
    dist(site, "rex-other", License_Expression="GPL-3.0-only")
    assert "LIC-DISALLOWED" in codes(run(root, site, "--skip-js"))


def test_every_problem_is_reported_not_just_the_first(env: tuple[Path, Path]) -> None:
    root, site = env
    dist(site, "a-bad", License_Expression="GPL-3.0-only")
    dist(site, "b-bad", License_Expression="AGPL-3.0-only")
    dist(site, "c-unknown")
    result = run(root, site, "--skip-js")
    assert len([line for line in result.stdout.splitlines() if "LIC-" in line]) == 3


def test_a_corrupt_metadata_file_is_a_finding_not_a_crash(env: tuple[Path, Path]) -> None:
    root, site = env
    folder = site / "broken-1.0.dist-info"
    folder.mkdir()
    (folder / "METADATA").write_bytes(b"\xff\xfe\x00 not metadata \x80")
    result = run(root, site, "--skip-js")
    assert "Traceback" not in result.stderr
    assert result.returncode in (0, 1)


# --- documented exceptions ----------------------------------------------------------------------------------


def test_a_documented_exception_allows_one_package_and_version(tmp_path: Path) -> None:
    site = tmp_path / "site"
    site.mkdir()
    dist(site, "needed-tool", "2.0", License_Expression="GPL-3.0-only")
    assert run(root_with(tmp_path / "a", ["pkg:pypi/needed-tool@2.0"]), site, "--skip-js").returncode == 0
    other = tmp_path / "b"
    assert run(root_with(other, ["pkg:pypi/needed-tool@1.9"]), site, "--skip-js").returncode == 1, (
        "another version needs its own review"
    )


def test_an_exception_matches_normalised_package_names(tmp_path: Path) -> None:
    site = tmp_path / "site"
    site.mkdir()
    dist(site, "Needed_Tool", "2.0", License_Expression="GPL-3.0-only")
    assert run(root_with(tmp_path / "a", ["pkg:pypi/needed-tool@2.0"]), site, "--skip-js").returncode == 0


# --- JavaScript ---------------------------------------------------------------------------------------------


def js_env(tmp_path: Path, listing: object, exit_code: int = 0) -> tuple[Path, Path, Path]:
    root, site = root_with(tmp_path), tmp_path / "site"
    site.mkdir()
    (root / "package.json").write_text("{}", encoding="utf-8")
    return root, site, pnpm_shim(tmp_path / "bin", listing, exit_code)


def entry(name: str, version: str = "1.0.0") -> dict:
    return {"name": name, "versions": [version], "paths": ["/x"], "license": "?"}


def test_javascript_licences_pass_when_allowed(tmp_path: Path) -> None:
    root, site, shim = js_env(
        tmp_path, {"MIT": [entry("a")], "(MIT OR Apache-2.0)": [entry("b")], "Apache-2.0": [entry("c")]}
    )
    assert run(root, site, path=shim).returncode == 0


def test_a_disallowed_javascript_licence_fails(tmp_path: Path) -> None:
    root, site, shim = js_env(tmp_path, {"MIT": [entry("a")], "GPL-3.0": [entry("copyleft-lib", "3.1.4")]})
    result = run(root, site, path=shim)
    assert result.returncode == 1
    assert "LIC-DISALLOWED" in codes(result) and "copyleft-lib" in result.stdout


@pytest.mark.parametrize("label", ["Unknown", "UNLICENSED", "SEE LICENSE IN LICENSE.md", ""])
def test_an_unknown_javascript_licence_fails(tmp_path: Path, label: str) -> None:
    root, site, shim = js_env(tmp_path, {label: [entry("mystery-lib")]})
    assert "LIC-UNKNOWN" in codes(run(root, site, path=shim))


def test_a_javascript_exception_works_for_scoped_packages(tmp_path: Path) -> None:
    root, site, shim = js_env(tmp_path, {"GPL-3.0": [entry("@scope/tool", "2.0.0")]})
    config = yaml.safe_load((root / ".github" / "dependency-review-config.yml").read_text(encoding="utf-8"))
    config["allow-dependencies-licenses"] = ["pkg:npm/%40scope/tool@2.0.0"]
    (root / ".github" / "dependency-review-config.yml").write_text(yaml.safe_dump(config), encoding="utf-8")
    assert run(root, site, path=shim).returncode == 0


def test_a_failing_pnpm_is_reported_not_ignored(tmp_path: Path) -> None:
    root, site, shim = js_env(tmp_path, {}, exit_code=1)
    result = run(root, site, path=shim)
    assert result.returncode == 1 and "LIC-TOOL" in codes(result)


def test_unparseable_pnpm_output_is_reported(tmp_path: Path) -> None:
    root, site, shim = js_env(tmp_path, {})
    (shim / "pnpm").write_text("#!/bin/sh\necho 'not json'\n", encoding="utf-8")
    result = run(root, site, path=shim)
    assert "LIC-TOOL" in codes(result) and "Traceback" not in result.stderr


def test_a_repository_without_javascript_needs_no_pnpm(tmp_path: Path) -> None:
    root, site = root_with(tmp_path), tmp_path / "site"
    site.mkdir()
    assert run(root, site).returncode == 0


# --- container images -----------------------------------------------------------------------------------------


@pytest.mark.parametrize("license_id", ["MIT", "Apache-2.0", "BSD-3-Clause"])
def test_an_image_with_an_allowed_licence_passes(tmp_path: Path, license_id: str) -> None:
    root = root_with(
        tmp_path,
        image_rows=[{"image": "example/db", "version": "1.2", "license": license_id, "source": "https://example.test"}],
    )
    site = tmp_path / "site"
    site.mkdir()
    assert run(root, site, "--skip-js").returncode == 0


def test_an_image_with_a_disallowed_licence_fails(tmp_path: Path) -> None:
    root = root_with(
        tmp_path,
        image_rows=[
            {"image": "example/db", "version": "1.2", "license": "AGPL-3.0-only", "source": "https://example.test"}
        ],
    )
    site = tmp_path / "site"
    site.mkdir()
    result = run(root, site, "--skip-js")
    assert result.returncode == 1 and "LIC-DISALLOWED" in codes(result) and "example/db" in result.stdout


def test_an_image_without_a_licence_entry_fails(tmp_path: Path) -> None:
    root = root_with(tmp_path, image_rows=[])
    site = tmp_path / "site"
    site.mkdir()
    result = run(root, site, "--skip-js")
    assert "LIC-IMAGE" in codes(result) and "example/db" in result.stdout


def test_an_image_whose_version_changed_needs_a_new_review(tmp_path: Path) -> None:
    root = root_with(
        tmp_path,
        image_rows=[{"image": "example/db", "version": "1.1", "license": "MIT", "source": "https://example.test"}],
    )
    site = tmp_path / "site"
    site.mkdir()
    result = run(root, site, "--skip-js")
    assert "LIC-IMAGE" in codes(result) and "1.1" in result.stdout


def test_an_image_entry_without_a_source_fails(tmp_path: Path) -> None:
    root = root_with(tmp_path, image_rows=[{"image": "example/db", "version": "1.2", "license": "MIT"}])
    site = tmp_path / "site"
    site.mkdir()
    assert "LIC-IMAGE" in codes(run(root, site, "--skip-js"))


def test_an_image_entry_nobody_uses_is_reported(tmp_path: Path) -> None:
    rows = [
        {"image": "example/db", "version": "1.2", "license": "MIT", "source": "https://example.test"},
        {"image": "example/old", "version": "9", "license": "MIT", "source": "https://example.test"},
    ]
    root = root_with(tmp_path, image_rows=rows)
    site = tmp_path / "site"
    site.mkdir()
    assert "LIC-IMAGE" in codes(run(root, site, "--skip-js"))


def test_a_disallowed_image_licence_can_be_excepted(tmp_path: Path) -> None:
    rows = [{"image": "example/db", "version": "1.2", "license": "PostgreSQL", "source": "https://example.test"}]
    root = root_with(tmp_path, ["pkg:docker/example/db@1.2"], rows)
    site = tmp_path / "site"
    site.mkdir()
    assert run(root, site, "--skip-js").returncode == 0


# --- NOTICE -----------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "notice", [None, "", "REX\n", "REX\nsome text without a copyright line\n", "Copyright 2026 The REX Authors\n"]
)
def test_a_missing_or_incomplete_notice_fails(tmp_path: Path, notice: str | None) -> None:
    root = root_with(tmp_path, notice=notice)
    site = tmp_path / "site"
    site.mkdir()
    result = run(root, site, "--skip-js")
    assert result.returncode == 1 and "LIC-NOTICE" in codes(result)


def test_a_complete_notice_passes(tmp_path: Path) -> None:
    root = root_with(tmp_path)
    site = tmp_path / "site"
    site.mkdir()
    assert run(root, site, "--skip-js").returncode == 0
