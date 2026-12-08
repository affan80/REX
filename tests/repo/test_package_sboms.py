"""Tests for lockfile-resolved SBOM generation for REX workspace members."""

from __future__ import annotations

import importlib.util
import json
import os
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("rex_package_sboms", REPO / "scripts" / "package_sboms.py")
assert SPEC and SPEC.loader
package_sboms = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = package_sboms
SPEC.loader.exec_module(package_sboms)


def write_member(root: Path, path: str, *, python_name: str | None = None, typescript_name: str | None = None) -> None:
    directory = root / path
    directory.mkdir(parents=True, exist_ok=True)
    if python_name:
        (directory / "pyproject.toml").write_text(
            f'[project]\nname = "{python_name}"\nversion = "1.0.0"\n', encoding="utf-8"
        )
    if typescript_name:
        (directory / "package.json").write_text(
            json.dumps({"name": typescript_name, "version": "1.0.0", "private": True}), encoding="utf-8"
        )


def install_fake_package_managers(directory: Path) -> None:
    directory.mkdir()
    fake = """#!__PYTHON__
import json
import pathlib
import sys

args = sys.argv[1:]
if args[0] == "export":
    name = args[args.index("--package") + 1]
    output = args[args.index("--output-file") + 1]
    version = "1.5"
elif args[0] == "--filter":
    name = args[1]
    output = args[args.index("--out") + 1]
    version = "1.7"
else:
    raise SystemExit(9)

document = {
    "bomFormat": "CycloneDX",
    "specVersion": version,
    "metadata": {"component": {"type": "library", "name": name, "version": "1.0.0", "bom-ref": "root:" + name}},
    "components": [],
    "dependencies": [{"ref": "root:" + name, "dependsOn": []}],
}
pathlib.Path(output).write_text(json.dumps(document), encoding="utf-8")
""".replace("__PYTHON__", sys.executable)
    for name in ("uv", "pnpm"):
        executable = directory / name
        executable.write_text(fake, encoding="utf-8")
        executable.chmod(0o755)


def test_discovery_uses_manifests_and_includes_dual_language_members(tmp_path: Path) -> None:
    write_member(tmp_path, "packages/contracts", python_name="rex-contracts", typescript_name="@rex/contracts")
    write_member(tmp_path, "services/api", python_name="rex-api")
    (tmp_path / "apps" / "web").mkdir(parents=True)

    found = package_sboms.discover_packages(tmp_path)

    assert [(item.path, item.ecosystem, item.name) for item in found] == [
        ("packages/contracts", "python", "rex-contracts"),
        ("packages/contracts", "typescript", "@rex/contracts"),
        ("services/api", "python", "rex-api"),
    ]


def test_generation_runs_real_package_manager_processes_and_writes_one_sbom_per_manifest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    write_member(tmp_path, "packages/contracts", python_name="rex-contracts", typescript_name="@rex/contracts")
    write_member(tmp_path, "packages/shared-config", python_name="rex-shared-config")
    bindir = tmp_path / "bin"
    install_fake_package_managers(bindir)
    monkeypatch.setenv("PATH", str(bindir) + os.pathsep + os.environ.get("PATH", ""))

    outputs = package_sboms.generate_package_sboms(tmp_path)

    assert {path.name for path in outputs} == {
        "packages-contracts-python.cdx.json",
        "packages-contracts-typescript.cdx.json",
        "packages-shared-config-python.cdx.json",
    }
    for output in outputs:
        document = json.loads(output.read_text(encoding="utf-8"))
        assert document["bomFormat"] == "CycloneDX"
        assert document["metadata"]["component"]["name"] in {"rex-contracts", "@rex/contracts", "rex-shared-config"}


def test_scoped_npm_root_component_matches_cyclonedx_group_and_name() -> None:
    assert package_sboms.root_component_matches({"group": "@rex", "name": "contracts"}, "@rex/contracts")
    assert package_sboms.root_component_matches({"group": "rex", "name": "contracts"}, "@rex/contracts")
    assert not package_sboms.root_component_matches({"group": "@other", "name": "contracts"}, "@rex/contracts")


def test_validation_rejects_dangling_dependency_references(tmp_path: Path) -> None:
    output = tmp_path / "broken.cdx.json"
    output.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "metadata": {"component": {"name": "rex-api", "bom-ref": "root"}},
                "components": [],
                "dependencies": [{"ref": "root", "dependsOn": ["missing:component"]}],
            }
        ),
        encoding="utf-8",
    )

    with pytest.raises(package_sboms.PackageSBOMError, match="dangling dependency reference"):
        package_sboms.validate_cyclonedx(output, "rex-api")


def test_validation_rejects_a_wrong_root_component_name(tmp_path: Path) -> None:
    output = tmp_path / "wrong-root.cdx.json"
    output.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.7",
                "metadata": {"component": {"name": "another-package"}},
                "components": [],
                "dependencies": [],
            }
        ),
        encoding="utf-8",
    )

    with pytest.raises(package_sboms.PackageSBOMError, match="expected root component"):
        package_sboms.validate_cyclonedx(output, "rex-api")


def test_duplicate_workspace_names_are_rejected(tmp_path: Path) -> None:
    write_member(tmp_path, "packages/one", python_name="duplicate")
    write_member(tmp_path, "packages/two", python_name="duplicate")

    with pytest.raises(package_sboms.PackageSBOMError, match="duplicate Python workspace package name"):
        package_sboms.discover_packages(tmp_path)
