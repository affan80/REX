#!/usr/bin/env python3
"""Generate one lockfile-resolved CycloneDX SBOM per REX workspace member.

Python members use uv's frozen workspace lockfile export. TypeScript members use pnpm's
lockfile-only SBOM command. The root workspace is deliberately excluded: it is private tooling,
not a deployable package.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10 can still run the standalone Syft installer.
    tomllib = None  # type: ignore[assignment]


GROUPS = ("apps", "packages", "services", "workers")


class PackageSBOMError(Exception):
    """A workspace member could not be represented by a valid SBOM."""


@dataclass(frozen=True)
class WorkspacePackage:
    path: str
    ecosystem: str
    name: str


def discover_packages(root: Path) -> list[WorkspacePackage]:
    """Discover actual workspace members from manifests, not from directory names."""
    if tomllib is None:
        raise PackageSBOMError("Python 3.11 or newer is required to read workspace pyproject.toml files")

    found: list[WorkspacePackage] = []
    names: set[tuple[str, str]] = set()

    for group in GROUPS:
        parent = root / group
        if not parent.is_dir():
            continue
        for directory in sorted(path for path in parent.iterdir() if path.is_dir()):
            relative = directory.relative_to(root).as_posix()
            pyproject = directory / "pyproject.toml"
            package_json = directory / "package.json"

            if pyproject.is_file():
                try:
                    data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
                except (OSError, UnicodeDecodeError, ValueError) as exc:
                    raise PackageSBOMError(f"{relative}/pyproject.toml: cannot parse project metadata: {exc}") from exc
                name = data.get("project", {}).get("name")
                if not isinstance(name, str) or not name.strip():
                    raise PackageSBOMError(f"{relative}/pyproject.toml: [project].name is required")
                key = ("python", name)
                if key in names:
                    raise PackageSBOMError(f"duplicate Python workspace package name: {name}")
                names.add(key)
                found.append(WorkspacePackage(relative, "python", name))

            if package_json.is_file():
                try:
                    data = json.loads(package_json.read_text(encoding="utf-8"))
                except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise PackageSBOMError(f"{relative}/package.json: cannot parse package metadata: {exc}") from exc
                name = data.get("name")
                if not isinstance(name, str) or not name.strip():
                    raise PackageSBOMError(f"{relative}/package.json: name is required")
                key = ("typescript", name)
                if key in names:
                    raise PackageSBOMError(f"duplicate TypeScript workspace package name: {name}")
                names.add(key)
                found.append(WorkspacePackage(relative, "typescript", name))

    if not found:
        raise PackageSBOMError("no workspace members with pyproject.toml or package.json were found")
    return sorted(found, key=lambda item: (item.path, item.ecosystem))


def root_component_matches(component: dict, expected_name: str) -> bool:
    """Match npm scopes represented as CycloneDX group + name instead of a single name."""
    if component.get("name") == expected_name:
        return True
    if expected_name.startswith("@") and "/" in expected_name:
        scope, package_name = expected_name.split("/", 1)
        if component.get("name") == package_name and component.get("group") in {scope, scope[1:]}:
            return True
        purl = component.get("purl")
        if isinstance(purl, str) and purl.startswith(f"pkg:npm/{expected_name}@"):
            return True
    return False


def validate_cyclonedx(path: Path, expected_name: str) -> None:
    """Check core CycloneDX structure and reference integrity before publishing an artifact."""
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PackageSBOMError(f"{path}: missing or invalid JSON: {exc}") from exc

    if not isinstance(document, dict) or document.get("bomFormat") != "CycloneDX":
        raise PackageSBOMError(f"{path}: bomFormat must be CycloneDX")
    if document.get("specVersion") not in {"1.5", "1.6", "1.7"}:
        raise PackageSBOMError(f"{path}: unsupported or missing CycloneDX specVersion")
    metadata = document.get("metadata")
    component = metadata.get("component") if isinstance(metadata, dict) else None
    if not isinstance(component, dict) or not root_component_matches(component, expected_name):
        actual = component.get("name") if isinstance(component, dict) else None
        group = component.get("group") if isinstance(component, dict) else None
        raise PackageSBOMError(
            f"{path}: expected root component {expected_name!r}, found group={group!r}, name={actual!r}"
        )

    components = document.get("components", [])
    dependencies = document.get("dependencies", [])
    if not isinstance(components, list) or not isinstance(dependencies, list):
        raise PackageSBOMError(f"{path}: components and dependencies must be arrays")

    references: set[str] = set()
    root_ref = component.get("bom-ref")
    if root_ref:
        references.add(root_ref)
    for item in components:
        if not isinstance(item, dict):
            raise PackageSBOMError(f"{path}: every component must be an object")
        reference = item.get("bom-ref")
        if reference:
            if reference in references:
                raise PackageSBOMError(f"{path}: duplicate bom-ref {reference!r}")
            references.add(reference)

    for dependency in dependencies:
        if not isinstance(dependency, dict):
            raise PackageSBOMError(f"{path}: every dependency entry must be an object")
        targets = dependency.get("dependsOn", [])
        if not isinstance(targets, list):
            raise PackageSBOMError(f"{path}: dependsOn must be an array")
        refs = [dependency.get("ref"), *targets]
        for reference in refs:
            if reference and reference not in references:
                raise PackageSBOMError(f"{path}: dangling dependency reference {reference!r}")


def command_for(package: WorkspacePackage, output: Path) -> list[str]:
    """Build a lockfile-only command for one discovered workspace member."""
    if package.ecosystem == "python":
        return [
            "uv",
            "export",
            "--package",
            package.name,
            "--locked",
            "--no-dev",
            "--format",
            "cyclonedx1.5",
            "--output-file",
            str(output),
        ]
    if package.ecosystem == "typescript":
        return [
            "pnpm",
            "--filter",
            package.name,
            "sbom",
            "--sbom-format",
            "cyclonedx",
            "--sbom-spec-version",
            "1.7",
            "--lockfile-only",
            "--out",
            str(output),
        ]
    raise PackageSBOMError(f"unsupported package ecosystem: {package.ecosystem}")


def generate_package_sboms(root: Path) -> list[Path]:
    """Generate and validate all member SBOMs, replacing the output directory only on success."""
    root = root.resolve()
    sbom_root = root / "build" / "sbom"
    sbom_root.mkdir(parents=True, exist_ok=True)
    output_dir = sbom_root / "packages"
    if output_dir.is_symlink():
        raise PackageSBOMError(f"refusing to replace symlinked output directory: {output_dir}")

    packages = discover_packages(root)
    with tempfile.TemporaryDirectory(prefix=".packages-", dir=sbom_root) as temporary:
        staging = Path(temporary)
        staged: list[tuple[Path, WorkspacePackage]] = []
        for package in packages:
            filename = package.path.replace("/", "-") + "-" + package.ecosystem + ".cdx.json"
            output = staging / filename
            command = command_for(package, output)
            try:
                result = subprocess.run(command, cwd=root, check=False)
            except OSError as exc:
                raise PackageSBOMError(f"could not run {command[0]} for {package.name}: {exc}") from exc
            if result.returncode != 0:
                raise PackageSBOMError(f"{command[0]} failed for {package.name} with exit code {result.returncode}")
            validate_cyclonedx(output, package.name)
            staged.append((output, package))

        if output_dir.exists():
            if not output_dir.is_dir():
                raise PackageSBOMError(f"refusing to replace non-directory output path: {output_dir}")
            shutil.rmtree(output_dir)
        os.replace(staging, output_dir)

    return [output_dir / path.name for path, _ in staged]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate lockfile-resolved SBOMs for REX workspace members")
    parser.add_argument("command", choices=["scan"])
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args(argv)
    try:
        outputs = generate_package_sboms(args.root)
    except PackageSBOMError as exc:
        print(f"PACKAGE-SBOM: {exc}", file=sys.stderr)
        return 2
    print(f"package SBOMs generated: {len(outputs)}")
    for output in outputs:
        print(output.relative_to(args.root.resolve()).as_posix())
    return 0


if __name__ == "__main__":
    sys.exit(main())
