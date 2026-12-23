#!/usr/bin/env python3
"""Fail-closed release validation and Conventional Commit changelog generation for issue #31."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path

SEMVER_TAG = re.compile(r"^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
CONVENTIONAL = re.compile(
    r"^(feat|fix|perf|refactor|docs|build|ci|test|chore|revert)"
    r"(?:\(([a-z0-9][a-z0-9._/-]*)\))?(!)?: (.+)$"
)
API_VERSION = re.compile(r'^API_VERSION\s*=\s*"([0-9]+\.[0-9]+\.[0-9]+)"(?:\s*#.*)?$', re.MULTILINE)
# The subject of the repository's single pre-policy bootstrap commit (issue #100).
# It predates the conventional-commit policy and is exempt from the changelog
# parser by name; any later non-conventional subject still fails the release.
BOOTSTRAP_SUBJECTS = frozenset({"first commit"})


CATEGORIES = {
    "feat": "Added",
    "fix": "Fixed",
    "perf": "Performance",
    "refactor": "Changed",
    "docs": "Documentation",
    "build": "Build",
    "ci": "CI",
    "test": "Tests",
    "chore": "Maintenance",
    "revert": "Reverted",
}


class ReleaseError(Exception):
    """A release input or prerequisite is invalid."""


def parse_version(value: str) -> tuple[int, int, int]:
    match = SEMVER_TAG.fullmatch(value)
    if not match:
        raise ReleaseError(f"REL-TAG invalid: expected stable SemVer tag vMAJOR.MINOR.PATCH, got {value!r}")
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def validate_tag(ref: str, protected: str, commit_on_main: bool) -> str:
    if not ref.startswith("refs/tags/"):
        raise ReleaseError("REL-REF release must be triggered by a Git tag, not a branch")
    tag = ref.removeprefix("refs/tags/")
    parse_version(tag)
    if protected.lower() != "true":
        raise ReleaseError("REL-UNPROTECTED GitHub reports this tag as unprotected; configure a v* tag ruleset")
    if not commit_on_main:
        raise ReleaseError("REL-BRANCH tag target is not reachable from origin/main")
    return tag


def git(root: Path, *args: str) -> str:
    result = subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, check=False)
    if result.returncode:
        detail = result.stderr.strip() or result.stdout.strip()
        raise ReleaseError(f"REL-GIT git {' '.join(args)} failed: {detail}")
    return result.stdout


def commit_records(root: Path, tag: str) -> list[tuple[str, str]]:
    tags = []
    for candidate in git(root, "tag", "--list", "v*").splitlines():
        try:
            tags.append((parse_version(candidate), candidate))
        except ReleaseError:
            continue
    current = parse_version(tag)
    previous = [name for version, name in tags if version < current]
    previous_tag = max(previous, key=lambda name: parse_version(name)) if previous else None
    revision = f"{previous_tag}..HEAD" if previous_tag else "HEAD"
    # Merge commits are structural, not changelog entries: the dev→main
    # promotion lands as `Merge dev into main` (issue #100), and `git log` on
    # main walks both parents. The same exemption check_commit_msg.py gives
    # generated subjects. The repository's single bootstrap commit predates
    # the conventional-commit policy (it is named `first commit`), so it is
    # exempt by name; anything else non-conventional still fails the release.
    raw = git(root, "log", "--no-merges", "--format=%s%x1f%b%x1e", revision)
    generated = re.compile(r"(?:Merge (?:branch|pull request|remote-tracking branch|tag) |Revert \").*")
    bootstrap = git(root, "log", "--max-parents=0", "--format=%s").strip()
    records = []
    for record in raw.split("\x1e"):
        record = record.strip("\n")
        if not record:
            continue
        subject, separator, body = record.partition("\x1f")
        if not separator:
            raise ReleaseError("REL-LOG could not parse git log output")
        subject = subject.strip()
        if generated.fullmatch(subject) or (subject == bootstrap and subject in BOOTSTRAP_SUBJECTS):
            continue
        records.append((subject, body.strip()))
    return records


def changelog_text(root: Path, tag: str) -> str:
    parse_version(tag)
    groups: dict[str, list[str]] = {name: [] for name in CATEGORIES.values()}
    for subject, body in commit_records(root, tag):
        match = CONVENTIONAL.fullmatch(subject)
        if not match:
            raise ReleaseError(f"REL-COMMIT non-Conventional Commit in release range: {subject!r}")
        kind, scope, breaking, description = match.groups()
        is_breaking = bool(breaking) or re.search(r"^BREAKING CHANGE:", body, re.MULTILINE) is not None
        label = "Breaking" if is_breaking else CATEGORIES[kind]
        prefix = f"**{scope}:** " if scope else ""
        groups.setdefault(label, []).append(f"- {prefix}{description}")
    lines = [f"# {tag}", ""]
    order = [
        "Breaking",
        "Added",
        "Fixed",
        "Changed",
        "Performance",
        "Reverted",
        "Documentation",
        "Build",
        "CI",
        "Tests",
        "Maintenance",
    ]
    for label in order:
        entries = sorted(groups.get(label, []), key=str.casefold)
        if entries:
            lines.extend([f"## {label}", *entries, ""])
    if len(lines) == 2:
        lines.extend(["No user-facing changes.", ""])
    return "\n".join(lines)


def write_checksums(root: Path, output: Path) -> None:
    """Write a flat SHA-256 manifest matching GitHub Release asset filenames."""
    roots = [root / "dist", root / "build" / "sbom", root / "build" / "release"]
    files = sorted(
        path
        for directory in roots
        if directory.is_dir()
        for path in directory.rglob("*")
        if path.is_file() and not path.name.endswith(".sigstore.json") and path.resolve() != output.resolve()
    )
    names: set[str] = set()
    lines: list[str] = []
    for path in files:
        if path.name in names:
            raise ReleaseError(f"REL-CHECKSUM duplicate release asset filename: {path.name}")
        names.add(path.name)
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        lines.append(f"{digest.hexdigest()}  {path.name}")
    if not lines:
        raise ReleaseError("REL-CHECKSUM no release assets were found")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text("\n".join(lines) + "\n", encoding="utf-8")


def release_preflight(root: Path) -> list[str]:
    problems: list[str] = []
    api_path = root / "services/api/src/rex_api/app.py"
    try:
        api_text = api_path.read_text(encoding="utf-8")
        match = API_VERSION.search(api_text)
        if not match:
            problems.append("API_VERSION is missing or is not SemVer")
            api_major = None
        else:
            api_major = int(match.group(1).split(".")[0])
    except OSError:
        problems.append("services/api/src/rex_api/app.py is missing")
        api_major = None

    ts_path = root / "packages/typescript-sdk/package.json"
    try:
        ts = json.loads(ts_path.read_text(encoding="utf-8"))
        if not isinstance(ts, dict):
            problems.append("TypeScript SDK package.json must contain a JSON object")
            ts = {}
        if ts.get("name") != "@rex/typescript-sdk":
            problems.append("TypeScript SDK package name must be @rex/typescript-sdk")
        if ts.get("private") is not False:
            problems.append("TypeScript SDK is private; set private=false only when its public API is release-ready")
        if not isinstance(ts.get("scripts"), dict) or not ts["scripts"].get("build"):
            problems.append("TypeScript SDK has no build script")
        version = str(ts.get("version", ""))
        if not re.fullmatch(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", version):
            problems.append("TypeScript SDK version is not stable SemVer")
        elif api_major is not None and int(version.split(".")[0]) != api_major:
            problems.append("TypeScript SDK major does not match the API major")
        repository = ts.get("repository")
        repository_url = (
            repository
            if isinstance(repository, str)
            else repository.get("url", "")
            if isinstance(repository, dict)
            else ""
        )
        if "github.com/affan80/REX" not in str(repository_url):
            problems.append("TypeScript SDK repository metadata must point to https://github.com/affan80/REX")
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:  # noqa: F841
        problems.append("TypeScript SDK package.json is missing or invalid")

    py_path = root / "packages/python-sdk/pyproject.toml"
    try:
        py = tomllib.loads(py_path.read_text(encoding="utf-8"))
        project = py.get("project", {})
        if not isinstance(project, dict):
            problems.append("Python SDK [project] must be a TOML table")
            project = {}
        version = str(project.get("version", ""))
        if project.get("name") != "rex-python-sdk":
            problems.append("Python SDK project.name must be rex-python-sdk")
        if not re.fullmatch(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", version):
            problems.append("Python SDK project.version is not stable SemVer")
        elif api_major is not None and int(version.split(".")[0]) != api_major:
            problems.append("Python SDK major does not match the API major")
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:  # noqa: F841
        problems.append("Python SDK pyproject.toml is missing or invalid")

    cli_manifest = root / "packages/cli/go.mod"
    cli_main = root / "packages/cli/cmd/rex/main.go"
    if not cli_manifest.is_file():
        problems.append("Go CLI packages/cli/go.mod is missing")
    if not cli_main.is_file():
        problems.append("Go CLI packages/cli/cmd/rex/main.go is missing")
    cli_version_path = root / "packages/cli/version.txt"
    try:
        cli_version = cli_version_path.read_text(encoding="utf-8").strip()
        if not re.fullmatch(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", cli_version):
            problems.append("Go CLI packages/cli/version.txt must contain stable MAJOR.MINOR.PATCH")
        elif api_major is not None and int(cli_version.split(".")[0]) != api_major:
            problems.append("Go CLI major does not match the API major")
    except OSError:
        problems.append("Go CLI packages/cli/version.txt is missing")

    if problems:
        return problems
    return []


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="REX release validation")
    sub = parser.add_subparsers(dest="command", required=True)
    validate = sub.add_parser("validate", help="validate protected SemVer tag and main ancestry")
    validate.add_argument("--ref", default="")
    validate.add_argument("--protected", default="false")
    validate.add_argument("--root", type=Path, default=Path.cwd())
    changelog = sub.add_parser("changelog", help="write release notes from Conventional Commits")
    changelog.add_argument("--tag", required=True)
    changelog.add_argument("--output", type=Path, required=True)
    changelog.add_argument("--root", type=Path, default=Path.cwd())
    preflight = sub.add_parser("preflight", help="fail closed unless all public release packages exist")
    preflight.add_argument("--root", type=Path, default=Path.cwd())
    checksums = sub.add_parser("checksums", help="write a SHA-256 manifest for release assets")
    checksums.add_argument("--root", type=Path, default=Path.cwd())
    checksums.add_argument("--output", type=Path, default=Path("build/release/SHA256SUMS"))
    args = parser.parse_args(argv)
    root = args.root.resolve()
    try:
        if args.command == "validate":
            commit_on_main = (
                subprocess.run(
                    ["git", "-C", str(root), "merge-base", "--is-ancestor", "HEAD", "origin/main"],
                    capture_output=True,
                    check=False,
                ).returncode
                == 0
            )
            tag = validate_tag(args.ref, args.protected, commit_on_main)
            existing = []
            for candidate in git(root, "tag", "--list", "v*").splitlines():
                try:
                    existing.append(parse_version(candidate))
                except ReleaseError:
                    continue
            prior = [version for version in existing if version != parse_version(tag)]
            if prior and parse_version(tag) <= max(prior):
                raise ReleaseError("REL-VERSION release tag must be greater than every existing stable SemVer tag")
            print(f"release tag OK: {tag}")
        elif args.command == "changelog":
            text = changelog_text(root, args.tag)
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(text, encoding="utf-8")
            print(f"release notes written: {args.output}")
        elif args.command == "preflight":
            problems = release_preflight(root)
            if problems:
                for problem in problems:
                    print(f"REL-PREREQUISITE {problem}", file=sys.stderr)
                return 2
            print("release prerequisites OK")
        else:
            write_checksums(root, args.output if args.output.is_absolute() else root / args.output)
            print(f"release checksums written: {args.output}")
        return 0
    except ReleaseError as exc:
        print(exc, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
