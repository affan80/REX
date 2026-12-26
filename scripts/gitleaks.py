#!/usr/bin/env python3
"""Install and run gitleaks, the REX secret scanner (issue #21, hard rule 9). Standard library only.

Runs with the machine's own `python3` (3.10 or newer), before anything else is installed.

  install   download the pinned gitleaks release, check its SHA-256 against the value pinned below, and
            put the binary in .tools/gitleaks/<version>/ (git-ignored). Refuses anything that does not match.
  scan      scan the git history of the checked-out commit (all of it, or `--log-opts base..head` for the
            commits of one change); other branches are not scanned
  dir       scan the working tree, committed or not; findings that live only in files git ignores
            (untracked and ignored — local build artifacts that can never enter a commit or the
            history) are printed and suppressed, everything else fails the scan
  staged    scan staged changes: the pre-commit hook

Findings are redacted in the output. The configuration is `.gitleaks.toml`: the default rules and, on
purpose, no allowlist, so a path can never be hidden from the scan. Exit code 1 means secrets were found.

  GL-PLATFORM  no pinned build for this operating system or CPU
  GL-DOWNLOAD  the download failed
  GL-CHECKSUM  the download is not the pinned release (nothing was extracted)
  GL-ARCHIVE   the archive is unreadable or has no `gitleaks` binary
  GL-CONFIG    `.gitleaks.toml` is missing

Run: python3 scripts/gitleaks.py {install,scan,dir,staged} [--root DIR] [--log-opts RANGE]
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import platform as platform_module
import subprocess
import sys
import tarfile
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

VERSION = "8.30.1"
RELEASE_BASE = f"https://github.com/gitleaks/gitleaks/releases/download/v{VERSION}"
# From gitleaks_8.30.1_checksums.txt, published with the release.
CHECKSUMS = {
    "darwin_arm64": "b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5",
    "darwin_x64": "dfe101a4db2255fc85120ac7f3d25e4342c3c20cf749f2c20a18081af1952709",
    "linux_arm64": "e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080",
    "linux_x64": "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb",
}
MAX_DOWNLOAD = 100 * 1024 * 1024
MAX_BINARY = 200 * 1024 * 1024


class InstallError(Exception):
    pass


def platform_for(system: str, machine: str) -> str:
    """The release file's platform name for an operating system and CPU, or 'unsupported'."""
    cpu = {"x86_64": "x64", "amd64": "x64", "arm64": "arm64", "aarch64": "arm64"}.get(machine.lower())
    name = {"Darwin": "darwin", "Linux": "linux"}.get(system)
    return f"{name}_{cpu}" if name and cpu else "unsupported"


def detect_platform() -> str:
    return platform_for(platform_module.system(), platform_module.machine())


def binary_path(root: Path) -> Path:
    return root / ".tools" / "gitleaks" / VERSION / "gitleaks"


def download(url: str) -> bytes:
    try:
        with urllib.request.urlopen(url, timeout=60) as response:  # noqa: S310 - https or file:// URL chosen by this script
            data = response.read(MAX_DOWNLOAD + 1)
    except (urllib.error.URLError, OSError) as exc:
        raise InstallError(f"GL-DOWNLOAD: could not download {url}: {exc}") from exc
    if len(data) > MAX_DOWNLOAD:
        raise InstallError(f"GL-DOWNLOAD: {url} is larger than {MAX_DOWNLOAD} bytes")
    return data


def extract_binary(archive: bytes) -> bytes:
    """The `gitleaks` file from the archive. Nothing else is read, and no path inside the archive is used."""
    try:
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
            for member in tar.getmembers():
                if member.name == "gitleaks" and member.isfile():
                    if member.size > MAX_BINARY:
                        raise InstallError("GL-ARCHIVE: the gitleaks binary in the archive is implausibly large")
                    handle = tar.extractfile(member)
                    if handle is None:
                        break
                    return handle.read()
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise InstallError(f"GL-ARCHIVE: the archive cannot be read: {exc}") from exc
    raise InstallError("GL-ARCHIVE: the archive has no `gitleaks` binary")


def install(
    root: Path,
    *,
    base_url: str = RELEASE_BASE,
    platform: str | None = None,
    checksums: dict[str, str] = CHECKSUMS,
) -> Path:
    """Install the pinned gitleaks under `root`/.tools and return the binary's path."""
    platform = platform or detect_platform()
    if platform not in checksums:
        raise InstallError(f"GL-PLATFORM: no pinned gitleaks {VERSION} build for {platform}")
    binary = binary_path(root)
    if binary.exists():
        return binary
    archive = download(f"{base_url}/gitleaks_{VERSION}_{platform}.tar.gz")
    actual = hashlib.sha256(archive).hexdigest()
    if actual != checksums[platform]:
        raise InstallError(
            f"GL-CHECKSUM: the download for {platform} is not the pinned release (expected {checksums[platform][:12]}..., got {actual[:12]}...)"
        )
    data = extract_binary(archive)
    binary.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".gitleaks.", dir=binary.parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        os.chmod(tmp, 0o755)
        os.replace(tmp, binary)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    return binary


def scan_command(
    binary: Path, config: Path, mode: str, root: Path, log_opts: str, report: Path | None = None
) -> list[str]:
    common = ["--no-banner", "--redact", "--verbose", "--config", str(config)]
    if report is not None:
        common += ["--report-format", "json", "--report-path", str(report)]
    if mode == "scan":
        return [str(binary), "git", *common, "--log-opts", log_opts or "HEAD", str(root)]
    if mode == "staged":
        return [str(binary), "git", "--staged", "--pre-commit", *common, str(root)]
    return [str(binary), "dir", *common, "--max-target-megabytes", "5", str(root)]


def git_ignored_files(root: Path) -> set[str] | None:
    """The untracked files git ignores, relative to `root` — the local artifacts a commit can never
    carry. None when git cannot answer, which suppresses nothing (fail closed)."""
    try:
        result = subprocess.run(
            ["git", "-C", str(root), "ls-files", "--others", "--ignored", "--exclude-standard", "-z"],
            capture_output=True,
            text=True,
            check=True,
            timeout=120,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return {entry for entry in result.stdout.split("\0") if entry}


def finding_relative_path(root: Path, finding: dict[str, object]) -> str | None:
    """The finding's file relative to the scan root, or None when it does not sit under it."""
    file = finding.get("File")
    if not isinstance(file, str) or not file:
        return None
    try:
        return Path(file).resolve().relative_to(root).as_posix()
    except ValueError:
        return None


def run_dir(binary: Path, config: Path, root: Path) -> int:
    """The working-tree scan. gitleaks still scans everything (the configuration keeps no allowlist);
    afterwards the wrapper classifies the findings with git's own ignored-file truth: a finding in an
    untracked git-ignored file is printed and suppressed, because that file cannot enter a commit or
    the repository's history. Tracked files and untracked-not-ignored files (what the next commit
    could carry) keep failing the scan. Git misbehaving suppresses nothing."""
    with tempfile.TemporaryDirectory(prefix=".gitleaks-report.") as tmp:
        report = Path(tmp) / "report.json"
        completed = subprocess.run(scan_command(binary, config, "dir", root, "", report=report), cwd=root, check=False)
        if completed.returncode != 1:
            return completed.returncode
        findings: list[object] = []
        if report.is_file():
            try:
                loaded = json.loads(report.read_text(encoding="utf-8"))
                if isinstance(loaded, list):
                    findings = loaded
            except (OSError, json.JSONDecodeError):
                findings = []  # unclassifiable report: nothing is suppressed (fail closed)
    ignored = git_ignored_files(root)
    suppressed: list[str] = []
    remaining = 0
    for finding in findings:
        if not isinstance(finding, dict):
            remaining += 1
            continue
        rel = finding_relative_path(root, finding)
        if ignored is not None and rel is not None and rel in ignored:
            suppressed.append(rel)
        else:
            remaining += 1
    if suppressed:
        print(
            f"gitleaks: {len(suppressed)} finding(s) suppressed in git-ignored paths (untracked build artifacts; "
            "these files cannot enter the repository):"
        )
        for rel in suppressed:
            print(f"  {rel}")
    return 1 if remaining else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="REX secret scanner (gitleaks)")
    parser.add_argument("command", choices=["install", "scan", "dir", "staged"])
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--log-opts", default="", help="with `scan`: git log options, such as base..head")
    args = parser.parse_args(argv)
    root = args.root.resolve()
    try:
        binary = install(root)
        if args.command == "install":
            print(f"gitleaks {VERSION} installed at {binary}")
            return 0
        config = root / ".gitleaks.toml"
        if not config.is_file():
            raise InstallError(f"GL-CONFIG: {config} is missing")
        if args.command == "dir":
            return run_dir(binary, config, root)
        return subprocess.run(
            scan_command(binary, config, args.command, root, args.log_opts), cwd=root, check=False
        ).returncode
    except InstallError as exc:
        print(exc, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
