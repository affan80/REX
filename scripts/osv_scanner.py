#!/usr/bin/env python3
"""Install and run osv-scanner, REX's dependency vulnerability scanner (issue #22, hard rule 14).

Standard library only; runs with the machine's own `python3` (3.10 or newer) before anything else is installed.

  install   download the pinned osv-scanner release, check its SHA-256 against the value pinned below, and put
            the binary in .tools/osv-scanner/<version>/ (git-ignored). Refuses anything that does not match.
  scan      check the lockfiles at the repository root (uv.lock, pnpm-lock.yaml, requirements.txt and the other
            formats listed below) against the OSV vulnerability database

Failure threshold: **any known vulnerability** in a locked dependency fails the scan (exit code 1). There is no
severity filter: a lockfile pins an exact version, so a fix is usually one update away. To accept a finding, add an
`[[IgnoredVulns]]` entry to `osv-scanner.toml` with an `id`, an `ignoreUntil` date (at most six months ahead) and a
`reason`; a test enforces that. The scan needs network access to the OSV database.

  OSV-PLATFORM  no pinned build for this operating system or CPU
  OSV-DOWNLOAD  the download failed
  OSV-CHECKSUM  the download is not the pinned release (nothing was written)
  OSV-NOTHING   no supported lockfile at the root

Run: python3 scripts/osv_scanner.py {install,scan} [--root DIR]
"""

from __future__ import annotations

import argparse
import hashlib
import os
import platform as platform_module
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

VERSION = "2.7.1"
RELEASE_BASE = f"https://github.com/google/osv-scanner/releases/download/v{VERSION}"
# From osv-scanner_SHA256SUMS, published with the release.
CHECKSUMS = {
    "darwin_amd64": "b8420d5485ba792626315f1bf9a5a2046e971d38eea75bf9090c38852dbc3b1b",
    "darwin_arm64": "b22c02877a811c8f78956e8643efa554932b7378f590d13f8e97d4e9448a29f3",
    "linux_amd64": "fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8",
    "linux_arm64": "983d22fbad9724514e3fcc6acc83b5fa64c5ffa6b0d9f510028f22c1b223ff81",
}
LOCKFILES = [
    "uv.lock",
    "pnpm-lock.yaml",
    "package-lock.json",
    "yarn.lock",
    "poetry.lock",
    "Pipfile.lock",
    "requirements.txt",
]
MAX_DOWNLOAD = 200 * 1024 * 1024


class InstallError(Exception):
    pass


def platform_for(system: str, machine: str) -> str:
    cpu = {"x86_64": "amd64", "amd64": "amd64", "arm64": "arm64", "aarch64": "arm64"}.get(machine.lower())
    name = {"Darwin": "darwin", "Linux": "linux"}.get(system)
    return f"{name}_{cpu}" if name and cpu else "unsupported"


def detect_platform() -> str:
    return platform_for(platform_module.system(), platform_module.machine())


def binary_path(root: Path) -> Path:
    return root / ".tools" / "osv-scanner" / VERSION / "osv-scanner"


def download(url: str) -> bytes:
    try:
        with urllib.request.urlopen(url, timeout=120) as response:  # noqa: S310 - https or file:// URL chosen by this script
            data = response.read(MAX_DOWNLOAD + 1)
    except (urllib.error.URLError, OSError) as exc:
        raise InstallError(f"OSV-DOWNLOAD: could not download {url}: {exc}") from exc
    if len(data) > MAX_DOWNLOAD:
        raise InstallError(f"OSV-DOWNLOAD: {url} is larger than {MAX_DOWNLOAD} bytes")
    return data


def install(
    root: Path,
    *,
    base_url: str = RELEASE_BASE,
    platform: str | None = None,
    checksums: dict[str, str] = CHECKSUMS,
) -> Path:
    """Install the pinned osv-scanner under `root`/.tools and return the binary's path."""
    platform = platform or detect_platform()
    if platform not in checksums:
        raise InstallError(f"OSV-PLATFORM: no pinned osv-scanner {VERSION} build for {platform}")
    binary = binary_path(root)
    if binary.exists():
        return binary
    data = download(f"{base_url}/osv-scanner_{platform}")
    actual = hashlib.sha256(data).hexdigest()
    if actual != checksums[platform]:
        raise InstallError(
            f"OSV-CHECKSUM: the download for {platform} is not the pinned release (expected {checksums[platform][:12]}..., got {actual[:12]}...)"
        )
    binary.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".osv-scanner.", dir=binary.parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        os.chmod(tmp, 0o755)
        os.replace(tmp, binary)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    return binary


def scan_command(binary: Path, root: Path) -> list[str]:
    lockfiles = [root / name for name in LOCKFILES if (root / name).is_file()]
    if not lockfiles:
        raise InstallError(f"OSV-NOTHING: none of {', '.join(LOCKFILES)} found in {root}")
    config = root / "osv-scanner.toml"
    command = [str(binary), "scan", "source"]
    if config.is_file():
        command += ["--config", str(config)]
    for lockfile in lockfiles:
        command += ["-L", str(lockfile)]
    return command


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="REX dependency vulnerability scanner (osv-scanner)")
    parser.add_argument("command", choices=["install", "scan"])
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args(argv)
    root = args.root.resolve()
    try:
        binary = install(root)
        if args.command == "install":
            print(f"osv-scanner {VERSION} installed at {binary}")
            return 0
        return subprocess.run(scan_command(binary, root), cwd=root, check=False).returncode
    except InstallError as exc:
        print(exc, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
