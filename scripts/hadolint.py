#!/usr/bin/env python3
"""Install and run hadolint, REX's Dockerfile linter (issue #27, hard rule 14).

Standard library only; runs with the machine's own `python3` (3.10 or newer) before anything else is installed.

  install   download the pinned hadolint release, check its SHA-256 against the value pinned below, and
            put the binary in .tools/hadolint/<version>/ (git-ignored). Refuses anything that does not match.
  scan      run `hadolint` over every Dockerfile in the repository

hadolint is GPLv3. It runs as a separate process in CI and on developer machines, is never linked into
or distributed with REX, and is covered by the dev-tool exception in docs/security/dependency-licenses.md.

  HADOLINT-PLATFORM  no pinned build for this operating system or CPU
  HADOLINT-DOWNLOAD  the download failed
  HADOLINT-CHECKSUM  the download is not the pinned release (nothing was written)

Run: python3 scripts/hadolint.py {install,scan} [--root DIR]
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

VERSION = "2.16.1"
RELEASE_BASE = f"https://github.com/hadolint/hadolint/releases/download/v{VERSION}"
# From checksums.sha256, published with the release.
CHECKSUMS = {
    "linux-x86_64": "a61d39d96e6567f80066a978f37374116392ebae7024f1e09130eb1c96402244",
    "linux-arm64": "1456de767eff1cdd566a4a2f73d600f98d9f7af7e010212de98b40a02e02802e",
    "macos-x86_64": "a92fe0bfefe1d4aa5082c54ad051f1e9c8b5b21f0a9cfa475867ee1cd5882672",
    "macos-arm64": "9c04539bd0eb6306b07bb42431013ddc2099f3d3e2363449df11709008d61712",
}
MAX_DOWNLOAD = 100 * 1024 * 1024


class InstallError(Exception):
    pass


def platform_for(system: str, machine: str) -> str:
    cpu = {"x86_64": "x86_64", "amd64": "x86_64", "arm64": "arm64", "aarch64": "arm64"}.get(machine.lower())
    name = {"Darwin": "macos", "Linux": "linux"}.get(system)
    return f"{name}-{cpu}" if name and cpu else "unsupported"


def detect_platform() -> str:
    return platform_for(platform_module.system(), platform_module.machine())


def binary_path(root: Path) -> Path:
    return root / ".tools" / "hadolint" / VERSION / "hadolint"


def download(url: str) -> bytes:
    try:
        with urllib.request.urlopen(url, timeout=120) as response:  # noqa: S310 - https URL chosen by this script
            data = response.read(MAX_DOWNLOAD + 1)
    except (urllib.error.URLError, OSError) as exc:
        raise InstallError(f"HADOLINT-DOWNLOAD: could not download {url}: {exc}") from exc
    if len(data) > MAX_DOWNLOAD:
        raise InstallError(f"HADOLINT-DOWNLOAD: {url} is larger than {MAX_DOWNLOAD} bytes")
    return data


def install(
    root: Path,
    *,
    base_url: str = RELEASE_BASE,
    platform: str | None = None,
    checksums: dict[str, str] = CHECKSUMS,
) -> Path:
    """Install the pinned hadolint under ``root``/.tools and return the binary's path."""
    platform = platform or detect_platform()
    if platform not in checksums:
        raise InstallError(f"HADOLINT-PLATFORM: no pinned hadolint {VERSION} build for {platform}")
    binary = binary_path(root)
    if binary.exists():
        return binary
    asset = f"hadolint-{platform}"
    data = download(f"{base_url}/{asset}")
    actual = hashlib.sha256(data).hexdigest()
    if actual != checksums[platform]:
        raise InstallError(
            f"HADOLINT-CHECKSUM: the download for {platform} is not the pinned release "
            f"(expected {checksums[platform][:12]}..., got {actual[:12]}...)"
        )
    binary.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".hadolint.", dir=binary.parent)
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
    dockerfiles = sorted(root.rglob("Dockerfile"))
    return [str(binary), *(str(d) for d in dockerfiles)]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="REX Dockerfile linter (hadolint)")
    parser.add_argument("command", choices=["install", "scan"])
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args(argv)
    root = args.root.resolve()
    try:
        binary = install(root)
        if args.command == "install":
            print(f"hadolint {VERSION} installed at {binary}")
            return 0
        cmd = scan_command(binary, root)
        if len(cmd) == 1:
            print("no Dockerfiles found")
            return 0
        return subprocess.run(cmd, cwd=root, check=False).returncode
    except InstallError as exc:
        print(exc, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
