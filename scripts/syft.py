#!/usr/bin/env python3
"""Install and run Syft, REX's SBOM generator (issue #24, hard rule 14).

Standard library only; runs with the machine's own `python3` (3.10 or newer) before anything else is installed.

  install   download the pinned Syft release, check its SHA-256 against the value pinned below, extract the
            binary and put it in .tools/syft/<version>/ (git-ignored). Refuses anything that does not match.
  scan      run `syft dir:.` over the repository root and write a CycloneDX JSON SBOM to
            build/sbom/packages.cdx.json

Syft is Apache-2.0. The binary is published as a per-platform .tar.gz; the SHA-256 below is over the tarball,
not the extracted binary, matching the checksums file published with the release.

Image SBOMs (per acceptance criterion) are deferred until #27 produces container images; this script scans the
source tree for packages only. Release attachment is deferred to #31 (release workflow), which owns the
write-permission step.

  SYFT-PLATFORM  no pinned build for this operating system or CPU
  SYFT-DOWNLOAD  the download failed
  SYFT-CHECKSUM  the download is not the pinned release (nothing was written)
  SYFT-EXTRACT   the tarball could not be extracted or contained no `syft` binary

Run: python3 scripts/syft.py {install,scan} [--root DIR]
"""

from __future__ import annotations

import argparse
import hashlib
import io
import os
import platform as platform_module
import subprocess
import sys
import tarfile
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

VERSION = "1.57.2"
RELEASE_BASE = f"https://github.com/anchore/syft/releases/download/v{VERSION}"
# From syft_1.57.2_checksums.txt, published with the release.
CHECKSUMS = {
    "darwin_amd64": "73c6100bc43fbcc1c99aed3428d859c6289c4076be7e296dde7e427324c15908",
    "darwin_arm64": "38afbcc03a9d9afac2d7572432fd2c435e051e03930582ea90f4710ffb515224",
    "linux_amd64": "ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b",
    "linux_arm64": "8efe605309c98798e1ee0cffdcf8c05ca26819b4cd44c0b03650f1e963e9bdb6",
}
SBOM_OUTPUT = Path("build") / "sbom" / "packages.cdx.json"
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
    return root / ".tools" / "syft" / VERSION / "syft"


def download(url: str) -> bytes:
    try:
        with urllib.request.urlopen(url, timeout=120) as response:  # noqa: S310 - https or file:// URL chosen by this script
            data = response.read(MAX_DOWNLOAD + 1)
    except (urllib.error.URLError, OSError) as exc:
        raise InstallError(f"SYFT-DOWNLOAD: could not download {url}: {exc}") from exc
    if len(data) > MAX_DOWNLOAD:
        raise InstallError(f"SYFT-DOWNLOAD: {url} is larger than {MAX_DOWNLOAD} bytes")
    return data


def extract_binary(data: bytes) -> bytes:
    """Return the `syft` executable from the tarball, or raise InstallError."""
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            for member in archive.getmembers():
                if member.name.split("/")[-1] == "syft" and member.isfile():
                    extracted = archive.extractfile(member)
                    if extracted is not None:
                        return extracted.read()
    except (tarfile.TarError, OSError) as exc:
        raise InstallError(f"SYFT-EXTRACT: could not read the tarball: {exc}") from exc
    raise InstallError("SYFT-EXTRACT: the tarball contained no `syft` binary")


def install(
    root: Path,
    *,
    base_url: str = RELEASE_BASE,
    platform: str | None = None,
    checksums: dict[str, str] = CHECKSUMS,
) -> Path:
    """Install the pinned Syft under `root`/.tools and return the binary's path."""
    platform = platform or detect_platform()
    if platform not in checksums:
        raise InstallError(f"SYFT-PLATFORM: no pinned Syft {VERSION} build for {platform}")
    binary = binary_path(root)
    if binary.exists():
        return binary
    data = download(f"{base_url}/syft_{VERSION}_{platform}.tar.gz")
    actual = hashlib.sha256(data).hexdigest()
    if actual != checksums[platform]:
        raise InstallError(
            f"SYFT-CHECKSUM: the download for {platform} is not the pinned release "
            f"(expected {checksums[platform][:12]}..., got {actual[:12]}...)"
        )
    executable = extract_binary(data)
    binary.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".syft.", dir=binary.parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(executable)
        os.chmod(tmp, 0o755)
        os.replace(tmp, binary)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    return binary


def scan_command(binary: Path, root: Path) -> list[str]:
    output = root / SBOM_OUTPUT
    output.parent.mkdir(parents=True, exist_ok=True)
    return [str(binary), "dir:.", "--exclude", "./.tools/**", "--output", f"cyclonedx-json={output}"]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="REX SBOM generator (Syft)")
    parser.add_argument("command", choices=["install", "scan"])
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args(argv)
    root = args.root.resolve()
    try:
        binary = install(root)
        if args.command == "install":
            print(f"syft {VERSION} installed at {binary}")
            return 0
        return subprocess.run(scan_command(binary, root), cwd=root, check=False).returncode
    except InstallError as exc:
        print(exc, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
