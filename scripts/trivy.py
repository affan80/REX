#!/usr/bin/env python3
"""Install and run Trivy, REX's container image vulnerability scanner (issue #27, hard rule 14).

Standard library only; runs with the machine's own `python3` (3.10 or newer) before anything else is installed.

  install   download the pinned Trivy release, check its SHA-256 against the value pinned below, extract the
            binary and put it in .tools/trivy/<version>/ (git-ignored). Refuses anything that does not match.
  scan      run `trivy image` over a built image (pass the image reference as --image)

Trivy is Apache-2.0. The binary is published as a per-platform .tar.gz; the SHA-256 below is over the tarball,
matching the checksums file published with the release.

  TRIVY-PLATFORM  no pinned build for this operating system or CPU
  TRIVY-DOWNLOAD  the download failed
  TRIVY-CHECKSUM  the download is not the pinned release (nothing was written)
  TRIVY-EXTRACT   the tarball could not be extracted or contained no `trivy` binary

Run: python3 scripts/trivy.py install
     python3 scripts/trivy.py scan --image <ref> [--sarif <path>]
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

VERSION = "0.77.0"
RELEASE_BASE = f"https://github.com/aquasecurity/trivy/releases/download/v{VERSION}"
# From trivy_0.77.0_checksums.txt, published with the release.
CHECKSUMS = {
    "linux-64bit": "c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6",
    "linux-arm64": "fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595",
    "macos-64bit": "80418b41b3371b2013a28d438f6051e0d430ba6619a71efb4bcb423b367fdfd7",
    "macos-arm64": "83a0ed9b360e31c07b9bdfed3dadea01136f83fbe3b7f6f57112b2aa033783c5",
}
MAX_DOWNLOAD = 200 * 1024 * 1024


class InstallError(Exception):
    pass


def platform_for(system: str, machine: str) -> str:
    cpu = {"x86_64": "64bit", "amd64": "64bit", "arm64": "arm64", "aarch64": "arm64"}.get(machine.lower())
    name = {"Darwin": "macos", "Linux": "linux"}.get(system)
    return f"{name}-{cpu}" if name and cpu else "unsupported"


def detect_platform() -> str:
    return platform_for(platform_module.system(), platform_module.machine())


def binary_path(root: Path) -> Path:
    return root / ".tools" / "trivy" / VERSION / "trivy"


def download(url: str) -> bytes:
    try:
        with urllib.request.urlopen(url, timeout=120) as response:  # noqa: S310 - https URL chosen by this script
            data = response.read(MAX_DOWNLOAD + 1)
    except (urllib.error.URLError, OSError) as exc:
        raise InstallError(f"TRIVY-DOWNLOAD: could not download {url}: {exc}") from exc
    if len(data) > MAX_DOWNLOAD:
        raise InstallError(f"TRIVY-DOWNLOAD: {url} is larger than {MAX_DOWNLOAD} bytes")
    return data


def extract_binary(data: bytes) -> bytes:
    """Return the `trivy` executable from the tarball, or raise InstallError."""
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            for member in archive.getmembers():
                if member.name.split("/")[-1] == "trivy" and member.isfile():
                    extracted = archive.extractfile(member)
                    if extracted is not None:
                        return extracted.read()
    except (tarfile.TarError, OSError) as exc:
        raise InstallError(f"TRIVY-EXTRACT: could not read the tarball: {exc}") from exc
    raise InstallError("TRIVY-EXTRACT: the tarball contained no `trivy` binary")


def install(
    root: Path,
    *,
    base_url: str = RELEASE_BASE,
    platform: str | None = None,
    checksums: dict[str, str] = CHECKSUMS,
) -> Path:
    """Install the pinned Trivy under ``root``/.tools and return the binary's path."""
    platform = platform or detect_platform()
    if platform not in checksums:
        raise InstallError(f"TRIVY-PLATFORM: no pinned Trivy {VERSION} build for {platform}")
    binary = binary_path(root)
    if binary.exists():
        return binary
    # Trivy uses capitalised platform names in its asset filenames: Linux-64bit, macOS-ARM64, ...
    capitalised = platform.replace("linux", "Linux").replace("macos", "macOS").replace("arm64", "ARM64")
    data = download(f"{base_url}/trivy_{VERSION}_{capitalised}.tar.gz")
    actual = hashlib.sha256(data).hexdigest()
    if actual != checksums[platform]:
        raise InstallError(
            f"TRIVY-CHECKSUM: the download for {platform} is not the pinned release "
            f"(expected {checksums[platform][:12]}..., got {actual[:12]}...)"
        )
    executable = extract_binary(data)
    binary.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".trivy.", dir=binary.parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(executable)
        os.chmod(tmp, 0o755)
        os.replace(tmp, binary)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    return binary


def scan_command(binary: Path, image: str, sarif: Path | None = None, fail_on_vulns: bool = False) -> list[str]:
    # Audit mode by default: report findings as SARIF for triage in the Security tab, but do not
    # fail the job. A fresh Debian base always has some HIGH vulnerabilities; the owner tightens
    # to fail_on_vulns=True once the baseline is triaged and a .trivyignore is in place.
    exit_code = "1" if fail_on_vulns else "0"
    cmd = [str(binary), "image", "--no-progress", "--exit-code", exit_code, "--severity", "HIGH,CRITICAL", image]
    if sarif:
        cmd += ["--format", "sarif", "--output", str(sarif)]
    return cmd


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="REX container image scanner (Trivy)")
    parser.add_argument("command", choices=["install", "scan"])
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--image", help="the image reference to scan (required for scan)")
    parser.add_argument("--sarif", type=Path, help="write SARIF output to this path")
    args = parser.parse_args(argv)
    root = args.root.resolve()
    try:
        binary = install(root)
        if args.command == "install":
            print(f"trivy {VERSION} installed at {binary}")
            return 0
        if not args.image:
            print("TRIVY-SCAN: --image is required for scan", file=sys.stderr)
            return 2
        sarif = args.sarif.resolve() if args.sarif else None
        if sarif:
            sarif.parent.mkdir(parents=True, exist_ok=True)
        cmd = scan_command(binary, args.image, sarif)
        return subprocess.run(cmd, cwd=root, check=False).returncode
    except InstallError as exc:
        print(exc, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
