"""The Syft installer verifies what it downloads (issue #24, hard rule 14 supply chain).

Syft is published as a per-platform .tar.gz containing the `syft` binary. `scripts/syft.py install` must verify
the tarball's SHA-256 against the value pinned in the repository before extracting the binary, and must refuse a
download that does not match. Binaries are served from local files (file:// URLs).
"""

from __future__ import annotations

import hashlib
import importlib.util
import io
import re
import stat
import tarfile
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("rex_syft", REPO / "scripts" / "syft.py")
assert SPEC and SPEC.loader
syft = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(syft)

FAKE_BINARY = b"#!/bin/sh\necho syft\n"


def make_tarball(binary: bytes = FAKE_BINARY) -> bytes:
    """A tarball whose top-level entry is `syft`, matching the Syft release layout."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as archive:
        info = tarfile.TarInfo(name="syft")
        info.size = len(binary)
        info.mode = 0o755
        archive.addfile(info, io.BytesIO(binary))
    return buf.getvalue()


def serve(directory: Path, platform: str = "linux_amd64", data: bytes | None = None) -> tuple[Path, str]:
    directory.mkdir(parents=True, exist_ok=True)
    tarball = data if data is not None else make_tarball()
    (directory / f"syft_{syft.VERSION}_{platform}.tar.gz").write_bytes(tarball)
    return directory, hashlib.sha256(tarball).hexdigest()


def install(root: Path, base: Path, checksum: str, platform: str = "linux_amd64"):
    return syft.install(root, base_url=base.as_uri(), platform=platform, checksums={platform: checksum})


def test_the_pinned_checksums_cover_every_supported_platform() -> None:
    assert set(syft.CHECKSUMS) == {"darwin_amd64", "darwin_arm64", "linux_amd64", "linux_arm64"}
    assert all(re.fullmatch(r"[0-9a-f]{64}", d) for d in syft.CHECKSUMS.values())


def test_a_verified_download_installs_an_executable(tmp_path: Path) -> None:
    base, digest = serve(tmp_path / "dl")
    binary = install(tmp_path / "repo", base, digest)
    assert binary.read_bytes() == FAKE_BINARY and binary.stat().st_mode & stat.S_IXUSR
    assert binary == syft.binary_path(tmp_path / "repo")


def test_a_wrong_checksum_is_refused_and_leaves_nothing(tmp_path: Path) -> None:
    base, _ = serve(tmp_path / "dl")
    with pytest.raises(syft.InstallError, match="SYFT-CHECKSUM"):
        install(tmp_path / "repo", base, "0" * 64)
    assert not (tmp_path / "repo" / ".tools").exists()


def test_a_tampered_download_is_refused(tmp_path: Path) -> None:
    base, digest = serve(tmp_path / "dl")
    (base / f"syft_{syft.VERSION}_linux_amd64.tar.gz").write_bytes(make_tarball() + b"tamper")
    with pytest.raises(syft.InstallError, match="SYFT-CHECKSUM"):
        install(tmp_path / "repo", base, digest)
    assert not syft.binary_path(tmp_path / "repo").exists()


def test_a_failed_download_is_reported(tmp_path: Path) -> None:
    (tmp_path / "empty").mkdir()
    with pytest.raises(syft.InstallError, match="SYFT-DOWNLOAD"):
        install(tmp_path / "repo", tmp_path / "empty", "0" * 64)


def test_an_unsupported_platform_is_reported(tmp_path: Path) -> None:
    with pytest.raises(syft.InstallError, match="SYFT-PLATFORM"):
        syft.install(tmp_path / "repo", base_url=tmp_path.as_uri(), platform="plan9_mips", checksums=syft.CHECKSUMS)


def test_installing_twice_does_not_download_again(tmp_path: Path) -> None:
    base, digest = serve(tmp_path / "dl")
    first = install(tmp_path / "repo", base, digest)
    (base / f"syft_{syft.VERSION}_linux_amd64.tar.gz").unlink()
    assert install(tmp_path / "repo", base, digest) == first


def test_a_tarball_without_the_syft_binary_is_rejected(tmp_path: Path) -> None:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as archive:
        info = tarfile.TarInfo(name="not-syft")
        info.size = len(FAKE_BINARY)
        archive.addfile(info, io.BytesIO(FAKE_BINARY))
    bad_tarball = buf.getvalue()
    base, _ = serve(tmp_path / "dl", data=bad_tarball)
    digest = hashlib.sha256(bad_tarball).hexdigest()
    with pytest.raises(syft.InstallError, match="SYFT-EXTRACT"):
        install(tmp_path / "repo", base, digest)


def test_the_scan_command_writes_to_build_sbom(tmp_path: Path) -> None:
    binary = tmp_path / "syft"
    command = syft.scan_command(binary, tmp_path)
    assert command[0] == str(binary)
    assert "--output" in command
    assert "--exclude" in command
    assert "./.tools/**" in command
    output = tmp_path / syft.SBOM_OUTPUT
    assert output.parent.exists()
    assert any(str(output) in arg for arg in command)


@pytest.mark.parametrize(
    ("system", "machine", "expected"),
    [
        ("Darwin", "arm64", "darwin_arm64"),
        ("Darwin", "x86_64", "darwin_amd64"),
        ("Linux", "x86_64", "linux_amd64"),
        ("Linux", "aarch64", "linux_arm64"),
        ("Windows", "AMD64", "unsupported"),
    ],
)
def test_platform_names_match_the_release_file_names(system: str, machine: str, expected: str) -> None:
    assert syft.platform_for(system, machine) == expected
