"""The osv-scanner installer verifies what it downloads (issue #22, hard rule 14 supply chain).

osv-scanner is published as a raw binary per platform. `scripts/osv_scanner.py install` must refuse a download
whose SHA-256 is not the one pinned in the repository, and must leave nothing behind when it does. Binaries are
served from local files (file:// URLs).
"""

from __future__ import annotations

import hashlib
import importlib.util
import re
import stat
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("rex_osv_scanner", REPO / "scripts" / "osv_scanner.py")
assert SPEC and SPEC.loader
osv = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(osv)

FAKE = b"#!/bin/sh\necho osv-scanner\n"


def serve(directory: Path, platform: str = "linux_amd64", data: bytes = FAKE) -> tuple[Path, str]:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / f"osv-scanner_{platform}").write_bytes(data)
    return directory, hashlib.sha256(data).hexdigest()


def install(root: Path, base: Path, checksum: str, platform: str = "linux_amd64"):
    return osv.install(root, base_url=base.as_uri(), platform=platform, checksums={platform: checksum})


def test_the_pinned_checksums_cover_every_supported_platform() -> None:
    assert set(osv.CHECKSUMS) == {"darwin_amd64", "darwin_arm64", "linux_amd64", "linux_arm64"}
    assert all(re.fullmatch(r"[0-9a-f]{64}", d) for d in osv.CHECKSUMS.values())


def test_a_verified_download_installs_an_executable(tmp_path: Path) -> None:
    base, digest = serve(tmp_path / "dl")
    binary = install(tmp_path / "repo", base, digest)
    assert binary.read_bytes() == FAKE and binary.stat().st_mode & stat.S_IXUSR
    assert binary == osv.binary_path(tmp_path / "repo")


def test_a_wrong_checksum_is_refused_and_leaves_nothing(tmp_path: Path) -> None:
    base, _ = serve(tmp_path / "dl")
    with pytest.raises(osv.InstallError, match="OSV-CHECKSUM"):
        install(tmp_path / "repo", base, "0" * 64)
    assert not (tmp_path / "repo" / ".tools").exists()


def test_a_tampered_download_is_refused(tmp_path: Path) -> None:
    base, digest = serve(tmp_path / "dl")
    (base / "osv-scanner_linux_amd64").write_bytes(FAKE + b"tamper")
    with pytest.raises(osv.InstallError, match="OSV-CHECKSUM"):
        install(tmp_path / "repo", base, digest)
    assert not osv.binary_path(tmp_path / "repo").exists()


def test_a_failed_download_is_reported(tmp_path: Path) -> None:
    (tmp_path / "empty").mkdir()
    with pytest.raises(osv.InstallError, match="OSV-DOWNLOAD"):
        install(tmp_path / "repo", tmp_path / "empty", "0" * 64)


def test_an_unsupported_platform_is_reported(tmp_path: Path) -> None:
    with pytest.raises(osv.InstallError, match="OSV-PLATFORM"):
        osv.install(tmp_path / "repo", base_url=tmp_path.as_uri(), platform="plan9_mips", checksums=osv.CHECKSUMS)


def test_installing_twice_does_not_download_again(tmp_path: Path) -> None:
    base, digest = serve(tmp_path / "dl")
    first = install(tmp_path / "repo", base, digest)
    (base / "osv-scanner_linux_amd64").unlink()
    assert install(tmp_path / "repo", base, digest) == first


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
    assert osv.platform_for(system, machine) == expected
