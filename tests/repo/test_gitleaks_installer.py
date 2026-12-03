"""The gitleaks installer verifies what it downloads (issue #21, hard rule 14 supply chain).

`scripts/gitleaks.py install` downloads a release archive and must refuse anything whose SHA-256 is not the
one pinned in the repository, before extracting a single byte. These tests serve archives from local files
(file:// URLs): a good one, a tampered one, one with extra or hostile members, and a missing one.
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
SPEC = importlib.util.spec_from_file_location("rex_gitleaks", REPO / "scripts" / "gitleaks.py")
assert SPEC and SPEC.loader
gitleaks = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gitleaks)

FAKE_BINARY = b"#!/bin/sh\necho 8.30.1\n"


def make_archive(directory: Path, members: dict[str, bytes], platform: str = "linux_x64") -> tuple[Path, str]:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"gitleaks_{gitleaks.VERSION}_{platform}.tar.gz"
    with tarfile.open(path, "w:gz") as tar:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o755
            tar.addfile(info, io.BytesIO(data))
    return path, hashlib.sha256(path.read_bytes()).hexdigest()


def install(root: Path, base: Path, checksum: str, platform: str = "linux_x64"):
    return gitleaks.install(root, base_url=base.as_uri(), platform=platform, checksums={platform: checksum})


def test_the_pinned_checksums_cover_every_supported_platform() -> None:
    assert set(gitleaks.CHECKSUMS) == {"darwin_arm64", "darwin_x64", "linux_arm64", "linux_x64"}
    for platform, digest in gitleaks.CHECKSUMS.items():
        assert re.fullmatch(r"[0-9a-f]{64}", digest), platform


def test_a_verified_archive_installs_the_binary(tmp_path: Path) -> None:
    archive, digest = make_archive(tmp_path / "dl", {"gitleaks": FAKE_BINARY, "README.md": b"docs", "LICENSE": b"MIT"})
    binary = install(tmp_path / "repo", archive.parent, digest)
    assert binary.read_bytes() == FAKE_BINARY
    assert binary.stat().st_mode & stat.S_IXUSR
    assert binary == gitleaks.binary_path(tmp_path / "repo")


def test_only_the_binary_is_extracted(tmp_path: Path) -> None:
    archive, digest = make_archive(
        tmp_path / "dl", {"gitleaks": FAKE_BINARY, "../escape.txt": b"x", "/abs.txt": b"y", "sub/other": b"z"}
    )
    binary = install(tmp_path / "repo", archive.parent, digest)
    assert sorted(p.name for p in binary.parent.iterdir()) == ["gitleaks"]
    assert not (tmp_path / "escape.txt").exists() and not (tmp_path / "repo" / "escape.txt").exists()


def test_a_wrong_checksum_is_refused_before_anything_is_extracted(tmp_path: Path) -> None:
    archive, _ = make_archive(tmp_path / "dl", {"gitleaks": FAKE_BINARY})
    with pytest.raises(gitleaks.InstallError) as caught:
        install(tmp_path / "repo", archive.parent, "0" * 64)
    assert "GL-CHECKSUM" in str(caught.value)
    assert not gitleaks.binary_path(tmp_path / "repo").exists()
    assert not (tmp_path / "repo" / ".tools").exists()


def test_a_tampered_archive_is_refused(tmp_path: Path) -> None:
    archive, digest = make_archive(tmp_path / "dl", {"gitleaks": FAKE_BINARY})
    archive.write_bytes(archive.read_bytes() + b"tamper")
    with pytest.raises(gitleaks.InstallError, match="GL-CHECKSUM"):
        install(tmp_path / "repo", archive.parent, digest)
    assert not gitleaks.binary_path(tmp_path / "repo").exists()


def test_an_archive_without_the_binary_is_refused(tmp_path: Path) -> None:
    archive, digest = make_archive(tmp_path / "dl", {"README.md": b"no binary here"})
    with pytest.raises(gitleaks.InstallError, match="GL-ARCHIVE"):
        install(tmp_path / "repo", archive.parent, digest)


def test_a_file_that_is_not_an_archive_is_refused_cleanly(tmp_path: Path) -> None:
    junk = tmp_path / "dl" / f"gitleaks_{gitleaks.VERSION}_linux_x64.tar.gz"
    junk.parent.mkdir()
    junk.write_bytes(b"not a tarball")
    with pytest.raises(gitleaks.InstallError, match="GL-ARCHIVE"):
        install(tmp_path / "repo", junk.parent, hashlib.sha256(b"not a tarball").hexdigest())


def test_a_download_that_fails_is_reported(tmp_path: Path) -> None:
    (tmp_path / "empty").mkdir()
    with pytest.raises(gitleaks.InstallError, match="GL-DOWNLOAD"):
        install(tmp_path / "repo", tmp_path / "empty", "0" * 64)


def test_an_unsupported_platform_is_reported(tmp_path: Path) -> None:
    with pytest.raises(gitleaks.InstallError, match="GL-PLATFORM"):
        gitleaks.install(
            tmp_path / "repo", base_url=tmp_path.as_uri(), platform="plan9_mips", checksums=gitleaks.CHECKSUMS
        )


def test_installing_twice_does_not_download_again(tmp_path: Path) -> None:
    archive, digest = make_archive(tmp_path / "dl", {"gitleaks": FAKE_BINARY})
    first = install(tmp_path / "repo", archive.parent, digest)
    archive.unlink()  # a second download would now fail
    assert install(tmp_path / "repo", archive.parent, digest) == first


def test_the_platform_is_detected_from_this_machine() -> None:
    assert (
        gitleaks.detect_platform() in gitleaks.CHECKSUMS | {"unsupported": ""}
        or gitleaks.detect_platform() == "unsupported"
    )


@pytest.mark.parametrize(
    ("system", "machine", "expected"),
    [
        ("Darwin", "arm64", "darwin_arm64"),
        ("Darwin", "x86_64", "darwin_x64"),
        ("Linux", "x86_64", "linux_x64"),
        ("Linux", "aarch64", "linux_arm64"),
        ("Windows", "AMD64", "unsupported"),
        ("Linux", "riscv64", "unsupported"),
    ],
)
def test_platform_names_match_the_release_file_names(system: str, machine: str, expected: str) -> None:
    assert gitleaks.platform_for(system, machine) == expected
