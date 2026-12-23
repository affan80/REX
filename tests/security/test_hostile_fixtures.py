"""Tests for the hostile-input fixture generators (issue #29, hard rules 2, 5).

Each test generates a fixture and verifies it has the expected hostile property. These are
not tests of REX's guardrails (the extraction code arrives with #50); they are tests of the
**fixture infrastructure**: if a generator stops producing the right kind of hostile input,
#50's tests would silently pass against a non-hostile input, which is worse than a failure.

All fixtures are synthetic — no real malware, no real exploits, just the structural
properties that extraction guardrails must reject.
"""

from __future__ import annotations

import os
import zipfile
from pathlib import Path

import pytest

from tests.security.hostile_fixtures import (
    MAX_UPLOAD_BYTES,
    compression_ratio,
    is_zip,
    make_nested_archive,
    make_oversize_upload,
    make_path_traversal_zip,
    make_polyglot,
    make_symlink_escape_zip,
    make_wrong_extension,
    make_zip_bomb,
)


def test_zip_bomb_has_high_compression_ratio(tmp_path: Path) -> None:
    bomb = make_zip_bomb(tmp_path / "bomb.zip", ratio=100)
    ratio = compression_ratio(bomb)
    assert ratio >= 50, f"zip bomb compression ratio {ratio:.1f}x is too low; expected >= 50x"


def test_zip_bomb_is_a_valid_zip(tmp_path: Path) -> None:
    bomb = make_zip_bomb(tmp_path / "bomb.zip")
    with zipfile.ZipFile(bomb) as zf:
        assert len(zf.namelist()) >= 1
        assert zf.testzip() is None  # no corrupt entries


def test_nested_archive_has_expected_depth(tmp_path: Path) -> None:
    archive = make_nested_archive(tmp_path / "nested.zip", depth=10)
    # Walk the nesting by opening each level's "next.zip" until we reach the innermost.
    depth = 0
    current = archive
    while current.exists():
        with zipfile.ZipFile(current) as zf:
            names = zf.namelist()
            if "next.zip" in names:
                # Extract the inner archive to a temp path and continue
                inner_data = zf.read("next.zip")
                current = current.with_suffix(".next.zip")
                current.write_bytes(inner_data)
                depth += 1
            else:
                # Innermost level
                assert "marker.txt" in names
                depth += 1
                break
    assert depth == 10, f"nested archive depth {depth}, expected 10"


def test_path_traversal_zip_has_escaping_entries(tmp_path: Path) -> None:
    archive = make_path_traversal_zip(tmp_path / "traversal.zip")
    with zipfile.ZipFile(archive) as zf:
        names = zf.namelist()
    assert any("../" in name for name in names), "no path-traversal entry found"
    assert any(name.startswith("../") for name in names), "no entry starts with ../"


def test_path_traversal_zip_also_has_a_safe_entry(tmp_path: Path) -> None:
    archive = make_path_traversal_zip(tmp_path / "traversal.zip")
    with zipfile.ZipFile(archive) as zf:
        assert "safe.txt" in zf.namelist()


def test_symlink_escape_zip_has_a_symlink_entry(tmp_path: Path) -> None:
    archive = make_symlink_escape_zip(tmp_path / "symlink.zip")
    with zipfile.ZipFile(archive) as zf:
        info = zf.getinfo("escape_link")
        # Unix symlink: external_attr has the symlink mode bits (0o120000)
        mode = (info.external_attr >> 16) & 0o170000
        assert mode == 0o120000, f"escape_link mode {oct(mode)} is not a symlink (0o120000)"


def test_oversize_upload_exceeds_the_2gb_cap(tmp_path: Path) -> None:
    oversize = make_oversize_upload(tmp_path / "oversize.bin")
    assert os.path.getsize(oversize) > MAX_UPLOAD_BYTES


def test_oversize_upload_is_sparse(tmp_path: Path) -> None:
    """The oversize fixture must be sparse: it claims >2GB but takes almost no disk space."""
    oversize = make_oversize_upload(tmp_path / "oversize.bin")
    stat = os.stat(oversize)
    # On most filesystems a sparse file's allocated blocks are far smaller than its size.
    allocated = stat.st_blocks * 512
    assert allocated < 1024 * 1024, f"oversize fixture allocated {allocated} bytes; should be sparse"


def test_wrong_extension_is_a_zip_with_a_txt_name(tmp_path: Path) -> None:
    fixture = make_wrong_extension(tmp_path / "report.txt")
    assert fixture.suffix == ".txt"
    assert is_zip(fixture), "wrong-extension fixture should be a ZIP by magic bytes"
    with zipfile.ZipFile(fixture) as zf:
        assert "hidden.txt" in zf.namelist()


def test_polyglot_is_both_a_pdf_and_a_zip(tmp_path: Path) -> None:
    polyglot = make_polyglot(tmp_path / "polyglot.pdf")
    # PDF: starts with %PDF-
    with open(polyglot, "rb") as f:
        header = f.read(5)
    assert header == b"%PDF-", f"polyglot header {header!r} is not a PDF header"
    # ZIP: can be opened by zipfile
    with zipfile.ZipFile(polyglot) as zf:
        assert "hidden.txt" in zf.namelist()
        assert b"hidden content" in zf.read("hidden.txt")


@pytest.mark.parametrize(
    "generator",
    [
        make_zip_bomb,
        make_nested_archive,
        make_path_traversal_zip,
        make_symlink_escape_zip,
        make_wrong_extension,
        make_polyglot,
    ],
)
def test_every_fixture_is_generated_in_a_temp_dir(tmp_path: Path, generator) -> None:
    """No fixture is written to a fixed path; every generator writes into the given dir."""
    fixture = generator(tmp_path / "fixture")
    assert fixture.exists()
    assert fixture.parent == tmp_path
