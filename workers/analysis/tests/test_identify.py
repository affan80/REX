"""Byte identification: mislabelled fixtures are identified by content (issue #51, TDD).

Hard rule 4's second half: a file is what its bytes say it is, never what its name or
declared type claims. Every fixture here is synthetic — published magic constants, no
real hostile content — and is generated at test time with a deliberately wrong
extension, then identified correctly.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest
from rex_analysis_worker.identify import TABLE_VERSION, identify_bytes, identify_file

# Synthetic format headers (published constants; none of this is hostile content).
PE = b"MZ" + b"\x90" * 58 + b"This program cannot be run in DOS mode." + b"\x00" * 64
ELF = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 64
PNG = b"\x89PNG\r\n\x1a\n" + b"\x00\x00\x00\rIHDR" + b"\x00" * 32
ZIP = b"PK\x03\x04\x14\x00\x00\x00\x08\x00" + b"\x00" * 32
GZIP = b"\x1f\x8b\x08\x00" + b"\x00" * 32
PCAP = b"\xa1\xb2\xc3\xd4" + b"\x00\x04" * 2 + b"\x00" * 32
PDF = b"%PDF-1.7\n" + b"\x00" * 32
SQLITE = b"SQLite format 3\x00" + b"\x00" * 32
OLE2 = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 32
XZ = b"\xfd7zXZ\x00" + b"\x00" * 32
WASM = b"\x00asm\x01\x00\x00\x00" + b"\x00" * 16
JAVA_CLASS = b"\xca\xfe\xba\xbe\x00\x00\x00\x34" + b"\x00" * 16
TEXT = b"hello, this is a plain text sample\n" * 4


@pytest.mark.parametrize(
    ("data", "fmt"),
    [
        (PE, "pe"),
        (ELF, "elf"),
        (PNG, "png"),
        (ZIP, "zip"),
        (GZIP, "gzip"),
        (PCAP, "pcap"),
        (PDF, "pdf"),
        (SQLITE, "sqlite"),
        (OLE2, "ole2"),
        (XZ, "xz"),
        (WASM, "wasm"),
        (JAVA_CLASS, "java-class"),
        (TEXT, "text"),
    ],
)
def test_format_is_identified_by_bytes(data: bytes, fmt: str) -> None:
    assert identify_bytes(data).format == fmt


@pytest.mark.parametrize(
    ("data", "wrong_name"),
    [
        (PE, "invoice.txt"),
        (PNG, "payload.exe"),
        (ZIP, "report.pdf"),
        (GZIP, "photo.jpg"),
        (ELF, "image.png"),
        (PCAP, "export.csv"),
        (PDF, "archive.zip"),
        (SQLITE, "app.log"),
        (TEXT, "capture.pcap"),
    ],
)
def test_mislabelled_extension_is_not_authoritative(data: bytes, wrong_name: str, tmp_path: Path) -> None:
    """The name lies; the bytes do not. The result flags the mismatch."""
    path = tmp_path / wrong_name
    path.write_bytes(data)
    result = identify_file(path)
    assert result.format != _fmt_of_extension(wrong_name)
    assert result.extension_matches is False


def _fmt_of_extension(name: str) -> str:
    return {
        ".txt": "text",
        ".exe": "pe",
        ".png": "png",
        ".pdf": "pdf",
        ".jpg": "jpeg",
        ".zip": "zip",
        ".csv": "text",
        ".log": "text",
        ".pcap": "pcap",
    }[Path(name).suffix]


def test_correctly_named_controls_match(tmp_path: Path) -> None:
    cases = {"sample.exe": PE, "image.png": PNG, "archive.zip": ZIP, "capture.pcap": PCAP, "notes.txt": TEXT}
    for name, data in cases.items():
        path = tmp_path / name
        path.write_bytes(data)
        assert identify_file(path).extension_matches is True, name


def test_filename_cannot_influence_the_verdict(tmp_path: Path) -> None:
    """The same bytes under two names produce byte-identical verdicts apart from the flag."""
    a = tmp_path / "a.exe"
    b = tmp_path / "b.png"
    a.write_bytes(ZIP)
    b.write_bytes(ZIP)
    ra, rb = identify_file(a), identify_file(b)
    assert (ra.format, ra.mime, ra.extensions) == (rb.format, rb.mime, rb.extensions)


def test_empty_and_tiny_files() -> None:
    assert identify_bytes(b"").format == "empty"
    assert identify_bytes(b"\xff").format == "data"  # not decodable, no magic: data


def test_unknown_bytes_fall_back_to_data() -> None:
    assert identify_bytes(b"\xde\xad\xbe\xef" * 8).format == "data"
    assert identify_bytes(b"\xde\xad\xbe\xef" * 8).mime == "application/octet-stream"


def test_text_is_detected_by_decoding_not_by_name() -> None:
    result = identify_bytes(TEXT)
    assert result.format == "text"
    assert result.mime == "text/plain"


def test_tar_is_recognised_at_its_offset(tmp_path: Path) -> None:
    """ustar lives at offset 257: name(100) mode(8) uid(8) gid(8) size(12) mtime(12) chksum(8) typeflag(1) linkname(100)."""
    data = b"name".ljust(100, b"\x00")
    data += b"000644\x00".ljust(8, b"\x00") + b"000000\x00".ljust(8, b"\x00") + b"000000\x00".ljust(8, b"\x00")
    data += b"0".ljust(12, b"\x00") + b"0".ljust(12, b"\x00")  # size, mtime
    data += b"0".ljust(8, b"\x00") + b"0" + b"".ljust(100, b"\x00")  # chksum, typeflag, linkname
    assert len(data) == 257
    assert identify_bytes(data + b"ustar\x0000\n" + b"\x00" * 255).format == "tar"


def test_java_class_and_macho_fat_share_a_magic_but_are_distinguished() -> None:
    assert identify_bytes(JAVA_CLASS).format == "java-class"
    fat = b"\xca\xfe\xba\xbe" + (3).to_bytes(4, "big") + b"\x00" * 16
    assert identify_bytes(fat).format == "macho"


def test_table_is_versioned() -> None:
    """The magic table has a version, so verdicts are reproducible."""
    assert TABLE_VERSION == "1"
    assert isinstance(TABLE_VERSION, str)


def test_cli_writes_structured_results(tmp_path: Path) -> None:
    """The sandbox entrypoint identifies every file and writes the result contract."""
    input_dir = tmp_path / "input"
    output_dir = tmp_path / "output"
    input_dir.mkdir()
    output_dir.mkdir()
    (input_dir / "a.txt").write_bytes(PE)
    (input_dir / "b.exe").write_bytes(PNG)
    done = subprocess.run(
        [sys.executable, "-m", "rex_analysis_worker.identify", str(input_dir), "--output", str(output_dir)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    payload = json.loads((output_dir / "result.json").read_text())
    assert payload["tool"] == {"name": "rex-identify", "version": TABLE_VERSION}
    by_file = {f["path"]: f for f in payload["findings"]}
    assert by_file["a.txt"]["format"] == "pe"
    assert by_file["a.txt"]["extension_matches"] is False
    assert by_file["b.exe"]["format"] == "png"
    assert by_file["b.exe"]["extension_matches"] is False
