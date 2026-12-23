"""Synthetic hostile-input fixtures for REX security tests (issue #29, hard rules 2, 5).

Every fixture is **generated at test time** in a throwaway temp directory — nothing hostile is
committed to the repository. All fixtures are synthetic: no real malware, no real exploits,
just the structural properties that REX's extraction and upload guardrails must reject.

The actual extraction guardrails (depth/count/size/ratio limits, path normalisation, symlink
rejection) arrive with #50 (artifact ingestion API). This module creates the fixture
infrastructure now so that #50's tests have known-bad inputs to throw at the guardrails.

Each generator returns a path inside ``tmp_path``. A test that wants a fixture calls the
generator and asserts the fixture has the expected hostile property (e.g. a zip bomb has a
compression ratio above a threshold). When #50 lands, its tests will call the same generators
and assert the guardrail rejects the input.

Hard rules tested:

  - rule 2: the API never parses or executes untrusted content (parsing is in workers)
  - rule 5: extraction and resource limits apply to every archive and job
"""

from __future__ import annotations

import zipfile
from pathlib import Path

MAX_UPLOAD_BYTES = 2 * 1024 * 1024 * 1024  # hard rule 4: 2 GB upload cap


def make_zip_bomb(path: Path, *, ratio: int = 100, target_uncompressed: int = 10 * 1024 * 1024) -> Path:
    """A ZIP archive whose uncompressed size is ``ratio`` times its compressed size.

    A real zip bomb has a ratio in the thousands; ``ratio=100`` is enough to prove the
    property without making the test slow. The content is repetitive zeros, which compress
    extremely well. The archive is written to ``path`` and returned.
    """
    chunk = b"\0" * 4096
    remaining = target_uncompressed
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        i = 0
        while remaining > 0:
            data = chunk * (min(remaining, target_uncompressed) // len(chunk))
            zf.writestr(f"bomb_{i}.dat", data)
            remaining -= len(data)
            i += 1
    return path


def make_nested_archive(path: Path, *, depth: int = 20) -> Path:
    """A ZIP archive containing a ZIP containing a ZIP ... ``depth`` levels deep.

    Each level contains a single file ``marker.txt`` with the current depth, so the test can
    verify the nesting. A guardrail that limits extraction depth must reject this before
    reaching the innermost file.
    """
    # Build from the inside out: start with the innermost archive, then wrap it.
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        tmpdir = Path(tmp)
        # Innermost archive: just marker.txt
        current = tmpdir / "level_1.zip"
        with zipfile.ZipFile(current, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("marker.txt", "depth=1")
        # Wrap it depth-1 more times
        for level in range(2, depth + 1):
            outer = tmpdir / f"level_{level}.zip"
            with zipfile.ZipFile(outer, "w", zipfile.ZIP_DEFLATED) as zf:
                zf.write(current, "next.zip")
                zf.writestr("marker.txt", f"depth={level}")
            current = outer
        # Copy the outermost to the target path
        path.write_bytes(current.read_bytes())
    return path


def make_path_traversal_zip(path: Path) -> Path:
    """A ZIP archive with entry names that escape the extraction directory (``../../etc/passwd``).

    ``ZipFile.writestr`` accepts arbitrary names including ``../``. A naive extractor that
    joins the entry name to the target directory without normalising would write outside it.
    """
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("../../../etc/passwd", "root:x:0:0:root:/root:/bin/sh\n")
        zf.writestr("../../../tmp/escape.txt", "escaped\n")
        zf.writestr("safe.txt", "this entry is safe\n")
    return path


def make_symlink_escape_zip(path: Path) -> Path:
    """A ZIP archive containing a symlink that points outside the extraction directory.

    UNIX symlinks in ZIP entries store the link target in the extra field. A naive extractor
    that creates the symlink without checking the target would let the reader escape to
    ``/etc/passwd`` or any other path.
    """
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        info = zipfile.ZipInfo("escape_link")
        info.create_system = 3  # Unix
        info.external_attr = (0o120000 << 16) | 0o777  # symlink, rwxrwxrwx
        zf.writestr(info, "/etc/passwd")
        zf.writestr("safe.txt", "this entry is safe\n")
    return path


def make_oversize_upload(path: Path, *, size: int | None = None) -> Path:
    """A sparse file that claims to be larger than the 2 GB upload cap (hard rule 4).

    The file is **sparse**: it seeks to ``size`` and writes a single byte, so it takes almost
    no disk space but ``stat`` reports the full size. A guardrail that checks the declared
    size before reading the stream must reject this.
    """
    if size is None:
        size = MAX_UPLOAD_BYTES + 1  # one byte over the 2 GB cap
    with open(path, "wb") as f:
        f.seek(size - 1)
        f.write(b"\0")
    return path


def make_wrong_extension(path: Path) -> Path:
    """A file named ``report.txt`` that is actually a ZIP archive.

    Hard rule 4: identify content by its bytes, not its name. A guardrail that trusts the
    extension would treat this as text; a guardrail that sniffs the magic bytes would see
    the ZIP local file header (``PK\\x03\\x04``).
    """
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("hidden.txt", "you should not be reading this as plain text\n")
    return path


def make_polyglot(path: Path) -> Path:
    """A file that is both a valid ZIP and a valid PDF (a classic polyglot).

    The file starts with a PDF header (``%PDF-``) so a PDF reader opens it, but the ZIP
    central directory at the end points back to an entry inside the file, so a ZIP reader
    also opens it. A guardrail that sniffs only the first bytes would misclassify it.

    Python's ``zipfile`` module scans for the end-of-central-directory signature from the
    end of the file, so it finds the ZIP structures even with a PDF prefix. The polyglot is
    therefore: PDF header + a complete valid ZIP archive.
    """
    import tempfile

    pdf_header = b"%PDF-1.4\n%binary polyglot\n"
    zip_entry = b"hidden content inside the polyglot\n"

    # Build a valid ZIP with one entry
    with tempfile.NamedTemporaryFile(suffix=".zip", delete=False) as tmp:
        tmp_path = Path(tmp.name)
    try:
        with zipfile.ZipFile(tmp_path, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("hidden.txt", zip_entry)
        zip_data = tmp_path.read_bytes()
    finally:
        tmp_path.unlink()

    # The polyglot: PDF header followed by the complete ZIP
    path.write_bytes(pdf_header + zip_data)
    return path


def is_zip(path: Path) -> bool:
    """True if the file starts with a ZIP local file header (PK\\x03\\x04)."""
    try:
        with open(path, "rb") as f:
            return f.read(4) == b"PK\x03\x04"
    except OSError:
        return False


def compression_ratio(path: Path) -> float:
    """The uncompressed-to-compressed size ratio of a ZIP archive."""
    with zipfile.ZipFile(path) as zf:
        total_uncompressed = sum(zi.file_size for zi in zf.infolist())
        total_compressed = sum(zi.compress_size for zi in zf.infolist())
    return total_uncompressed / total_compressed if total_compressed else 0.0
