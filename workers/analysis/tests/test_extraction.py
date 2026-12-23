"""Safe archive extraction: rule 5 limits, traversal and link rejection (issue #52, TDD).

The extractor unpacks archives for deeper analysis inside the sandbox. Every limit has
the default recorded in ADR-0017 (the merged ``ToolLimits`` values from #60); every
rejection leaves nothing behind. Fixtures are generated inline: published constants and
structural properties only, no hostile content.
"""

from __future__ import annotations

import io
import os
import tarfile
import zipfile
from pathlib import Path

from rex_analysis_worker.extraction import ExtractionLimits, extract_archive, extract_tar, extract_tree
from rex_tool_adapters import ToolLimits

SMALL = ExtractionLimits(depth=3, count=100, size_bytes=4096, ratio=100.0, time_seconds=60)


def make_clean_zip(path: Path) -> Path:
    """An archive with realistic content whose compression ratio stays far below the cap."""
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("docs/readme.txt", b"read me\n" * 64)  # compressible but small
        zf.writestr("bin/binary.bin", os.urandom(2048))  # incompressible: keeps the ratio low
        zf.writestr("docs/nested/deep.txt", b"payload: 1\n")
    return path


def make_zip_bomb(path: Path) -> Path:
    """~10 MB of zeros: a per-entry ratio far above the 100x cap (the zip-bomb property)."""
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("bomb.dat", b"\0" * (10 * 1024 * 1024))
    return path


def make_traversal_zip(path: Path) -> Path:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("../../../etc/passwd", "root:x:0:0:root:/root:/bin/sh\n")
        zf.writestr("safe.txt", "this entry is safe\n")
    return path


def make_symlink_zip(path: Path) -> Path:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        info = zipfile.ZipInfo("escape_link")
        info.create_system = 3  # Unix
        info.external_attr = (0o120000 << 16) | 0o777  # symlink, rwxrwxrwx
        zf.writestr(info, "/etc/passwd")
        zf.writestr("safe.txt", "this entry is safe\n")
    return path


def make_count_bomb(path: Path, *, entries: int = 150) -> Path:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        for i in range(entries):
            zf.writestr(f"file_{i:04}.txt", b"x")
    return path


def make_size_bomb(path: Path) -> Path:
    """Expanded size above the small test cap (4096 bytes) with a low ratio (stored)."""
    with zipfile.ZipFile(path, "w", zipfile.ZIP_STORED) as zf:
        zf.writestr("big.bin", b"A" * 8192)  # stored: ratio 1, so the size cap is what fires
    return path


def make_depth_chain(path: Path, *, depth: int = 6) -> Path:
    """A zip-in-zip chain ``depth`` levels deep (above the small test cap of 3)."""
    level = io.BytesIO()
    with zipfile.ZipFile(level, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("innermost.txt", b"deep\n")
    blob = level.getvalue()
    for _ in range(depth):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("next.zip", blob)
        blob = buf.getvalue()
    path.write_bytes(blob)
    return path


def test_defaults_match_the_tool_limits_contract() -> None:
    """ADR-0017's defaults are the merged ToolLimits values (#60), not invented here."""
    limits = ExtractionLimits()
    tool = ToolLimits()
    assert (limits.depth, limits.count, limits.size_bytes, limits.ratio, limits.time_seconds) == (
        tool.depth,
        tool.count,
        tool.size_bytes,
        tool.ratio,
        tool.time_seconds,
    )


def test_clean_zip_extracts_with_manifest(tmp_path: Path) -> None:
    root = tmp_path / "work"
    report = extract_archive(make_clean_zip(tmp_path / "clean.zip"), root, SMALL)
    assert not report.truncated
    assert {v.verdict for v in report.verdicts} == {"extracted"}
    assert (root / "docs/readme.txt").read_text().startswith("read me")
    assert (root / "bin/binary.bin").stat().st_size == 2048
    assert report.extracted_files == 3
    manifest = sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file())
    assert manifest == ["bin/binary.bin", "docs/nested/deep.txt", "docs/readme.txt"]


def test_zip_bomb_is_rejected_by_the_ratio_cap(tmp_path: Path) -> None:
    bomb = make_zip_bomb(tmp_path / "bomb.zip")
    report = extract_archive(bomb, tmp_path / "work", SMALL)
    rejected = [v for v in report.verdicts if v.verdict.startswith("rejected")]
    assert rejected, "the bomb must be stopped"
    assert all("ratio" in v.verdict for v in rejected)
    assert report.truncated
    # nothing close to the expanded size is on disk
    on_disk = sum(p.stat().st_size for p in (tmp_path / "work").rglob("*") if p.is_file())
    assert on_disk < 1024 * 1024


def test_path_traversal_is_never_written(tmp_path: Path) -> None:
    root = tmp_path / "work"
    report = extract_archive(make_traversal_zip(tmp_path / "evil.zip"), root, SMALL)
    rejected = [v.verdict for v in report.verdicts if v.verdict.startswith("rejected")]
    assert len(rejected) == 1, report.verdicts  # the ../ entry
    assert "safe.txt" in [p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()]
    assert not (tmp_path / "etc").exists()


def test_symlink_entries_are_never_materialised(tmp_path: Path) -> None:
    root = tmp_path / "work"
    report = extract_archive(make_symlink_zip(tmp_path / "link.zip"), root, SMALL)
    rejected = [v.verdict for v in report.verdicts if v.verdict.startswith("rejected")]
    assert any("symlink" in v for v in rejected)
    links = [p for p in root.rglob("*") if p.is_symlink()]
    assert links == []


def test_absolute_member_paths_are_rejected(tmp_path: Path) -> None:
    with zipfile.ZipFile(tmp_path / "abs.zip", "w") as zf:
        zf.writestr("/etc/pwned", b"nope")
        zf.writestr("ok.txt", b"fine")
    report = extract_archive(tmp_path / "abs.zip", tmp_path / "work", SMALL)
    verdicts = {v.path: v.verdict for v in report.verdicts}
    assert verdicts["/etc/pwned"].startswith("rejected")
    assert verdicts["ok.txt"] == "extracted"
    assert not (tmp_path / "etc").exists()


def test_file_count_cap_stops_the_bomb(tmp_path: Path) -> None:
    report = extract_archive(make_count_bomb(tmp_path / "count.zip", entries=150), tmp_path / "work", SMALL)
    assert report.truncated
    assert report.extracted_files <= SMALL.count
    rejected = [v for v in report.verdicts if v.verdict.startswith("rejected")]
    assert any("count" in v.verdict for v in rejected)


def test_expanded_size_cap_stops_the_bomb(tmp_path: Path) -> None:
    report = extract_archive(make_size_bomb(tmp_path / "size.zip"), tmp_path / "work", SMALL)
    assert report.truncated
    assert report.extracted_bytes <= SMALL.size_bytes
    assert any("size" in v.verdict for v in report.verdicts if v.verdict.startswith("rejected"))


def test_nested_depth_is_capped(tmp_path: Path) -> None:
    report = extract_archive(make_depth_chain(tmp_path / "deep.zip", depth=6), tmp_path / "work", SMALL)
    rejected = [v for v in report.verdicts if v.verdict.startswith("rejected")]
    assert any("depth" in v.verdict for v in rejected), report.verdicts
    innermost = [p for p in (tmp_path / "work").rglob("innermost.txt")]
    assert innermost == [], "nothing beyond the depth cap may be extracted"


def test_nested_archives_within_the_cap_extract(tmp_path: Path) -> None:
    report = extract_archive(make_depth_chain(tmp_path / "ok.zip", depth=2), tmp_path / "work", SMALL)
    assert not report.truncated
    innermost = list((tmp_path / "work").rglob("innermost.txt"))
    assert len(innermost) == 1


def test_tar_is_supported(tmp_path: Path) -> None:

    tar_path = tmp_path / "clean.tar"
    with tarfile.open(tar_path, "w") as tf:
        data = b"tar entry\n"
        info = tarfile.TarInfo("docs/entry.txt")
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    report = extract_tar(tar_path, tmp_path / "work", SMALL)
    assert not report.truncated
    assert (tmp_path / "work/docs/entry.txt").read_bytes() == b"tar entry\n"


def test_tar_symlink_member_is_rejected(tmp_path: Path) -> None:

    tar_path = tmp_path / "links.tar"
    with tarfile.open(tar_path, "w") as tf:
        link = tarfile.TarInfo("link_to_etc")
        link.type = tarfile.SYMTYPE
        link.linkname = "/etc/passwd"
        tf.addfile(link)
        data = b"ok\n"
        info = tarfile.TarInfo("ok.txt")
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    report = extract_tar(tar_path, tmp_path / "work", SMALL)
    assert any("symlink" in v.verdict for v in report.verdicts if v.verdict.startswith("rejected"))
    assert not (tmp_path / "work/link_to_etc").exists() or (tmp_path / "work/link_to_etc").is_symlink() is False


def test_time_cap_stops_long_extractions(tmp_path: Path) -> None:
    tiny = ExtractionLimits(depth=3, count=100, size_bytes=4096, ratio=100.0, time_seconds=0)
    report = extract_archive(make_clean_zip(tmp_path / "clean.zip"), tmp_path / "work", tiny)
    assert report.truncated


def test_non_archives_are_reported_not_extracted(tmp_path: Path) -> None:
    (tmp_path / "plain.txt").write_text("not an archive")
    report = extract_tree(tmp_path, tmp_path / "work", SMALL)
    assert not report.truncated
    assert not any(p.suffix == ".txt" and p.parent != tmp_path for p in (tmp_path / "work").rglob("*") if p.is_file())


def test_extraction_never_writes_outside_its_root(tmp_path: Path) -> None:
    """Whatever the archive says, the tree stays inside the root — a global invariant."""
    root = tmp_path / "work"
    archive = make_traversal_zip(tmp_path / "evil.zip")
    extract_archive(archive, root, SMALL)
    escaped = [p for p in tmp_path.rglob("*") if p.is_file() and root not in p.parents and p != archive]
    assert escaped == [], f"files escaped the extraction root: {escaped}"
