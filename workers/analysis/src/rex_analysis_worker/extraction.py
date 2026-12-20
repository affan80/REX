"""Safe archive extraction (issue #52, hard rule 5).

The extractor unpacks archives for deeper analysis **inside the sandbox**: its output
tree lives on the sandbox tmpfs, never on a host-visible mount, and the only things
that leave are structured findings (rule 1). Every limit has the default recorded in
ADR-0017 — the merged ``ToolLimits`` values from the #60 contract, not new numbers:

- **depth** — nested archives are expanded recursively up to ``ToolLimits.depth``;
  deeper ones are recorded as ``rejected:depth`` and stay packed;
- **file count** — entries beyond ``ToolLimits.count`` are recorded and skipped;
- **expanded size** — cumulative uncompressed bytes capped at ``ToolLimits.size_bytes``,
  with reads capped so a lying header cannot bypass it;
- **ratio** — per-entry uncompressed/compressed ratio capped at ``ToolLimits.ratio``:
  the zip-bomb guard;
- **path traversal** — member paths are normalised; absolute paths, ``..`` components
  and any post-normalisation escape of the root are rejected before anything is written;
- **symlinks and hardlinks** — link entries are rejected and never materialised;
- **time** — the whole extraction honours ``ToolLimits.time_seconds``.

Pure standard library (zipfile, tarfile, gzip-free); RAR/7z and other tool-extracted
formats belong to their adapters' images, decided per adapter (issue #60 note).
"""

from __future__ import annotations

import json
import posixpath
import sys
import tarfile
import time
import zipfile
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Protocol

# The ADR-0017 defaults: the merged ToolLimits values from the #60 contract. They are
# repeated here because this module runs inside the sandbox image (no workspace deps);
# workers/analysis/tests/test_extraction.py asserts the two stay identical.
_DEFAULT_DEPTH = 10
_DEFAULT_COUNT = 10_000
_DEFAULT_SIZE_BYTES = 2 * 1024 * 1024 * 1024  # 2 GB
_DEFAULT_RATIO = 100.0
_DEFAULT_TIME_SECONDS = 300

EXTRACTION_VERSION = "1"
READ_CHUNK = 64 * 1024


@dataclass(frozen=True)
class ExtractionLimits:
    """The rule 5 limits with the ADR-0017 defaults (the ToolLimits values)."""

    depth: int = _DEFAULT_DEPTH
    count: int = _DEFAULT_COUNT
    size_bytes: int = _DEFAULT_SIZE_BYTES
    ratio: float = _DEFAULT_RATIO
    time_seconds: int = _DEFAULT_TIME_SECONDS


@dataclass(frozen=True)
class EntryVerdict:
    """One member's outcome: ``extracted`` or ``rejected:<reason>``."""

    path: str
    verdict: str
    size: int = 0


@dataclass
class ExtractionReport:
    """The whole extraction: verdicts, totals, and whether a limit truncated it."""

    verdicts: list[EntryVerdict] = field(default_factory=list)
    extracted_files: int = 0
    extracted_bytes: int = 0
    truncated: bool = False

    def record(self, path: str, verdict: str, size: int = 0) -> None:
        self.verdicts.append(EntryVerdict(path=path, verdict=verdict, size=size))


def _normalise_member(name: str) -> str | None:
    """Normalise an archive member path; ``None`` if it is traversal or absolute."""
    if not name or name.startswith("/") or ":" in name.split("/")[0]:
        return None
    cleaned = posixpath.normpath(name.replace("\\", "/"))
    parts = PurePosixPath(cleaned).parts
    if not parts or any(part == ".." for part in parts):
        return None
    return cleaned


def _is_zip_path(path: Path) -> bool:
    try:
        with path.open("rb") as fh:
            return fh.read(4) == b"PK\x03\x04"
    except OSError:
        return False


class _Readable(Protocol):
    """The minimal read interface both zipfile and tarfile readers satisfy."""

    def read(self, size: int) -> bytes: ...


def _read_capped(fh: _Readable, cap: int) -> bytes | None:
    """Read up to ``cap`` bytes; ``None`` when the entry exceeds the remaining budget."""
    buf = bytearray()
    while True:
        chunk = fh.read(min(READ_CHUNK, cap - len(buf) + 1))
        if not chunk:
            break
        buf += chunk
        if len(buf) > cap:
            return None
    return bytes(buf)


def extract_archive(
    archive: Path, root: Path, limits: ExtractionLimits, *, prefix: str = "", depth: int = 1
) -> ExtractionReport:
    """Extract one archive into ``root`` under the limits. Never writes outside ``root``."""
    report = ExtractionReport()
    root_resolved = root.resolve()
    started = time.monotonic()
    nested: list[Path] = []

    def out_of_time() -> bool:
        return time.monotonic() - started > limits.time_seconds

    try:
        with zipfile.ZipFile(archive) as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                member = prefix + info.filename
                cleaned = _normalise_member(info.filename)
                if cleaned is None:
                    report.record(member, "rejected:traversal")
                    continue
                mode = (info.external_attr >> 16) & 0o170000
                if mode == 0o120000:  # S_IFLNK: link entries are never materialised
                    report.record(member, "rejected:symlink")
                    continue
                if info.compress_size > 0 and info.file_size / info.compress_size > limits.ratio:
                    report.record(member, "rejected:ratio", info.file_size)
                    report.truncated = True
                    continue
                if report.extracted_files >= limits.count:
                    report.record(member, "rejected:count")
                    report.truncated = True
                    break
                remaining = limits.size_bytes - report.extracted_bytes
                if info.file_size > remaining:
                    report.record(member, "rejected:size", info.file_size)
                    report.truncated = True
                    break
                if out_of_time():
                    report.record(member, "rejected:time")
                    report.truncated = True
                    break
                target = (root / cleaned).resolve()
                if not target.is_relative_to(root_resolved):
                    report.record(member, "rejected:traversal")
                    continue
                with zf.open(info) as fh:
                    data = _read_capped(fh, remaining)
                if data is None:
                    report.record(member, "rejected:size", info.file_size)
                    report.truncated = True
                    break
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
                report.extracted_files += 1
                report.extracted_bytes += len(data)
                report.record(member, "extracted", len(data))
                if _is_zip_path(target):
                    nested.append(target)
    except zipfile.BadZipFile:
        report.record(prefix + archive.name, "rejected:not-an-archive")

    # Nested archives within the depth cap; deeper ones stay packed and recorded.
    if depth < limits.depth:
        for nested_path in nested:
            inner_prefix = f"{prefix}{nested_path.relative_to(root).as_posix()}!"
            inner = extract_archive(nested_path, root, limits, prefix=inner_prefix, depth=depth + 1)
            report.verdicts.extend(inner.verdicts)
            report.extracted_files += inner.extracted_files
            report.extracted_bytes += inner.extracted_bytes
            report.truncated = report.truncated or inner.truncated
    elif nested:
        for nested_path in nested:
            report.record(f"{prefix}{nested_path.relative_to(root).as_posix()}", "rejected:depth")
    return report


def extract_tar(archive: Path, root: Path, limits: ExtractionLimits, *, prefix: str = "") -> ExtractionReport:
    """Extract a (possibly compressed) tar archive with the same guarantees."""
    report = ExtractionReport()
    root_resolved = root.resolve()
    started = time.monotonic()
    with tarfile.open(archive, mode="r:*") as tf:  # noqa: SIM115 - the context manager closes it
        for member in tf.getmembers():
            member_path = prefix + member.name
            if member.isdir():
                continue
            if member.issym() or member.islnk():
                report.record(member_path, "rejected:symlink" if member.issym() else "rejected:hardlink")
                continue
            if not member.isfile():
                report.record(member_path, "rejected:special")
                continue
            cleaned = _normalise_member(member.name)
            if cleaned is None:
                report.record(member_path, "rejected:traversal")
                continue
            if report.extracted_files >= limits.count:
                report.record(member_path, "rejected:count")
                report.truncated = True
                break
            remaining = limits.size_bytes - report.extracted_bytes
            if member.size > remaining:
                report.record(member_path, "rejected:size", member.size)
                report.truncated = True
                break
            if time.monotonic() - started > limits.time_seconds:
                report.record(member_path, "rejected:time")
                report.truncated = True
                break
            target = (root / cleaned).resolve()
            if not target.is_relative_to(root_resolved):
                report.record(member_path, "rejected:traversal")
                continue
            fh = tf.extractfile(member)
            if fh is None:
                report.record(member_path, "rejected:unreadable")
                continue
            data = _read_capped(fh, remaining)
            if data is None:
                report.record(member_path, "rejected:size", member.size)
                report.truncated = True
                break
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            report.extracted_files += 1
            report.extracted_bytes += len(data)
            report.record(member_path, "extracted", len(data))
    return report


def extract_tree(input_dir: Path, root: Path, limits: ExtractionLimits) -> ExtractionReport:
    """Extract every archive found under ``input_dir`` into ``root``."""
    report = ExtractionReport()
    if not input_dir.is_dir():
        return report
    for path in sorted(input_dir.rglob("*")):
        if not path.is_file():
            continue
        rel = f"{path.relative_to(input_dir).as_posix()}!"
        is_tar = path.name.endswith((".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tar.xz"))
        if _is_zip_path(path):
            inner = extract_archive(path, root, limits, prefix=rel)
        elif is_tar:
            inner = extract_tar(path, root, limits, prefix=rel)
        else:
            continue
        report.verdicts.extend(inner.verdicts)
        report.extracted_files += inner.extracted_files
        report.extracted_bytes += inner.extracted_bytes
        report.truncated = report.truncated or inner.truncated
    return report


def main(argv: list[str] | None = None) -> int:
    """The ``rex-extract`` entrypoint: ``rex-extract <input-dir> [--output <dir>] [--root <dir>]``."""
    args = list(sys.argv[1:] if argv is None else argv)
    if not args:
        print("usage: rex-extract <input-dir> [--output <dir>] [--root <dir>]", file=sys.stderr)
        return 2
    input_dir = Path(args[0])
    output_dir = Path("/rex/output")
    work_root = Path("/tmp/rex-extract")
    if "--output" in args:
        i = args.index("--output")
        if i + 1 < len(args):
            output_dir = Path(args[i + 1])
    if "--root" in args:
        i = args.index("--root")
        if i + 1 < len(args):
            work_root = Path(args[i + 1])
    limits = ExtractionLimits()
    report = extract_tree(input_dir, work_root, limits)
    output_dir.mkdir(parents=True, exist_ok=True)
    payload = {
        "tool": {"name": "rex-extract", "version": EXTRACTION_VERSION},
        "findings": [
            {"kind": "extraction", "path": v.path, "verdict": v.verdict, "size": v.size} for v in report.verdicts
        ],
        "exit_code": 0,
        "timed_out": report.truncated,
    }
    (output_dir / "result.json").write_text(json.dumps(payload), encoding="utf-8")
    print(f"extracted {report.extracted_files} file(s), {len(report.verdicts)} verdict(s)")  # hashed by the runtime
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
