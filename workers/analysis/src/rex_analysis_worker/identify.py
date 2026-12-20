"""Content identification by magic bytes (issue #51, hard rule 4).

A file is what its bytes say it is — never what its name, extension or declared
content-type claims. This module is the identification table and its verdict function:

- pure Python, standard library only, no subprocess, no network, no shell;
- one bounded read (the first 64 KiB is enough for every magic in the table);
- an explicit, versioned table (``TABLE_VERSION``) whose every constant cites the
  format's own published specification, so verdicts are reproducible;
- the verdict carries the canonical extensions of the identified format and whether the
  file's own extension matches — visible, but never authoritative.

It runs inside the sandbox (issue #54): the analysis image ships it, and the only
execution path is a ``WorkerRuntime`` job with the artifact mounted read-only.
"""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass
from pathlib import Path

HEADER_BYTES = 64 * 1024  # every magic below lives in the first 64 KiB
TABLE_VERSION = "1"


@dataclass(frozen=True)
class IdentifyResult:
    """The verdict for one file: format by bytes, plus the extension check."""

    format: str
    mime: str
    extensions: tuple[str, ...]
    extension_matches: bool
    confidence: str  # "magic" (table hit) or "heuristic" (decode/fallback)


@dataclass(frozen=True)
class _Rule:
    magic: bytes
    offset: int
    fmt: str
    mime: str
    extensions: tuple[str, ...]


# The table, most specific first (sorted by magic length at use time). Sources are the
# formats' own published specifications, not third-party lists.
RULES: tuple[_Rule, ...] = (
    _Rule(b"\x89PNG\r\n\x1a\n", 0, "png", "image/png", (".png",)),  # PNG (RFC 2083, section I)
    _Rule(b"SQLite format 3\x00", 0, "sqlite", "application/vnd.sqlite3", (".sqlite", ".db")),  # SQLite file format
    _Rule(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", 0, "ole2", "application/x-ole-storage", (".doc", ".xls", ".msi")),
    _Rule(b"\xfd7zXZ\x00", 0, "xz", "application/x-xz", (".xz",)),  # xz utils file-format spec 1.0.1
    _Rule(b"7z\xbc\xaf\x27\x1c", 0, "7z", "application/x-7z-compressed", (".7z",)),
    _Rule(b"Rar!\x1a\x07", 0, "rar", "application/vnd.rar", (".rar",)),
    _Rule(b"%PDF-", 0, "pdf", "application/pdf", (".pdf",)),  # PDF 32000-1:2008, 7.5.1
    _Rule(b"\xff\xd8\xff", 0, "jpeg", "image/jpeg", (".jpg", ".jpeg")),  # JPEG/JFIF SOI marker
    _Rule(b"GIF87a", 0, "gif", "image/gif", (".gif",)),  # GIF89a (published GIF spec)
    _Rule(b"GIF89a", 0, "gif", "image/gif", (".gif",)),
    _Rule(b"ustar", 257, "tar", "application/x-tar", (".tar",)),  # POSIX tar: "ustar" at offset 257
    _Rule(b"\x28\xb5\x2f\xfd", 0, "zstd", "application/zstd", (".zst",)),
    _Rule(b"BZh", 0, "bzip2", "application/x-bzip2", (".bz2",)),
    _Rule(b"\x00asm", 0, "wasm", "application/wasm", (".wasm",)),  # WebAssembly binary format
    _Rule(b"dex\n", 0, "dex", "application/vnd.android.dex", (".dex",)),  # Android DEX file format
    _Rule(b"\x0a\x0d\x0d\x0a", 0, "pcapng", "application/x-pcapng", (".pcapng",)),  # pcapng spec (SHB block)
    _Rule(b"PK\x03\x04", 0, "zip", "application/zip", (".zip", ".jar", ".apk", ".docx", ".xlsx")),  # APPNOTE 4.3.7
    _Rule(b"PK\x05\x06", 0, "zip", "application/zip", (".zip",)),  # empty archive EOCD
    _Rule(b"\x1f\x8b", 0, "gzip", "application/gzip", (".gz",)),  # RFC 1952, section 2.3.1
    _Rule(b"\x7fELF", 0, "elf", "application/x-executable", (".elf", ".so", ".o")),
    _Rule(b"MZ", 0, "pe", "application/x-dosexec", (".exe", ".dll", ".sys")),  # DOS/PE header
    _Rule(b"\xa1\xb2\xc3\xd4", 0, "pcap", "application/vnd.tcpdump.pcap", (".pcap",)),
    _Rule(b"\xd4\xc3\xb2\xa1", 0, "pcap", "application/vnd.tcpdump.pcap", (".pcap",)),
    _Rule(b"\xa1\xb2\x3c\x4d", 0, "pcap", "application/vnd.tcpdump.pcap", (".pcap",)),
    _Rule(b"\x4d\x3c\xb2\xa1", 0, "pcap", "application/vnd.tcpdump.pcap", (".pcap",)),
    _Rule(b"\xce\xfa\xed\xfe", 0, "macho", "application/x-mach-binary", (".dylib", "")),
    _Rule(b"\xcf\xfa\xed\xfe", 0, "macho", "application/x-mach-binary", (".dylib", "")),
    _Rule(b"\xfe\xed\xfa\xce", 0, "macho", "application/x-mach-binary", (".dylib", "")),
    _Rule(b"\xfe\xed\xfa\xcf", 0, "macho", "application/x-mach-binary", (".dylib", "")),
    # 0xCAFEBABE is both the Java class magic and the fat Mach-O magic; the second
    # big-endian word disambiguates them (nfat_arch for fat binaries, class version
    # for Java). The test suite pins this behaviour.
)

FAT_MACHO_MAGIC = b"\xca\xfe\xba\xbe"


def _matches_at(data: bytes, offset: int, magic: bytes) -> bool:
    end = offset + len(magic)
    return len(data) >= end and data[offset:end] == magic


def identify_bytes(data: bytes, *, name: str | None = None) -> IdentifyResult:
    """Identify content by its bytes. ``name`` only feeds the extension-mismatch flag."""
    # Most specific magic first: a longer match wins (PNG's 8 bytes before MZ's 2).
    rules = sorted(RULES, key=lambda r: len(r.magic), reverse=True)
    for rule in rules:
        if _matches_at(data, rule.offset, rule.magic):
            return _verdict(rule.fmt, rule.mime, rule.extensions, "magic", name)
    if _matches_at(data, 0, FAT_MACHO_MAGIC) and len(data) >= 8:
        word = int.from_bytes(data[4:8], "big")
        if 1 <= word <= 20:  # nfat_arch: a fat binary holds a small count
            return _verdict("macho", "application/x-mach-binary", (".dylib", ""), "magic", name)
        return _verdict("java-class", "application/java-vm", (".class",), "magic", name)
    if not data:
        return _verdict("empty", "application/x-empty", (), "heuristic", name)
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return _verdict("data", "application/octet-stream", (), "heuristic", name)
    return _verdict("text", "text/plain", (".txt",), "heuristic", name)


def _verdict(fmt: str, mime: str, extensions: tuple[str, ...], confidence: str, name: str | None) -> IdentifyResult:
    if name is not None:
        suffix = Path(name).suffix.lower()
        matches = suffix in extensions or (suffix == "" and "" in extensions)
    else:
        matches = False
    return IdentifyResult(
        format=fmt,
        mime=mime,
        extensions=tuple(e for e in extensions if e),
        extension_matches=matches,
        confidence=confidence,
    )


def identify_file(path: Path) -> IdentifyResult:
    """Identify one file on disk: bounded header read, then :func:`identify_bytes`."""
    with path.open("rb") as fh:
        data = fh.read(HEADER_BYTES)
    return identify_bytes(data, name=path.name)


def identify_tree(input_dir: Path, output_dir: Path) -> int:
    """Identify every regular file under ``input_dir``; write the result contract."""
    findings = []
    for path in sorted(input_dir.rglob("*")) if input_dir.is_dir() else []:
        if not path.is_file():
            continue
        result = identify_file(path)
        findings.append(
            {
                "kind": "identify",
                "path": path.relative_to(input_dir).as_posix(),
                "format": result.format,
                "mime": result.mime,
                "extensions": list(result.extensions),
                "extension_matches": result.extension_matches,
                "confidence": result.confidence,
            }
        )
    output_dir.mkdir(parents=True, exist_ok=True)
    payload = {
        "tool": {"name": "rex-identify", "version": TABLE_VERSION},
        "findings": findings,
        "exit_code": 0,
        "timed_out": False,
    }
    (output_dir / "result.json").write_text(json.dumps(payload), encoding="utf-8")
    print(f"identified {len(findings)} file(s)")  # the runtime hashes this as the raw output
    return 0


def main(argv: list[str] | None = None) -> int:
    """The ``rex-identify`` entrypoint: ``rex-identify <input-dir> [--output <dir>]``."""
    args = list(sys.argv[1:] if argv is None else argv)
    if not args:
        print("usage: rex-identify <input-dir> [--output <dir>]", file=sys.stderr)
        return 2
    input_dir = Path(args[0])
    output_dir = Path("/rex/output")
    if "--output" in args:
        i = args.index("--output")
        if i + 1 < len(args):
            output_dir = Path(args[i + 1])
    return identify_tree(input_dir, output_dir)


if __name__ == "__main__":
    raise SystemExit(main())
