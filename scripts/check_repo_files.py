#!/usr/bin/env python3
"""Repository file guard for REX (issue #135, hard rules 9 and 14). Standard library only.

Reads what git tracks (the index, so it also works in the pre-commit hook) and fails on files that must
never be committed. Dozens of autonomous agents will open pull requests; this stops the likeliest and most
costly mistakes by process, not by good intentions.

  FILE-KEY        a private key or certificate: by name (*.pem *.key *.p12 *.pfx *.crt *.cer *.der *.jks
                  *.keystore, id_rsa-style names) or by content (a PEM private-key or certificate header,
                  anywhere in the file)
  FILE-BINARY     a binary, by magic bytes and not by name: executables (ELF, Mach-O, PE, class/fat),
                  archives (zip, gzip, bzip2, xz, 7z, rar, zstd, tar, ar), disk images (ISO, qcow2, VHD,
                  VMDK, SquashFS), PDF, OLE (old Office), SQLite, WebAssembly
  FILE-SIZE       a file over 512 KB (only the root uv.lock and pnpm-lock.yaml are exempt)
  FILE-SYMLINK    a symbolic link
  FILE-EXEC       an executable bit outside scripts/ and .claude/hooks/
  FILE-ALLOWLIST  a bad or stale line in .github/repo-files-allowlist.txt
  FILE-GIT        this is not a git repository, or git failed

The only way past a finding is a line in `.github/repo-files-allowlist.txt`:
`FILE-CODE exact/path -- reason`. One code, one exact path (no globs, no directories), a reason, and the
line must still be needed: a stale line fails too, so the list cannot grow unnoticed. That file is itself
scanned and, once the agent-configuration guard is in, needs the owner's approval to change.

Findings never echo file content. Untracked files are not checked here (the secret scan covers them).
Output: '<path>: <CODE> <detail>' per finding; exit 1 if any, 2 if git failed, else 0.
Run: python3 scripts/check_repo_files.py [--root DIR]
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

ALLOWLIST = ".github/repo-files-allowlist.txt"
SIZE_LIMIT = 512 * 1024
SIZE_EXEMPT = {"uv.lock", "pnpm-lock.yaml"}
EXEC_ALLOWED_UNDER = ("scripts/", ".claude/hooks/")
KEY_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".crt", ".cer", ".der", ".jks", ".keystore")
KEY_NAMES = ("id_rsa", "id_dsa", "id_ecdsa", "id_ed25519")
ALLOWABLE = ("FILE-KEY", "FILE-BINARY", "FILE-SIZE", "FILE-SYMLINK", "FILE-EXEC")
SYMLINK_MODE = "120000"
EXEC_MODE = "100755"
GITLINK_MODE = "160000"

# The marker text is assembled from pieces so that this file never contains a header on one line.
_DASHES = b"-----"
KEY_MARKER = re.compile(_DASHES + b"BEGIN " + rb"(?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?" + _DASHES)
CERT_MARKER = re.compile(_DASHES + b"BEGIN " + b"CERTIFICATE" + _DASHES)
ALLOW_LINE = re.compile(r"^(FILE-[A-Z]+)\s+(\S+)\s+--\s+(\S.*)$")


@dataclass(frozen=True)
class Entry:
    mode: str
    sha: str
    path: str


class GitError(Exception):
    pass


def git(root: Path, *args: str, stdin: bytes | None = None) -> bytes:
    try:
        done = subprocess.run(
            ["git", "-C", str(root), *args], input=stdin, capture_output=True, check=False, timeout=120
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise GitError(f"cannot run git: {exc}") from exc
    if done.returncode != 0:
        raise GitError(done.stderr.decode("utf-8", "replace").strip() or f"git {args[0]} failed")
    return done.stdout


def tracked(root: Path) -> list[Entry]:
    entries = []
    for record in git(root, "ls-files", "-s", "-z").split(b"\0"):
        if not record:
            continue
        meta, _, path = record.partition(b"\t")
        mode, sha, stage = meta.decode().split()
        if stage == "0":
            entries.append(Entry(mode, sha, path.decode("utf-8", "surrogateescape")))
    return entries


def sizes(root: Path, shas: list[str]) -> dict[str, int]:
    """Blob sizes by object id, without reading any content."""
    out = git(root, "cat-file", "--batch-check", stdin=("\n".join(shas) + "\n").encode()) if shas else b""
    found = {}
    for line in out.decode().splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[1] == "blob":
            found[parts[0]] = int(parts[2])
    return found


def contents(root: Path, shas: list[str]) -> dict[str, bytes]:
    """Blob content by object id, for the (small) blobs asked for."""
    if not shas:
        return {}
    out = git(root, "cat-file", "--batch", stdin=("\n".join(shas) + "\n").encode())
    found: dict[str, bytes] = {}
    position = 0
    while position < len(out):
        end = out.index(b"\n", position)
        header = out[position:end].split()
        if len(header) != 3 or header[1] != b"blob":
            position = end + 1
            continue
        size = int(header[2])
        found[header[0].decode()] = out[end + 1 : end + 1 + size]
        position = end + 1 + size + 1
    return found


# --- what a file looks like ---------------------------------------------------------

MAGIC_PREFIXES = (
    (b"\x7fELF", "ELF executable"),
    (b"\xfe\xed\xfa\xce", "Mach-O executable"),
    (b"\xfe\xed\xfa\xcf", "Mach-O executable"),
    (b"\xce\xfa\xed\xfe", "Mach-O executable"),
    (b"\xcf\xfa\xed\xfe", "Mach-O executable"),
    (b"\xca\xfe\xba\xbe", "universal binary or Java class"),
    (b"\xca\xfe\xba\xbf", "universal binary"),
    (b"PK\x03\x04", "zip archive"),
    (b"PK\x05\x06", "zip archive"),
    (b"\x1f\x8b\x08", "gzip archive"),
    (b"\xfd7zXZ\x00", "xz archive"),
    (b"7z\xbc\xaf\x27\x1c", "7z archive"),
    (b"Rar!\x1a\x07", "rar archive"),
    (b"\x28\xb5\x2f\xfd", "zstd archive"),
    (b"!<arch>\n", "ar archive"),
    (b"%PDF-", "PDF"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "OLE document"),
    (b"SQLite format 3\x00", "SQLite database"),
    (b"\x00asm", "WebAssembly module"),
    (b"QFI\xfb", "qcow2 disk image"),
    (b"hsqs", "SquashFS image"),
    (b"conectix", "VHD disk image"),
    (b"KDMV", "VMDK disk image"),
)


def binary_kind(data: bytes) -> str | None:
    """What kind of binary these bytes are, judged by magic bytes only, or None."""
    for prefix, kind in MAGIC_PREFIXES:
        if data.startswith(prefix):
            return kind
    if (
        data.startswith(b"BZh")
        and data[3:4] in (b"1", b"2", b"3", b"4", b"5", b"6", b"7", b"8", b"9")
        and data[4:10] == b"1AY&SY"
    ):
        return "bzip2 archive"
    if data.startswith(b"MZ") and len(data) >= 0x40:
        offset = int.from_bytes(data[0x3C:0x40], "little")
        if data[offset : offset + 4] == b"PE\0\0":
            return "Windows executable"
    if data[257:262] == b"ustar":
        return "tar archive"
    if data[0x8001:0x8006] == b"CD001":
        return "ISO disk image"
    return None


def key_by_name(path: str) -> bool:
    name = path.rsplit("/", 1)[-1].lower()
    return name.endswith(KEY_SUFFIXES) or name in KEY_NAMES


def show(path: str) -> str:
    """A path safe to print: control characters (a newline could forge a line of output) are escaped."""
    return "".join(ch if ch.isprintable() else repr(ch)[1:-1] for ch in path)


# --- the checks ---------------------------------------------------------------------


def raw_findings(root: Path, entries: list[Entry]) -> dict[tuple[str, str], str]:
    """(path, code) -> detail, before the allowlist is applied."""
    blobs = [e for e in entries if e.mode != GITLINK_MODE]
    size_of = sizes(root, sorted({e.sha for e in blobs}))
    small = sorted({e.sha for e in blobs if e.mode != SYMLINK_MODE and size_of.get(e.sha, 0) <= SIZE_LIMIT})
    content_of = contents(root, small)
    found: dict[tuple[str, str], str] = {}
    for entry in entries:
        path = entry.path
        if key_by_name(path):
            found[(path, "FILE-KEY")] = "private key or certificate by file name"
        if entry.mode == SYMLINK_MODE:
            found[(path, "FILE-SYMLINK")] = "symbolic links are not allowed"
        elif entry.mode == EXEC_MODE and not path.startswith(EXEC_ALLOWED_UNDER):
            found[(path, "FILE-EXEC")] = "executable bit outside scripts/ and .claude/hooks/"
        size = size_of.get(entry.sha)
        if size is not None and size > SIZE_LIMIT and path not in SIZE_EXEMPT:
            found[(path, "FILE-SIZE")] = f"{size} bytes is over the {SIZE_LIMIT} byte limit"
        data = content_of.get(entry.sha)
        if data is None:
            continue
        kind = binary_kind(data)
        if kind:
            found[(path, "FILE-BINARY")] = f"{kind} (by magic bytes)"
        if KEY_MARKER.search(data):
            found[(path, "FILE-KEY")] = "contains a private-key header"
        elif CERT_MARKER.search(data):
            found[(path, "FILE-KEY")] = "contains a certificate header"
    return found


def parse_allowlist(text: str) -> tuple[dict[tuple[str, str], str], list[str]]:
    """The allowed (path, code) pairs with their reasons, and the problems with the file."""
    allowed: dict[tuple[str, str], str] = {}
    problems: list[str] = []
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = ALLOW_LINE.match(line)
        if not match:
            problems.append(f"line {number} is not `FILE-CODE exact/path -- reason`")
            continue
        code, path, reason = match.groups()
        if code not in ALLOWABLE:
            problems.append(f"line {number}: {code} cannot be allowlisted (one of {', '.join(ALLOWABLE)})")
        elif path.startswith("/") or path.endswith("/") or ".." in path.split("/") or re.search(r"[*?\[\]]", path):
            problems.append(
                f"line {number}: `{show(path)}` must be one exact repository path (no glob, directory, `..` or absolute path)"
            )
        else:
            allowed[(path, code)] = reason
    return allowed, problems


def check(root: Path) -> tuple[list[str], int]:
    entries = tracked(root)
    found = raw_findings(root, entries)
    allowed: dict[tuple[str, str], str] = {}
    lines: list[str] = []
    listing = next((e for e in entries if e.path == ALLOWLIST), None)
    if listing is not None:
        text = contents(root, [listing.sha]).get(listing.sha, b"").decode("utf-8", "replace")
        allowed, problems = parse_allowlist(text)
        lines += [f"{ALLOWLIST}: FILE-ALLOWLIST {problem}" for problem in problems]
    for (path, code), detail in sorted(found.items()):
        if (path, code) not in allowed:
            lines.append(f"{show(path)}: {code} {detail}")
    for path, code in sorted(allowed):
        if (path, code) not in found:
            lines.append(
                f"{ALLOWLIST}: FILE-ALLOWLIST stale entry: `{code} {show(path)}` is no longer needed; remove it"
            )
    return lines, len(entries)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="REX repository file guard")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    root = parser.parse_args(argv).root.resolve()
    try:
        lines, count = check(root)
    except GitError as exc:
        print(f"{root}: FILE-GIT {exc}")
        return 2
    if lines:
        print("\n".join(lines))
        return 1
    print(f"repo files OK: {count} tracked files checked")
    return 0


if __name__ == "__main__":
    sys.exit(main())
