"""The repository file guard keeps keys, binaries and odd files out of git (issue #135, hard rules 9 and 14).

`scripts/check_repo_files.py` reads what git tracks (the index) and fails on a private key or certificate, a
binary, an oversized file, a symlink, and an executable bit outside `scripts/` and `.claude/hooks/`. Every case
is built here, at run time, in a temporary git repository: no real key or binary is committed.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "check_repo_files.py"
ALLOWLIST = ".github/repo-files-allowlist.txt"
LIMIT = 512 * 1024

# Marker text is assembled here so this file never contains a real header on one line.
BEGIN = "-----" + "BEGIN "
END = "-----" + "END "
SECRET_BODY = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC-do-not-print-this-body"


def pem(kind: str) -> str:
    return f"{BEGIN}{kind}-----\n{SECRET_BODY}\n{END}{kind}-----\n"


def git(root: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)


def make_repo(
    tmp_path: Path, files: dict[str, bytes | str], *, executable=(), symlinks=None, stage=True, name="repo"
) -> Path:
    root = tmp_path / name
    root.mkdir()
    git(root, "init", "-q")
    git(root, "config", "user.email", "t@example.com")
    git(root, "config", "user.name", "t")
    for name, content in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content.encode() if isinstance(content, str) else content)
        if name in executable:
            path.chmod(0o755)
    for name, target in (symlinks or {}).items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        os.symlink(target, root / name)
    if stage:
        git(root, "add", "-A")
    return root


def run(root: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(SCRIPT), "--root", str(root)], capture_output=True, text=True, check=False, timeout=120
    )


def codes(result: subprocess.CompletedProcess) -> set[str]:
    return set(re.findall(r"\b(FILE-[A-Z]+)\b", result.stdout))


def flagged(tmp_path: Path, files: dict, expected: str, **kwargs) -> subprocess.CompletedProcess:
    result = run(make_repo(tmp_path, {"README.md": "# ok\n", **files}, **kwargs))
    assert result.returncode == 1, result.stdout + result.stderr
    assert expected in codes(result), result.stdout
    return result


# --- a clean repository -----------------------------------------------------------


def test_a_clean_repository_passes(tmp_path: Path) -> None:
    root = make_repo(
        tmp_path,
        {
            "README.md": "# ok\n",
            "src/app.py": "print('hi')\n",
            "scripts/tool.py": "#!/usr/bin/env python3\n",
            ".claude/hooks/guard.py": "#!/usr/bin/env python3\n",
            "uv.lock": b"x" * (LIMIT + 10),
            "pnpm-lock.yaml": b"y" * (LIMIT + 10),
            "docs/notes.txt": "MZ is the start of a DOS header, but this is a note.\n",
            "docs/header.txt": "PK is a zip prefix, BZh is bzip2, %PDF- is a pdf; none of these is at the start.\n",
        },
        executable={"scripts/tool.py", ".claude/hooks/guard.py"},
    )
    result = run(root)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "repo files OK" in result.stdout


def test_the_real_repository_passes() -> None:
    result = run(REPO)
    assert result.returncode == 0, result.stdout + result.stderr


def test_a_directory_that_is_not_a_git_repository_is_reported(tmp_path: Path) -> None:
    result = run(tmp_path)
    assert result.returncode == 2 and "FILE-GIT" in result.stdout + result.stderr


# --- keys and certificates --------------------------------------------------------


@pytest.mark.parametrize(
    "name",
    [
        "server.pem",
        "deploy.key",
        "store.p12",
        "store.pfx",
        "ca.crt",
        "ca.cer",
        "ca.der",
        "app.jks",
        "app.keystore",
        "dir/SERVER.PEM",
        "id_rsa",
        "home/id_ed25519",
    ],
)
def test_a_key_or_certificate_by_name_is_refused(tmp_path: Path, name: str) -> None:
    flagged(tmp_path, {name: "harmless text\n"}, "FILE-KEY")


@pytest.mark.parametrize(
    "kind",
    [
        "PRIVATE KEY",
        "RSA PRIVATE KEY",
        "EC PRIVATE KEY",
        "OPENSSH PRIVATE KEY",
        "ENCRYPTED PRIVATE KEY",
        "DSA PRIVATE KEY",
    ],
)
def test_a_private_key_header_is_refused_whatever_the_file_is_called(tmp_path: Path, kind: str) -> None:
    flagged(tmp_path, {"notes/readme.txt": pem(kind)}, "FILE-KEY")


def test_a_pgp_private_key_block_and_a_certificate_marker_are_refused(tmp_path: Path) -> None:
    flagged(tmp_path, {"a.txt": f"{BEGIN}PGP PRIVATE KEY BLOCK-----\nabc\n"}, "FILE-KEY")
    flagged(tmp_path, {"b.txt": f"{BEGIN}CERTIFICATE-----\nabc\n"}, "FILE-KEY", name="second")


def test_a_key_pasted_inside_a_source_string_is_refused(tmp_path: Path) -> None:
    flagged(tmp_path, {"src/config.py": f'KEY = "{BEGIN}PRIVATE KEY-----\\nabc"\n'}, "FILE-KEY")


def test_a_public_key_is_not_a_private_key(tmp_path: Path) -> None:
    root = make_repo(tmp_path, {"docs/pub.txt": f"{BEGIN}PUBLIC KEY-----\nabc\n{END}PUBLIC KEY-----\n"})
    assert run(root).returncode == 0


def test_findings_never_echo_the_secret(tmp_path: Path) -> None:
    result = flagged(tmp_path, {"leak.txt": pem("PRIVATE KEY")}, "FILE-KEY")
    assert SECRET_BODY not in result.stdout + result.stderr
    assert "leak.txt" in result.stdout


# --- binaries, by magic bytes -----------------------------------------------------


def pe_bytes() -> bytes:
    data = bytearray(256)
    data[0:2] = b"MZ"
    data[0x3C:0x40] = (128).to_bytes(4, "little")
    data[128:132] = b"PE\0\0"
    return bytes(data)


def tar_bytes() -> bytes:
    data = bytearray(512)
    data[257:262] = b"ustar"
    return bytes(data)


def iso_bytes() -> bytes:
    data = bytearray(0x8006)
    data[0x8001:0x8006] = b"CD001"
    return bytes(data)


MAGIC = {
    "elf": b"\x7fELF" + b"\x02\x01\x01" + b"\0" * 20,
    "macho64": b"\xcf\xfa\xed\xfe" + b"\0" * 20,
    "macho32": b"\xce\xfa\xed\xfe" + b"\0" * 20,
    "macho-be": b"\xfe\xed\xfa\xcf" + b"\0" * 20,
    "fat-or-class": b"\xca\xfe\xba\xbe" + b"\0" * 20,
    "pe": pe_bytes(),
    "zip": b"PK\x03\x04" + b"\0" * 20,
    "empty-zip": b"PK\x05\x06" + b"\0" * 20,
    "gzip": b"\x1f\x8b\x08" + b"\0" * 20,
    "bzip2": b"BZh9" + b"1AY&SY" + b"\0" * 20,
    "xz": b"\xfd7zXZ\x00" + b"\0" * 20,
    "7z": b"7z\xbc\xaf\x27\x1c" + b"\0" * 20,
    "rar": b"Rar!\x1a\x07\x00" + b"\0" * 20,
    "zstd": b"\x28\xb5\x2f\xfd" + b"\0" * 20,
    "ar": b"!<arch>\n" + b"\0" * 20,
    "tar": tar_bytes(),
    "pdf": b"%PDF-1.7\n" + b"\0" * 20,
    "ole": b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 20,
    "sqlite": b"SQLite format 3\x00" + b"\0" * 20,
    "wasm": b"\x00asm\x01\x00\x00\x00" + b"\0" * 20,
    "qcow2": b"QFI\xfb" + b"\0" * 20,
    "squashfs": b"hsqs" + b"\0" * 20,
    "iso": iso_bytes(),
    "vhd": b"conectix" + b"\0" * 20,
    "vmdk": b"KDMV" + b"\0" * 20,
}


@pytest.mark.parametrize("kind", sorted(MAGIC))
def test_a_binary_is_refused_by_its_magic_bytes_not_its_name(tmp_path: Path, kind: str) -> None:
    flagged(tmp_path, {"docs/innocent.txt": MAGIC[kind]}, "FILE-BINARY")


# --- size, symlinks, executable bits ----------------------------------------------


def test_the_size_limit_is_512_kb(tmp_path: Path) -> None:
    assert run(make_repo(tmp_path, {"docs/exact.txt": "a" * LIMIT}, name="exact")).returncode == 0
    flagged(tmp_path, {"docs/big.txt": "a" * (LIMIT + 1)}, "FILE-SIZE", name="over")


def test_only_the_two_root_lockfiles_may_be_large(tmp_path: Path) -> None:
    flagged(tmp_path, {"packages/x/uv.lock": "a" * (LIMIT + 1)}, "FILE-SIZE")


def test_a_symlink_is_refused(tmp_path: Path) -> None:
    flagged(tmp_path, {"real.txt": "x"}, "FILE-SYMLINK", symlinks={"docs/link": "../real.txt"})


def test_a_symlink_that_points_outside_the_repository_is_refused(tmp_path: Path) -> None:
    flagged(tmp_path, {}, "FILE-SYMLINK", symlinks={"docs/etc": "/etc/passwd"})


@pytest.mark.parametrize(
    "name", ["docs/run.sh", "run.sh", "src/tool.py", "docs/scripts/x.sh", "tests/.claude/hooks/x.py"]
)
def test_an_executable_bit_outside_scripts_and_claude_hooks_is_refused(tmp_path: Path, name: str) -> None:
    flagged(tmp_path, {name: "#!/bin/sh\n"}, "FILE-EXEC", executable={name})


@pytest.mark.parametrize("name", ["scripts/run.sh", "scripts/deep/er/run.sh", ".claude/hooks/guard.py"])
def test_an_executable_bit_is_allowed_in_scripts_and_claude_hooks(tmp_path: Path, name: str) -> None:
    root = make_repo(tmp_path, {name: "#!/bin/sh\n"}, executable={name})
    assert run(root).returncode == 0


# --- what is checked --------------------------------------------------------------


def test_the_index_is_what_counts_not_the_working_tree(tmp_path: Path) -> None:
    root = make_repo(tmp_path, {"README.md": "# ok\n", "secret.txt": pem("PRIVATE KEY")})
    (root / "secret.txt").unlink()  # staged, then removed from disk only
    result = run(root)
    assert result.returncode == 1 and "FILE-KEY" in result.stdout


def test_a_file_that_is_not_tracked_is_not_this_guards_business(tmp_path: Path) -> None:
    root = make_repo(tmp_path, {"README.md": "# ok\n"})
    (root / "local.pem").write_text("x")  # untracked (and git-ignored in real use): the secret scan covers it
    assert run(root).returncode == 0


def test_file_names_with_spaces_and_newlines_are_handled(tmp_path: Path) -> None:
    flagged(tmp_path, {"my docs/a b.pem": "x", "odd\nname.key": "x"}, "FILE-KEY")


# --- the reviewed allowlist -------------------------------------------------------


def allowlist(*lines: str) -> str:
    return "# reviewed exceptions\n" + "\n".join(lines) + "\n"


def test_an_allowlisted_file_passes(tmp_path: Path) -> None:
    root = make_repo(
        tmp_path,
        {
            "tests/data/test.pem": "x",
            ALLOWLIST: allowlist("FILE-KEY tests/data/test.pem -- public test certificate, no private key"),
        },
    )
    assert run(root).returncode == 0


def test_an_allowlist_entry_is_for_one_code_and_one_exact_path(tmp_path: Path) -> None:
    files = {"a/test.pem": "x", "b/test.pem": "x", ALLOWLIST: allowlist("FILE-KEY a/test.pem -- reviewed")}
    result = run(make_repo(tmp_path, files))
    assert result.returncode == 1 and "b/test.pem" in result.stdout and "a/test.pem: FILE-KEY" not in result.stdout


def test_an_allowlisted_key_file_is_still_refused_for_other_problems(tmp_path: Path) -> None:
    files = {"tests/data/big.pem": "k" * (LIMIT + 1), ALLOWLIST: allowlist("FILE-KEY tests/data/big.pem -- reviewed")}
    result = run(make_repo(tmp_path, files))
    assert result.returncode == 1 and "FILE-SIZE" in result.stdout and "FILE-KEY" not in result.stdout


@pytest.mark.parametrize(
    "line",
    [
        "FILE-KEY tests/data/test.pem",  # no reason
        "FILE-KEY tests/data/test.pem --",  # empty reason
        "FILE-KEY tests/data/test.pem -- ",  # blank reason
        "FILE-NOPE tests/data/test.pem -- reason",  # unknown code
        "FILE-KEY tests/data/*.pem -- a glob hides whatever is added later",
        "FILE-KEY tests/data/ -- a directory",
        "FILE-KEY ../outside.pem -- escape",
        "FILE-KEY /abs/test.pem -- absolute",
        "FILE-ALLOWLIST x -- cannot allowlist the allowlist",
        "just some words",
    ],
)
def test_a_malformed_allowlist_entry_fails(tmp_path: Path, line: str) -> None:
    root = make_repo(tmp_path, {"tests/data/test.pem": "x", "tests/data/b.pem": "x", ALLOWLIST: allowlist(line)})
    result = run(root)
    assert result.returncode == 1 and "FILE-ALLOWLIST" in result.stdout


def test_a_stale_allowlist_entry_fails_so_the_list_cannot_grow_unnoticed(tmp_path: Path) -> None:
    root = make_repo(tmp_path, {"docs/clean.txt": "ok", ALLOWLIST: allowlist("FILE-KEY docs/clean.txt -- not needed")})
    result = run(root)
    assert result.returncode == 1 and "FILE-ALLOWLIST" in result.stdout and "stale" in result.stdout
    gone = make_repo(tmp_path, {ALLOWLIST: allowlist("FILE-KEY gone.pem -- deleted")}, name="gone")
    assert "FILE-ALLOWLIST" in run(gone).stdout


def test_the_allowlist_file_itself_is_scanned(tmp_path: Path) -> None:
    flagged(tmp_path, {ALLOWLIST: pem("PRIVATE KEY")}, "FILE-KEY")


# --- wiring ----------------------------------------------------------------------


def test_the_guard_runs_in_just_guards_ci_and_the_pre_commit_hook() -> None:
    assert "check_repo_files.py" in (REPO / "justfile").read_text(encoding="utf-8")
    assert "python3 scripts/check_repo_files.py" in (REPO / ".pre-commit-config.yaml").read_text(encoding="utf-8")
    ci = (REPO / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert re.search(r"guards:.*?run: just guards", ci, re.S), "the guards job must run `just guards`"


def test_the_script_does_not_contain_a_literal_key_header() -> None:
    source = SCRIPT.read_text(encoding="utf-8")
    assert not re.search(r"-----BEGIN [A-Z ]*PRIVATE KEY", source)
