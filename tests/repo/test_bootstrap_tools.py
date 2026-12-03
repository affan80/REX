"""The toolchain bootstrap installs the pinned tools safely (issue #132, hard rule 14 supply chain).

`scripts/bootstrap_tools.py` puts the exact uv, just, Node.js and pnpm from `.tool-versions` into a per-user
cache. These tests serve archives from local files (file:// URLs): good ones, tampered ones, hostile ones and
a missing one, and run the command line against a cache that is already populated, so nothing here needs the
network. `REX_NETWORK_TESTS=1` adds a test that installs the real pinned tools.
"""

from __future__ import annotations

import ast
import hashlib
import importlib.util
import io
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import threading
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "bootstrap_tools.py"
SPEC = importlib.util.spec_from_file_location("rex_bootstrap_tools", SCRIPT)
assert SPEC and SPEC.loader
bt = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(bt)

PLATFORMS = ("darwin_arm64", "darwin_x64", "linux_arm64", "linux_x64")
PIN_NAMES = ("uv", "just", "nodejs", "pnpm")
FAKE_TOOL = b"#!/bin/sh\necho 1.2.3\n"


def real_pins() -> dict[str, str]:
    return bt.read_pins(REPO)


def entry(name: str, data: bytes = b"", *, kind: str = "file", target: str = "", mode: int = 0o755):
    return (name, kind, data, target, mode)


def write_tar(path: Path, entries: list) -> str:
    """Write a .tar.gz of (name, kind, data, target, mode) entries and return its SHA-256."""
    path.parent.mkdir(parents=True, exist_ok=True)
    kinds = {
        "dir": tarfile.DIRTYPE,
        "file": tarfile.REGTYPE,
        "symlink": tarfile.SYMTYPE,
        "hardlink": tarfile.LNKTYPE,
        "device": tarfile.CHRTYPE,
        "fifo": tarfile.FIFOTYPE,
    }
    with tarfile.open(path, "w:gz") as tar:
        for name, kind, data, target, mode in entries:
            info = tarfile.TarInfo(name)
            info.type = kinds[kind]
            info.mode = mode
            info.linkname = target
            info.size = len(data) if kind == "file" else 0
            tar.addfile(info, io.BytesIO(data) if kind == "file" else None)
    return hashlib.sha256(path.read_bytes()).hexdigest()


def fake_specs(download_dir: Path, tool: str = "demo") -> dict:
    """One tool whose release archive is `<download_dir>/<tool>-<version>-<asset>.tar.gz`."""
    return {
        tool: bt.ToolSpec(
            url=f"{download_dir.as_uri()}/{tool}-{{version}}-{{asset}}.tar.gz",
            assets={p: p.replace("_", "-") for p in PLATFORMS},
            bin_dir="demo-{version}-{asset}/bin",
            executables=("demo",),
        )
    }


def good_archive(download_dir: Path, extra: list | None = None, platform: str = "linux_x64") -> str:
    asset = platform.replace("_", "-")
    root = f"demo-1.0.0-{asset}"
    return write_tar(
        download_dir / f"demo-1.0.0-{asset}.tar.gz",
        [
            entry(f"{root}/", kind="dir"),
            entry(f"{root}/bin/demo", FAKE_TOOL),
            entry(f"{root}/LICENSE", b"MIT", mode=0o644),
        ]
        + (extra or []),
    )


def install_demo(cache: Path, download_dir: Path, digest: str, platform: str = "linux_x64") -> Path:
    return bt.install_tool(
        "demo",
        "1.0.0",
        platform,
        cache,
        specs=fake_specs(download_dir),
        checksums={"demo": {"1.0.0": {platform: digest}}},
    )


def cache_is_empty(cache: Path) -> bool:
    return not cache.exists() or not any(cache.iterdir())


# --- the pins and their checksums ------------------------------------------------


def test_every_pinned_tool_has_checksums_and_every_checksum_has_a_pin() -> None:
    pins = real_pins()
    for tool in PIN_NAMES:
        assert tool in bt.CHECKSUMS, f"{tool} has no checksum entry"
        assert set(bt.CHECKSUMS[tool]) == {pins[tool]}, (
            f"{tool}: .tool-versions pins {pins[tool]} but checksums exist for {sorted(bt.CHECKSUMS[tool])}"
        )
    assert set(bt.CHECKSUMS) == set(PIN_NAMES)
    assert set(bt.SPECS) == set(PIN_NAMES)


def test_checksums_cover_every_supported_platform_with_a_sha256() -> None:
    for tool, versions in bt.CHECKSUMS.items():
        for version, by_platform in versions.items():
            assert set(by_platform) == set(PLATFORMS), f"{tool} {version}"
            for platform, digest in by_platform.items():
                assert re.fullmatch(r"[0-9a-f]{64}", digest), f"{tool} {platform}"
        assert set(bt.SPECS[tool].assets) == set(PLATFORMS)


def test_download_urls_use_https_and_the_pinned_version() -> None:
    for tool, spec in bt.SPECS.items():
        assert spec.url.startswith("https://"), tool
        assert "{version}" in spec.url and "{asset}" in spec.url, tool


@pytest.mark.parametrize(
    ("system", "machine", "expected"),
    [
        ("Darwin", "arm64", "darwin_arm64"),
        ("Darwin", "x86_64", "darwin_x64"),
        ("Linux", "aarch64", "linux_arm64"),
        ("Linux", "AMD64", "linux_x64"),
        ("Windows", "AMD64", "unsupported"),
        ("Linux", "riscv64", "unsupported"),
        ("FreeBSD", "x86_64", "unsupported"),
    ],
)
def test_platform_names(system: str, machine: str, expected: str) -> None:
    assert bt.platform_for(system, machine) == expected


def test_an_unsupported_platform_is_reported_clearly(monkeypatch, capsys, tmp_path: Path) -> None:
    monkeypatch.setattr(bt, "detect_platform", lambda: "unsupported")
    monkeypatch.setenv("REX_TOOLS_DIR", str(tmp_path / "cache"))
    assert bt.main(["install"]) == 2
    err = capsys.readouterr().err
    assert "BT-PLATFORM" in err and "macOS" in err and "Linux" in err
    assert cache_is_empty(tmp_path / "cache")


def test_the_cache_location(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("REX_TOOLS_DIR", str(tmp_path / "mine"))
    assert bt.tools_dir() == tmp_path / "mine"
    monkeypatch.delenv("REX_TOOLS_DIR")
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    assert bt.tools_dir() == tmp_path / "home" / ".cache" / "rex-tools"


def test_a_pin_without_a_checksum_is_refused(tmp_path: Path) -> None:
    good_archive(tmp_path / "dl")
    with pytest.raises(bt.InstallError, match="BT-UNPINNED"):
        bt.install_tool(
            "demo",
            "9.9.9",
            "linux_x64",
            tmp_path / "cache",
            specs=fake_specs(tmp_path / "dl"),
            checksums={"demo": {"1.0.0": {}}},
        )
    assert cache_is_empty(tmp_path / "cache")


# --- installing from verified archives -------------------------------------------


def test_a_verified_archive_installs_into_the_cache(tmp_path: Path) -> None:
    digest = good_archive(tmp_path / "dl")
    bin_dir = install_demo(tmp_path / "cache", tmp_path / "dl", digest)
    assert bin_dir == bt.bin_dir(tmp_path / "cache", "demo", "1.0.0", "linux_x64", fake_specs(tmp_path / "dl"))
    tool = bin_dir / "demo"
    assert tool.read_bytes() == FAKE_TOOL
    assert tool.stat().st_mode & stat.S_IXUSR
    assert (bin_dir.parent / "LICENSE").read_bytes() == b"MIT"
    assert sorted(p.name for p in (tmp_path / "cache").iterdir()) == ["demo-1.0.0-linux_x64"]


def test_a_wrong_checksum_is_refused_and_leaves_nothing(tmp_path: Path) -> None:
    good_archive(tmp_path / "dl")
    with pytest.raises(bt.InstallError) as caught:
        install_demo(tmp_path / "cache", tmp_path / "dl", "0" * 64)
    assert "BT-CHECKSUM" in str(caught.value) and "linux_x64" in str(caught.value)
    assert cache_is_empty(tmp_path / "cache")


def test_a_tampered_archive_is_refused_and_leaves_nothing(tmp_path: Path) -> None:
    digest = good_archive(tmp_path / "dl")
    archive = tmp_path / "dl" / "demo-1.0.0-linux-x64.tar.gz"
    archive.write_bytes(archive.read_bytes() + b"tamper")
    with pytest.raises(bt.InstallError, match="BT-CHECKSUM"):
        install_demo(tmp_path / "cache", tmp_path / "dl", digest)
    assert cache_is_empty(tmp_path / "cache")


def test_a_failed_download_says_why_and_leaves_nothing(tmp_path: Path) -> None:
    (tmp_path / "dl").mkdir()
    with pytest.raises(bt.InstallError) as caught:
        install_demo(tmp_path / "cache", tmp_path / "dl", "0" * 64)
    assert "BT-DOWNLOAD" in str(caught.value) and "demo-1.0.0-linux-x64.tar.gz" in str(caught.value)
    assert cache_is_empty(tmp_path / "cache")


def test_an_archive_that_is_not_an_archive_is_refused_after_the_checksum(tmp_path: Path) -> None:
    (tmp_path / "dl").mkdir()
    junk = tmp_path / "dl" / "demo-1.0.0-linux-x64.tar.gz"
    junk.write_bytes(b"not a tarball")
    with pytest.raises(bt.InstallError, match="BT-ARCHIVE"):
        install_demo(tmp_path / "cache", tmp_path / "dl", hashlib.sha256(junk.read_bytes()).hexdigest())
    assert cache_is_empty(tmp_path / "cache")


def test_an_archive_without_the_tool_is_refused(tmp_path: Path) -> None:
    root = "demo-1.0.0-linux-x64"
    digest = write_tar(tmp_path / "dl" / f"{root}.tar.gz", [entry(f"{root}/bin/other", FAKE_TOOL)])
    with pytest.raises(bt.InstallError, match="BT-ARCHIVE.*demo"):
        install_demo(tmp_path / "cache", tmp_path / "dl", digest)
    assert cache_is_empty(tmp_path / "cache")


def test_the_download_size_is_capped(monkeypatch, tmp_path: Path) -> None:
    digest = good_archive(tmp_path / "dl")
    monkeypatch.setattr(bt, "MAX_DOWNLOAD", 10)
    with pytest.raises(bt.InstallError, match="BT-DOWNLOAD"):
        install_demo(tmp_path / "cache", tmp_path / "dl", digest)
    assert cache_is_empty(tmp_path / "cache")


# --- hostile archives ------------------------------------------------------------

ROOT = "demo-1.0.0-linux-x64"
GOOD = [entry(f"{ROOT}/bin/demo", FAKE_TOOL)]
HOSTILE = {
    "parent-traversal": [entry(f"{ROOT}/../../escaped.txt", b"x")],
    "traversal-inside-name": [entry(f"{ROOT}/bin/../../../escaped.txt", b"x")],
    "absolute-path": [entry("/tmp/rex-escaped.txt", b"x")],
    "absolute-directory": [entry("/tmp/rex-dir", kind="dir")],
    "symlink-to-absolute": [entry(f"{ROOT}/link", kind="symlink", target="/etc/passwd")],
    "symlink-escaping": [entry(f"{ROOT}/link", kind="symlink", target="../../../outside")],
    "symlink-then-write-through-it": [
        entry(f"{ROOT}/dir", kind="symlink", target="."),
        entry(f"{ROOT}/dir/inside.txt", b"x"),
    ],
    "write-through-a-symlinked-directory": [
        entry(f"{ROOT}/linkdir", kind="symlink", target="../.."),
        entry(f"{ROOT}/linkdir/escaped.txt", b"x"),
    ],
    "hardlink-to-absolute": [entry(f"{ROOT}/hl", kind="hardlink", target="/etc/passwd")],
    "hardlink-escaping": [entry(f"{ROOT}/hl", kind="hardlink", target="../../outside")],
    "hardlink-to-missing-member": [entry(f"{ROOT}/hl", kind="hardlink", target=f"{ROOT}/nothing")],
    "device-node": [entry(f"{ROOT}/dev", kind="device")],
    "fifo": [entry(f"{ROOT}/fifo", kind="fifo")],
}


@pytest.mark.parametrize("name", sorted(HOSTILE))
def test_a_hostile_archive_member_is_refused_and_nothing_is_left(tmp_path: Path, name: str) -> None:
    digest = write_tar(tmp_path / "dl" / f"{ROOT}.tar.gz", GOOD + HOSTILE[name])
    cache = tmp_path / "cache" / "inner"
    with pytest.raises(bt.InstallError, match="BT-ARCHIVE"):
        install_demo(cache, tmp_path / "dl", digest)
    assert cache_is_empty(cache), "a hostile archive left files behind"
    found = [p for p in tmp_path.rglob("escaped.txt")] + [p for p in tmp_path.rglob("outside")]
    assert found == []
    assert not Path("/tmp/rex-escaped.txt").exists() and not Path("/tmp/rex-dir").exists()


def test_safe_links_inside_the_archive_are_kept(tmp_path: Path) -> None:
    """Node ships symlinks (bin/npm) and pnpm ships hard links; both stay inside the install."""
    links = [
        entry(f"{ROOT}/bin/alias", kind="symlink", target="demo"),
        entry(f"{ROOT}/lib/tool.js", b"js", mode=0o644),
        entry(f"{ROOT}/bin/js", kind="symlink", target="../lib/tool.js"),
        entry(f"{ROOT}/copy.js", kind="hardlink", target=f"{ROOT}/lib/tool.js", mode=0o644),
    ]
    digest = write_tar(tmp_path / "dl" / f"{ROOT}.tar.gz", GOOD + links)
    bin_dir = install_demo(tmp_path / "cache", tmp_path / "dl", digest)
    assert (bin_dir / "alias").is_symlink() and os.readlink(bin_dir / "alias") == "demo"
    assert (bin_dir / "alias").read_bytes() == FAKE_TOOL
    assert (bin_dir / "js").read_bytes() == b"js"
    assert (bin_dir.parent / "copy.js").read_bytes() == b"js"
    assert not (bin_dir.parent / "copy.js").is_symlink()


def test_an_archive_with_too_many_members_is_refused(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(bt, "MAX_MEMBERS", 2)
    digest = write_tar(tmp_path / "dl" / f"{ROOT}.tar.gz", GOOD + [entry(f"{ROOT}/a", b"a"), entry(f"{ROOT}/b", b"b")])
    with pytest.raises(bt.InstallError, match="BT-ARCHIVE.*members"):
        install_demo(tmp_path / "cache", tmp_path / "dl", digest)
    assert cache_is_empty(tmp_path / "cache")


def test_an_archive_that_unpacks_too_large_is_refused(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(bt, "MAX_UNPACKED", 8)
    digest = write_tar(tmp_path / "dl" / f"{ROOT}.tar.gz", GOOD)
    with pytest.raises(bt.InstallError, match="BT-ARCHIVE.*large"):
        install_demo(tmp_path / "cache", tmp_path / "dl", digest)
    assert cache_is_empty(tmp_path / "cache")


# --- idempotent, atomic, safe to run in parallel ---------------------------------


def test_a_second_install_downloads_nothing(tmp_path: Path) -> None:
    digest = good_archive(tmp_path / "dl")
    first = install_demo(tmp_path / "cache", tmp_path / "dl", digest)
    (tmp_path / "dl" / "demo-1.0.0-linux-x64.tar.gz").unlink()  # a download would now fail
    assert install_demo(tmp_path / "cache", tmp_path / "dl", digest) == first


def test_a_half_installed_directory_is_never_trusted(tmp_path: Path) -> None:
    """If a tool's directory exists but its executable is gone, it is not 'installed'."""
    digest = good_archive(tmp_path / "dl")
    bin_dir = install_demo(tmp_path / "cache", tmp_path / "dl", digest)
    (bin_dir / "demo").unlink()
    assert not bt.is_installed(tmp_path / "cache", "demo", "1.0.0", "linux_x64", fake_specs(tmp_path / "dl"))


def test_parallel_installs_end_with_one_complete_install_and_no_leftovers(tmp_path: Path) -> None:
    digest = good_archive(tmp_path / "dl")
    results: list = []
    errors: list = []

    def run() -> None:
        try:
            results.append(install_demo(tmp_path / "cache", tmp_path / "dl", digest))
        except Exception as exc:  # noqa: BLE001 - the test reports any failure
            errors.append(exc)

    threads = [threading.Thread(target=run) for _ in range(6)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert errors == []
    assert len(set(results)) == 1
    assert (results[0] / "demo").read_bytes() == FAKE_TOOL
    assert sorted(p.name for p in (tmp_path / "cache").iterdir()) == ["demo-1.0.0-linux_x64"]


def test_losing_the_race_to_another_worktree_keeps_the_winners_install(monkeypatch, tmp_path: Path) -> None:
    digest = good_archive(tmp_path / "dl")
    cache = tmp_path / "cache"
    real_rename = os.rename

    def a_rival_finishes_first(src, dst):
        shutil.copytree(src, dst)  # the other process installed the same thing a moment earlier
        return real_rename(src, dst)  # now `dst` exists and is not empty: the OS refuses

    monkeypatch.setattr(os, "rename", a_rival_finishes_first)
    bin_dir = install_demo(cache, tmp_path / "dl", digest)
    assert (bin_dir / "demo").read_bytes() == FAKE_TOOL
    assert sorted(p.name for p in cache.iterdir()) == ["demo-1.0.0-linux_x64"]


def test_temporary_folders_left_by_an_interrupted_run_are_pruned_after_a_day(tmp_path: Path) -> None:
    digest = good_archive(tmp_path / "dl")
    cache = tmp_path / "cache"
    old, fresh = cache / ".tmp-old", cache / ".tmp-fresh"
    for leftover in (old, fresh):
        leftover.mkdir(parents=True)
        (leftover / "half").write_text("x")
    long_ago = os.stat(old).st_mtime - 2 * 24 * 60 * 60
    os.utime(old, (long_ago, long_ago))
    install_demo(cache, tmp_path / "dl", digest)
    assert not old.exists(), "a stale temporary folder was kept"
    assert fresh.exists(), "a recent temporary folder (maybe another run's) was removed"


# --- the command line ------------------------------------------------------------


def populate(cache: Path, platform: str | None = None) -> dict[str, Path]:
    """Fake already-installed tools for every pinned version, so the command line needs no download."""
    platform = platform or bt.detect_platform()
    pins = real_pins()
    bins = {}
    for tool in PIN_NAMES:
        bin_dir = bt.bin_dir(cache, tool, pins[tool], platform)
        bin_dir.mkdir(parents=True)
        for executable in bt.SPECS[tool].executables:
            path = bin_dir / executable
            path.write_text(f"#!/bin/sh\necho {tool}-{pins[tool]}\n")
            path.chmod(0o755)
        bins[tool] = bin_dir
    return bins


def cli(*args: str, cache: Path, extra_env: dict | None = None, timeout: int = 60) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if k != "REX_TOOLS_DIR"}
    env["REX_TOOLS_DIR"] = str(cache)
    env.update(extra_env or {})
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args], capture_output=True, text=True, env=env, check=False, timeout=timeout
    )


@pytest.mark.skipif(bt.detect_platform() == "unsupported", reason="no pinned tools for this platform")
class TestCommandLine:
    def test_install_with_everything_present_downloads_nothing(self, tmp_path: Path) -> None:
        populate(tmp_path / "cache")
        result = cli("install", cache=tmp_path / "cache")
        assert result.returncode == 0, result.stderr
        for tool, version in real_pins().items():
            if tool in PIN_NAMES:
                assert tool in result.stdout and version in result.stdout

    def test_env_prints_an_export_line_for_eval(self, tmp_path: Path) -> None:
        bins = populate(tmp_path / "cache")
        result = cli("env", cache=tmp_path / "cache")
        assert result.returncode == 0, result.stderr
        lines = result.stdout.strip().splitlines()
        assert len(lines) == 1 and lines[0].startswith("export PATH=")
        shell = subprocess.run(
            ["sh", "-c", f'PATH=/usr/bin:/bin; {lines[0]}; echo "$PATH"'], capture_output=True, text=True, check=True
        )
        path = shell.stdout.strip().split(":")
        assert path[: len(bins)] == [str(b) for b in bins.values()]
        assert path[-2:] == ["/usr/bin", "/bin"]

    def test_env_quotes_a_cache_path_with_spaces(self, tmp_path: Path) -> None:
        cache = tmp_path / "my cache"
        bins = populate(cache)
        line = cli("env", cache=cache).stdout.strip()
        shell = subprocess.run(
            ["sh", "-c", f'PATH=/usr/bin:/bin; {line}; echo "$PATH"'], capture_output=True, text=True, check=True
        )
        assert shell.stdout.strip().split(":")[0] == str(bins["uv"])

    def test_run_puts_the_pinned_tools_first_and_passes_the_exit_code(self, tmp_path: Path) -> None:
        populate(tmp_path / "cache")
        ran = cli("run", "--", "uv", cache=tmp_path / "cache")
        assert ran.returncode == 0 and ran.stdout.strip() == f"uv-{real_pins()['uv']}"
        for code in (0, 3, 42):
            result = cli("run", "--", "sh", "-c", f"exit {code}", cache=tmp_path / "cache")
            assert result.returncode == code

    def test_run_passes_arguments_through_untouched(self, tmp_path: Path) -> None:
        populate(tmp_path / "cache")
        result = cli("run", "--", "sh", "-c", 'printf "%s|" "$@"', "x", "a b", "--help", "-n", cache=tmp_path / "cache")
        assert result.stdout == "a b|--help|-n|"

    def test_run_without_a_command_or_with_an_unknown_one_fails_clearly(self, tmp_path: Path) -> None:
        populate(tmp_path / "cache")
        assert cli("run", cache=tmp_path / "cache").returncode == 2
        assert cli("run", "--", cache=tmp_path / "cache").returncode == 2
        missing = cli("run", "--", "rex-no-such-command", cache=tmp_path / "cache")
        assert missing.returncode == 127 and "rex-no-such-command" in missing.stderr

    def test_where_lists_each_tool_and_fails_when_one_is_missing(self, tmp_path: Path) -> None:
        bins = populate(tmp_path / "cache")
        ok = cli("where", cache=tmp_path / "cache")
        assert ok.returncode == 0, ok.stderr
        for bin_dir in bins.values():
            assert str(bin_dir) in ok.stdout
        (bins["just"] / "just").unlink()
        broken = cli("where", cache=tmp_path / "cache")
        assert broken.returncode == 1 and "not installed" in broken.stdout

    def test_where_does_not_install_anything(self, tmp_path: Path) -> None:
        result = cli("where", cache=tmp_path / "cache")
        assert result.returncode == 1 and "not installed" in result.stdout
        assert cache_is_empty(tmp_path / "cache")

    def test_the_command_does_not_touch_the_shell_profile(self, tmp_path: Path) -> None:
        home = tmp_path / "home"
        home.mkdir()
        populate(tmp_path / "cache")
        cli("env", cache=tmp_path / "cache", extra_env={"HOME": str(home)})
        cli("install", cache=tmp_path / "cache", extra_env={"HOME": str(home)})
        assert list(home.iterdir()) == []


def test_pins_are_read_from_tool_versions(tmp_path: Path) -> None:
    (tmp_path / ".tool-versions").write_text("# c\nuv 1.2.3 # trailing\njust 4.5.6\n\nbad line here now\n")
    assert bt.read_pins(tmp_path) == {"uv": "1.2.3", "just": "4.5.6"}
    assert bt.read_pins(tmp_path / "missing") is None


def test_a_missing_pins_file_is_reported(tmp_path: Path) -> None:
    result = cli("install", "--root", str(tmp_path), cache=tmp_path / "cache")
    assert result.returncode == 2 and "BT-PINS" in result.stderr


# --- the script itself -----------------------------------------------------------


def test_the_script_uses_only_the_standard_library_and_old_python_syntax() -> None:
    source = SCRIPT.read_text(encoding="utf-8")
    tree = ast.parse(source, feature_version=(3, 10))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            imported.add(node.module.split(".")[0])
    assert imported <= set(sys.stdlib_module_names) | {"__future__"}, imported - set(sys.stdlib_module_names)


def test_the_script_never_uses_privileges_or_shell_profiles() -> None:
    source = SCRIPT.read_text(encoding="utf-8")
    for forbidden in ("sudo", ".bashrc", ".zshrc", ".profile", "shell=True"):
        assert forbidden not in source, forbidden


def test_the_doctor_and_the_contributing_guide_name_the_one_line_fix() -> None:
    line = "python3 scripts/bootstrap_tools.py run -- just setup"
    assert "bootstrap_tools.py" in (REPO / "scripts" / "check_toolchain.py").read_text(encoding="utf-8")
    contributing = (REPO / "CONTRIBUTING.md").read_text(encoding="utf-8")
    assert line in contributing
    assert "REX_TOOLS_DIR" in contributing


# --- opt-in: the real pinned tools -----------------------------------------------


@pytest.mark.skipif(
    os.environ.get("REX_NETWORK_TESTS") != "1", reason="set REX_NETWORK_TESTS=1 to download the real pinned tools"
)
def test_the_real_pinned_tools_install_and_report_their_versions(tmp_path: Path) -> None:
    cache = tmp_path / "cache"
    result = cli("install", cache=cache, timeout=900)  # about 100 MB
    assert result.returncode == 0, result.stderr
    pins = real_pins()
    for command, flag, tool in (
        ("uv", "--version", "uv"),
        ("just", "--version", "just"),
        ("node", "--version", "nodejs"),
        ("pnpm", "--version", "pnpm"),
    ):
        out = cli("run", "--", command, flag, cache=cache)
        assert out.returncode == 0, out.stderr
        assert pins[tool] in out.stdout, (command, out.stdout)
    again = cli("install", cache=cache)  # nothing left to download
    assert again.returncode == 0 and "downloading" not in again.stderr
