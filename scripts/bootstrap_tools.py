#!/usr/bin/env python3
"""Install the pinned REX toolchain without touching the system (issue #132). Standard library only.

Runs with the machine's own `python3` (3.10 or newer), before anything else is installed. It puts the exact
uv, just, Node.js and pnpm from `.tool-versions` into a per-user cache that every clone and git worktree
shares (default ~/.cache/rex-tools, override with REX_TOOLS_DIR). No root, no system install, no change to
any shell profile.

  install     download what is missing, verify it, and list the tools
  env         install if needed, then print `export PATH=...` for `eval "$(python3 scripts/bootstrap_tools.py env)"`
  run -- CMD  install if needed, then run CMD with the pinned tools first on PATH; CMD's exit code is ours
  where       list where each pinned tool is, without installing; exit 1 if one is missing

Every download is checked against a SHA-256 pinned in this file (taken from the publisher's checksum file)
before a byte is extracted. Extraction is done here, member by member, after every member has been checked;
a tool is moved into place with one atomic rename, so an interrupted or failed run leaves no half-installed
tool and several worktrees can install at once.

  BT-PLATFORM  no pinned build for this operating system or CPU
  BT-PINS      `.tool-versions` is missing or does not pin a tool
  BT-UNPINNED  a pinned version has no checksum in this file
  BT-DOWNLOAD  the download failed
  BT-CHECKSUM  the download is not the pinned release (nothing was extracted)
  BT-ARCHIVE   the archive is unreadable, hostile, too large or lacks the tool (nothing was kept)
  BT-INSTALL   the verified tool could not be moved into place
  BT-RUN       the command to run could not be started

Run: python3 scripts/bootstrap_tools.py {install,env,run,where} [--root DIR] [-- COMMAND ...]
"""

from __future__ import annotations

import argparse
import hashlib
import io
import os
import platform as platform_module
import shlex
import shutil
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path

MAX_DOWNLOAD = 150 * 1024 * 1024
MAX_UNPACKED = 800 * 1024 * 1024
MAX_MEMBERS = 50_000
STALE_AFTER_SECONDS = 24 * 60 * 60
PLATFORMS = ("darwin_arm64", "darwin_x64", "linux_arm64", "linux_x64")
SUPPORTED = "macOS and Linux on arm64 and x64"


class InstallError(Exception):
    pass


@dataclass(frozen=True)
class ToolSpec:
    """Where a tool comes from. `{version}` and `{asset}` are filled in; `assets` maps our platform names
    to the name each release uses. `bin_dir` is the folder, inside the archive, that holds `executables`."""

    url: str
    assets: dict[str, str]
    bin_dir: str
    executables: tuple[str, ...]


def _triples(linux: str) -> dict[str, str]:
    return {
        "darwin_arm64": "aarch64-apple-darwin",
        "darwin_x64": "x86_64-apple-darwin",
        "linux_arm64": f"aarch64-unknown-linux-{linux}",
        "linux_x64": f"x86_64-unknown-linux-{linux}",
    }


_NODE_STYLE = {p: p.replace("_", "-") for p in PLATFORMS}

# Keys are the names used in .tool-versions. The order is the order on PATH.
SPECS: dict[str, ToolSpec] = {
    "uv": ToolSpec(
        url="https://github.com/astral-sh/uv/releases/download/{version}/uv-{asset}.tar.gz",
        assets=_triples("musl"),
        bin_dir="uv-{asset}",
        executables=("uv", "uvx"),
    ),
    "just": ToolSpec(
        url="https://github.com/casey/just/releases/download/{version}/just-{version}-{asset}.tar.gz",
        assets=_triples("musl"),
        bin_dir=".",
        executables=("just",),
    ),
    "nodejs": ToolSpec(
        url="https://nodejs.org/dist/v{version}/node-v{version}-{asset}.tar.gz",
        assets=_NODE_STYLE,
        bin_dir="node-v{version}-{asset}/bin",
        executables=("node",),
    ),
    "pnpm": ToolSpec(
        url="https://github.com/pnpm/pnpm/releases/download/v{version}/pnpm-{asset}.tar.gz",
        assets=_NODE_STYLE,
        bin_dir=".",
        executables=("pnpm",),
    ),
}

# SHA-256 of each release archive: tool -> version -> platform -> digest. Taken from the publishers' own
# files: uv `sha256.sum`, just `SHA256SUMS`, Node.js `SHASUMS256.txt`. pnpm publishes no checksum file, so
# its values are the hashes of the downloaded release assets, equal to the digests GitHub shows for them.
# A test fails if a version pinned in .tool-versions has no entry here, or an entry has no pin.
CHECKSUMS: dict[str, dict[str, dict[str, str]]] = {
    "uv": {
        "0.13.12": {
            "darwin_arm64": "d905e1a64548255c3ed1235fc933e5f7d0d5b7351d2b458c715d47577fe1412c",
            "darwin_x64": "ed4e96c5b2c69dc1d3f0866ad5e3b659eeb6bd3e0f2dcf60b7c7d8fa39e77e72",
            "linux_arm64": "a7045ebd5c321a7682c7e4c0eb7e091ac5ce3596967323c5e408962197f34bfd",
            "linux_x64": "0161ae6528adaf5e9d4520bdbe8d55f88de35a3ee6e1ec2db6da9b0358e859f1",
        }
    },
    "just": {
        "1.59.0": {
            "darwin_arm64": "6574cea774ed4cae12e24b6aa11857de33e80dab4667cf628fd5840df96a2a9d",
            "darwin_x64": "036ead9df9bc31dbae9934ae3b4236ed124d0bafcffd33439460ae084d5c9cb7",
            "linux_arm64": "23871b1702bfd550fb5f901778fd4290ecf2ee034a45a889fbe96d89b188086d",
            "linux_x64": "409044617b6f06517c1035e55ca38c8c856ff8b650e41bc2aa1ef82d5903a23e",
        }
    },
    "nodejs": {
        "26.14.0": {
            "darwin_arm64": "1c65aaa7d4f1a86e3448f09c536ea45f6e23e2ef472390eee080e9a8deb9a1fe",
            "darwin_x64": "beb83702da2b17cef03a9b714ece776ccdc4cc424c21d6403e4f5d12d9a74ce8",
            "linux_arm64": "206121672327663b8b41d73a3a72bd412f4e5d336aad55cbdb3abe4af06787c7",
            "linux_x64": "a7fa9204c3f21869de0e3e6658ad8fbd119ade99de373d5791c3b72a7f34341c",
        }
    },
    "pnpm": {
        "12.25.1": {
            "darwin_arm64": "4085aac529c6583d0e6805079a4826faec4f1dbf7c6b5bceb178badf7b58d489",
            "darwin_x64": "368bb745c246dd31c34b4173217f751a4b4f23aa1df5fbd8b8411e3fdf648c17",
            "linux_arm64": "808a65b1794fd9da3f573e250694fd643c5c756c3c4dd54df36dafb165c710a3",
            "linux_x64": "390495e98adbed7ff00d8c2828d68ee39ad0b5bd95490e1e1be745e5fdbb7723",
        }
    },
}


# --- where things are --------------------------------------------------------------


def platform_for(system: str, machine: str) -> str:
    """Our platform name for an operating system and CPU, or 'unsupported'."""
    cpu = {"x86_64": "x64", "amd64": "x64", "arm64": "arm64", "aarch64": "arm64"}.get(machine.lower())
    name = {"Darwin": "darwin", "Linux": "linux"}.get(system)
    return f"{name}_{cpu}" if name and cpu else "unsupported"


def detect_platform() -> str:
    return platform_for(platform_module.system(), platform_module.machine())


def tools_dir() -> Path:
    override = os.environ.get("REX_TOOLS_DIR")
    return Path(override) if override else Path.home() / ".cache" / "rex-tools"


def read_pins(root: Path) -> dict[str, str] | None:
    try:
        text = (root / ".tool-versions").read_text(encoding="utf-8")
    except OSError:
        return None
    except UnicodeDecodeError:
        return None
    pins: dict[str, str] = {}
    for line in text.splitlines():
        parts = line.split("#", 1)[0].split()
        if len(parts) == 2:
            pins[parts[0]] = parts[1]
    return pins


def install_dir(cache: Path, tool: str, version: str, platform: str) -> Path:
    return cache / f"{tool}-{version}-{platform}"


def bin_dir(cache: Path, tool: str, version: str, platform: str, specs: dict[str, ToolSpec] = SPECS) -> Path:
    spec = specs[tool]
    relative = spec.bin_dir.format(version=version, asset=spec.assets.get(platform, platform))
    return install_dir(cache, tool, version, platform) / relative


def is_installed(cache: Path, tool: str, version: str, platform: str, specs: dict[str, ToolSpec] = SPECS) -> bool:
    folder = bin_dir(cache, tool, version, platform, specs)
    return all(_is_executable(folder / name) for name in specs[tool].executables)


def _is_executable(path: Path) -> bool:
    return path.is_file() and os.access(path, os.X_OK)


# --- download and verify -----------------------------------------------------------


def download(url: str) -> bytes:
    if urllib.parse.urlparse(url).scheme not in ("https", "file"):
        raise InstallError(f"BT-DOWNLOAD: refusing {url}: only https downloads are allowed")
    try:
        with urllib.request.urlopen(url, timeout=60) as response:  # noqa: S310 - https or file:// URL chosen by this script
            data = response.read(MAX_DOWNLOAD + 1)
    except (urllib.error.URLError, OSError) as exc:
        raise InstallError(f"BT-DOWNLOAD: could not download {url}: {exc}") from exc
    if len(data) > MAX_DOWNLOAD:
        raise InstallError(f"BT-DOWNLOAD: {url} is larger than {MAX_DOWNLOAD} bytes")
    return data


# --- extract safely ----------------------------------------------------------------


def _parts(name: str, what: str) -> tuple[str, ...]:
    """The path components of a member name; refuses absolute names, `..` and empty or odd names."""
    if "\0" in name or name.startswith("/"):
        raise InstallError(f"BT-ARCHIVE: unsafe {what} {name!r} (absolute path)")
    parts = tuple(p for p in name.split("/") if p not in ("", "."))
    if ".." in parts:
        raise InstallError(f"BT-ARCHIVE: unsafe {what} {name!r} (path traversal)")
    return parts


def _inside(base: tuple[str, ...], target: str, name: str) -> tuple[str, ...]:
    """Where a symlink at `base`/ pointing to `target` lands, refusing anything outside the archive root."""
    if target.startswith("/") or "\0" in target:
        raise InstallError(f"BT-ARCHIVE: link {name!r} points to an absolute path {target!r}")
    stack = list(base)
    for part in target.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if not stack:
                raise InstallError(f"BT-ARCHIVE: link {name!r} points outside the archive ({target!r})")
            stack.pop()
        else:
            stack.append(part)
    return tuple(stack)


def extract_archive(data: bytes, dest: Path) -> None:
    """Unpack a .tar.gz into the existing empty folder `dest`, or raise BT-ARCHIVE having written nothing
    that matters (the caller discards `dest`). Every member is checked before the first is written.

    Allowed: folders, regular files, symlinks that stay inside the archive, and hard links to regular files
    in the archive (kept as copies). Refused: absolute paths, `..`, links that point outside, any member
    below a symlink, devices and pipes, duplicates, and archives with too many or too large members."""
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
            members = tar.getmembers()
            plan = _check_members(members)
            _write_members(tar, plan, dest)
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise InstallError(f"BT-ARCHIVE: the archive cannot be unpacked: {exc}") from exc


@dataclass
class _Plan:
    folders: list[tuple[str, ...]]
    files: list[tuple[tarfile.TarInfo, tuple[str, ...]]]
    hardlinks: list[tuple[tarfile.TarInfo, tuple[str, ...], tuple[str, ...]]]
    symlinks: list[tuple[tarfile.TarInfo, tuple[str, ...]]]


def _check_members(members: list[tarfile.TarInfo]) -> _Plan:
    if len(members) > MAX_MEMBERS:
        raise InstallError(f"BT-ARCHIVE: the archive has more than {MAX_MEMBERS} members")
    if sum(m.size for m in members if m.isreg()) > MAX_UNPACKED:
        raise InstallError(f"BT-ARCHIVE: the archive unpacks to more than {MAX_UNPACKED} bytes (too large)")
    plan = _Plan([], [], [], [])
    seen: set[tuple[str, ...]] = set()
    symlink_paths: set[tuple[str, ...]] = set()
    regular_paths: set[tuple[str, ...]] = set()
    named: list[tuple[tarfile.TarInfo, tuple[str, ...]]] = []
    for member in members:
        parts = _parts(member.name, "member")
        if not parts:
            continue
        if parts in seen:
            raise InstallError(f"BT-ARCHIVE: {member.name!r} appears twice")
        seen.add(parts)
        if member.issym():
            symlink_paths.add(parts)
        elif member.isreg():
            regular_paths.add(parts)
        elif not (member.isdir() or member.islnk()):
            raise InstallError(
                f"BT-ARCHIVE: {member.name!r} is not a file, folder or link (devices and pipes are refused)"
            )
        named.append((member, parts))
    for member, parts in named:
        if any(parts[:i] in symlink_paths for i in range(1, len(parts))):
            raise InstallError(f"BT-ARCHIVE: {member.name!r} is below a symlink")
        if member.isdir():
            plan.folders.append(parts)
        elif member.isreg():
            plan.files.append((member, parts))
        elif member.issym():
            landing = _inside(parts[:-1], member.linkname, member.name)
            if any(landing[:i] in symlink_paths for i in range(1, len(landing))):
                raise InstallError(f"BT-ARCHIVE: link {member.name!r} goes through another symlink")
            plan.symlinks.append((member, parts))
        else:
            target = _parts(member.linkname, "hard link target")
            if target not in regular_paths:
                raise InstallError(f"BT-ARCHIVE: hard link {member.name!r} does not point to a file in the archive")
            plan.hardlinks.append((member, parts, target))
    return plan


def _mode(member: tarfile.TarInfo) -> int:
    return 0o755 if member.mode & 0o111 else 0o644


def _write_members(tar: tarfile.TarFile, plan: _Plan, dest: Path) -> None:
    for parts in plan.folders:
        dest.joinpath(*parts).mkdir(parents=True, exist_ok=True)
    for member, parts in plan.files:
        path = dest.joinpath(*parts)
        path.parent.mkdir(parents=True, exist_ok=True)
        source = tar.extractfile(member)
        if source is None:
            raise InstallError(f"BT-ARCHIVE: cannot read {member.name!r}")
        with source, open(path, "xb") as out:
            shutil.copyfileobj(source, out)
        os.chmod(path, _mode(member))
    for member, parts, target in plan.hardlinks:
        path = dest.joinpath(*parts)
        path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(dest.joinpath(*target), path)
        os.chmod(path, _mode(member))
    for member, parts in plan.symlinks:
        path = dest.joinpath(*parts)
        path.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(member.linkname, path)


# --- install -----------------------------------------------------------------------


def _log(message: str) -> None:
    print(message, file=sys.stderr)


def _prune_stale(cache: Path) -> None:
    """Remove temporary folders that an interrupted run left behind more than a day ago."""
    cutoff = time.time() - STALE_AFTER_SECONDS
    try:
        entries = list(cache.glob(".tmp-*"))
    except OSError:
        return
    for entry in entries:
        try:
            if entry.stat().st_mtime < cutoff:
                shutil.rmtree(entry, ignore_errors=True)
        except OSError:
            continue


def install_tool(
    tool: str,
    version: str,
    platform: str,
    cache: Path,
    *,
    specs: dict[str, ToolSpec] = SPECS,
    checksums: dict[str, dict[str, dict[str, str]]] = CHECKSUMS,
) -> Path:
    """Make sure `tool` `version` is installed under `cache` and return the folder with its executables."""
    spec = specs[tool]
    if platform not in spec.assets:
        raise InstallError(f"BT-PLATFORM: no pinned {tool} {version} build for {platform}; supported: {SUPPORTED}")
    expected = checksums.get(tool, {}).get(version, {}).get(platform)
    if expected is None:
        raise InstallError(
            f"BT-UNPINNED: no SHA-256 is pinned for {tool} {version} on {platform}; "
            "add it to CHECKSUMS in scripts/bootstrap_tools.py from the publisher's checksum file"
        )
    folder = bin_dir(cache, tool, version, platform, specs)
    if is_installed(cache, tool, version, platform, specs):
        return folder
    url = spec.url.format(version=version, asset=spec.assets[platform])
    _log(f"downloading {tool} {version} from {url}")
    archive = download(url)
    actual = hashlib.sha256(archive).hexdigest()
    if actual != expected:
        raise InstallError(
            f"BT-CHECKSUM: the download for {tool} {version} on {platform} is not the pinned release "
            f"(expected {expected[:12]}..., got {actual[:12]}...); nothing was extracted"
        )
    cache.mkdir(parents=True, exist_ok=True)
    _prune_stale(cache)
    stage = Path(tempfile.mkdtemp(prefix=".tmp-", dir=cache))
    try:
        extract_archive(archive, stage)
        staged = stage / folder.relative_to(install_dir(cache, tool, version, platform))
        for name in spec.executables:
            if not _is_executable(staged / name):
                raise InstallError(
                    f"BT-ARCHIVE: the archive has no executable `{name}` where {tool} {version} keeps it"
                )
        final = install_dir(cache, tool, version, platform)
        try:
            os.rename(stage, final)
        except OSError as exc:
            if not is_installed(cache, tool, version, platform, specs):
                raise InstallError(
                    f"BT-INSTALL: could not move {tool} {version} to {final}: {exc}; remove that folder and try again"
                ) from exc
            # Another run, in another worktree, finished the same install first. Keep theirs.
    finally:
        shutil.rmtree(stage, ignore_errors=True)
    return folder


def install_all(
    cache: Path,
    pins: dict[str, str],
    platform: str,
    *,
    specs: dict[str, ToolSpec] = SPECS,
    checksums: dict[str, dict[str, dict[str, str]]] = CHECKSUMS,
) -> dict[str, Path]:
    """Install every tool in `specs` at the version `pins` names; returns tool -> folder with its executables."""
    if platform == "unsupported":
        raise InstallError(f"BT-PLATFORM: no pinned toolchain for this system; supported: {SUPPORTED}")
    folders: dict[str, Path] = {}
    for tool in specs:
        if tool not in pins:
            raise InstallError(f"BT-PINS: {tool} is not pinned in .tool-versions")
        folders[tool] = install_tool(tool, pins[tool], platform, cache, specs=specs, checksums=checksums)
    return folders


# --- command line ------------------------------------------------------------------


def _pins_or_fail(root: Path) -> dict[str, str]:
    pins = read_pins(root)
    if pins is None:
        raise InstallError(f"BT-PINS: .tool-versions is missing or unreadable under {root}")
    return pins


def _path_with(folders: dict[str, Path], current: str) -> str:
    return os.pathsep.join(
        [*(str(f) for f in folders.values()), current] if current else [str(f) for f in folders.values()]
    )


def cmd_where(root: Path) -> int:
    pins = _pins_or_fail(root)
    platform = detect_platform()
    if platform == "unsupported":
        raise InstallError(f"BT-PLATFORM: no pinned toolchain for this system; supported: {SUPPORTED}")
    cache = tools_dir()
    print(f"cache {cache}")
    missing = False
    for tool in SPECS:
        version = pins.get(tool, "?")
        if tool in pins and is_installed(cache, tool, version, platform):
            print(f"{tool} {version} {bin_dir(cache, tool, version, platform)}")
        else:
            missing = True
            print(f"{tool} {version} not installed")
    return 1 if missing else 0


def cmd_run(root: Path, command: list[str]) -> int:
    folders = install_all(tools_dir(), _pins_or_fail(root), detect_platform())
    env = dict(os.environ)
    env["PATH"] = _path_with(folders, env.get("PATH", ""))
    sys.stdout.flush()
    sys.stderr.flush()
    try:
        os.execvpe(command[0], command, env)
    except FileNotFoundError:
        print(f"BT-RUN: command not found: {command[0]}", file=sys.stderr)
        return 127
    except OSError as exc:
        print(f"BT-RUN: cannot run {command[0]}: {exc}", file=sys.stderr)
        return 126
    return 0  # not reached: exec replaced this process


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    command: list[str] = []
    if "--" in argv:
        split = argv.index("--")
        argv, command = argv[:split], argv[split + 1 :]
    parser = argparse.ArgumentParser(description="Install the pinned REX toolchain into a per-user cache")
    parser.add_argument("action", choices=["install", "env", "run", "where"])
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args(argv)
    root = args.root.resolve()
    try:
        if args.action == "run":
            if not command:
                parser.error("run needs a command: run -- <command> [arguments]")
            return cmd_run(root, command)
        if command:
            parser.error(f"`{args.action}` takes no command after --")
        if args.action == "where":
            return cmd_where(root)
        folders = install_all(tools_dir(), _pins_or_fail(root), detect_platform())
        if args.action == "env":
            print("export PATH=" + shlex.quote(_path_with(folders, "") + os.pathsep) + '"$PATH"')
            return 0
        pins = _pins_or_fail(root)
        for tool, folder in folders.items():
            print(f"{tool} {pins[tool]} {folder}")
        return 0
    except InstallError as exc:
        print(exc, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
