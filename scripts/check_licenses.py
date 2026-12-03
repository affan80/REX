#!/usr/bin/env python3
"""Dependency licence checker for REX (issue #23, hard rule 14).

Checks the licence of every dependency REX uses against the owner-approved policy in
`.github/dependency-review-config.yml` (allowed SPDX ids and documented per-package exceptions):

  Python packages    every installed distribution in the project environment (workspace packages included)
  JavaScript         `pnpm licenses list --json` for the root and every package that has a package.json
  Container images   every image in infrastructure/compose/compose.yaml, against a reviewed entry in
                     infrastructure/compose/image-licenses.yaml for exactly that version

  LIC-DISALLOWED  a known licence that the policy does not allow (GPL, AGPL, LGPL, SSPL, BUSL, ...), with no exception
  LIC-UNKNOWN     no usable licence information: missing, `UNKNOWN`, `LicenseRef-*`, not an SPDX expression
  LIC-IMAGE       an image has no reviewed entry for its version, an entry has no source, or an entry is unused
  LIC-TOOL        `pnpm` could not list the JavaScript licences
  LIC-NOTICE      the NOTICE file is missing or has no project name and copyright line

An SPDX expression passes if the policy allows it: `A OR B` needs one side allowed, `A AND B` needs both. An
exception is an exact package URL with a version (`pkg:pypi/name@1.0`, `pkg:npm/%40scope/name@2.0.0`,
`pkg:docker/org/image@tag`), documented with a reason and an issue in docs/security/dependency-licenses.md.

Python metadata without an SPDX expression is read from the `License` field if that is an SPDX id, else from
trove classifiers. "License :: OSI Approved :: BSD License" does not say which BSD licence, so it counts as unknown
unless the package is in OVERRIDES, where the licence text was read and recorded.

Output: '<what>: <CODE> <detail>' per finding; exit 1 if any, else 0.
Run (needs the project environment, `just setup`): uv run python scripts/check_licenses.py [--root DIR] [--skip-js]
"""

from __future__ import annotations

import argparse
import importlib.metadata as metadata
import json
import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import quote

import yaml
from license_expression import ExpressionError, get_license_index, get_spdx_licensing

CONFIG = ".github/dependency-review-config.yml"
COMPOSE = "infrastructure/compose/compose.yaml"
IMAGE_LICENSES = "infrastructure/compose/image-licenses.yaml"
IGNORED_DIRS = {"node_modules", ".venv", ".git", ".tools"}

# Licence text read by a person; used only when the metadata says "BSD License" and nothing more exact.
OVERRIDES = {
    "jinja2": "BSD-3-Clause",  # jinja2-3.1.6 licenses/LICENSE.txt: three conditions (retain, reproduce, no endorsement)
    "nodeenv": "BSD-3-Clause",  # nodeenv-1.12.0 licenses/LICENSE: the same three conditions
    "grimp": "BSD-2-Clause",  # grimp-3.20 licenses/LICENSE: two conditions (retain, reproduce); no endorsement clause
    "import-linter": "BSD-2-Clause",  # import_linter-2.17 licenses/LICENSE: the same two conditions
}
CLASSIFIERS = {
    "MIT License": "MIT",
    "Apache Software License": "Apache-2.0",
    "Mozilla Public License 2.0 (MPL 2.0)": "MPL-2.0",
    "Python Software Foundation License": "PSF-2.0",
    "ISC License (ISCL)": "ISC",
    "The Unlicense (Unlicense)": "Unlicense",
    "zlib/libpng License": "Zlib",
    "GNU General Public License v2 (GPLv2)": "GPL-2.0-only",
    "GNU General Public License v3 (GPLv3)": "GPL-3.0-only",
    "GNU Affero General Public License v3": "AGPL-3.0-only",
    "GNU Lesser General Public License v2 (LGPLv2)": "LGPL-2.0-only",
    "GNU Lesser General Public License v3 (LGPLv3)": "LGPL-3.0-only",
}
# Older spellings that npm and Python metadata still use.
ALIASES = {
    "GPL-2.0": "GPL-2.0-only",
    "GPL-3.0": "GPL-3.0-only",
    "LGPL-2.1": "LGPL-2.1-only",
    "LGPL-3.0": "LGPL-3.0-only",
    "AGPL-3.0": "AGPL-3.0-only",
    "GPL-2.0+": "GPL-2.0-or-later",
    "GPL-3.0+": "GPL-3.0-or-later",
}
LICENSING = get_spdx_licensing()
KNOWN_IDS = {
    entry["spdx_license_key"]
    for entry in get_license_index()
    if entry.get("spdx_license_key") and not entry["spdx_license_key"].startswith("LicenseRef-")
}


class Report:
    def __init__(self) -> None:
        self.lines: list[str] = []

    def __call__(self, what: str, code: str, detail: str) -> None:
        self.lines.append(f"{what}: {code} {detail}")


class Policy:
    def __init__(self, allowed: set[str], exceptions: set[str]) -> None:
        self.allowed = {a.lower() for a in allowed}
        self.exceptions = {e.lower() for e in exceptions}

    def excepted(self, purl: str) -> bool:
        return purl.lower() in self.exceptions

    def judge(self, expression: str | None) -> bool | None:
        """True if allowed, False if a known licence the policy does not allow, None if unknown."""
        if not expression or not expression.strip():
            return None
        text = re.sub(r"[A-Za-z0-9.+-]+", lambda m: ALIASES.get(m.group(0), m.group(0)), expression)
        try:
            tree = LICENSING.parse(text)
        except ExpressionError, ValueError, AttributeError, TypeError:
            return None
        return self._walk(tree) if tree is not None else None

    def _walk(self, node: object) -> bool | None:
        name = type(node).__name__
        if name in {"AND", "OR"}:
            results = [self._walk(arg) for arg in node.args]  # type: ignore[attr-defined]
            if name == "AND":
                if any(r is False for r in results):
                    return False
                return None if any(r is None for r in results) else True
            if any(r is True for r in results):
                return True
            return None if any(r is None for r in results) else False
        if name == "LicenseWithExceptionSymbol":
            return self._walk(node.license_symbol)  # type: ignore[attr-defined]
        key = str(getattr(node, "key", node))
        if key not in KNOWN_IDS:
            return None
        return key.lower() in self.allowed


def load_policy(root: Path) -> Policy:
    data = yaml.safe_load((root / CONFIG).read_text(encoding="utf-8"))
    return Policy(set(data.get("allow-licenses") or []), set(data.get("allow-dependencies-licenses") or []))


# --- Python ---------------------------------------------------------------------------------------------


def normalise(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def python_expression(meta: metadata.PackageMetadata, name: str, policy: Policy) -> str | None:
    expression = meta.get("License-Expression")
    if expression:
        return expression
    field = (meta.get("License") or "").strip()
    if field and "\n" not in field and policy.judge(field) is not None:
        return field
    classifiers = [c.split(" :: ", 2)[-1] for c in meta.get_all("Classifier") or [] if c.startswith("License ::")]
    mapped = [CLASSIFIERS.get(c) for c in classifiers if c != "OSI Approved"]
    if classifiers and all(mapped):
        return " AND ".join(str(m) for m in mapped)
    if classifiers and "BSD License" in classifiers and normalise(name) in OVERRIDES and len(classifiers) == 1:
        return OVERRIDES[normalise(name)]
    return None


def check_python(site: str | None, policy: Policy, report: Report) -> None:
    dists = metadata.distributions(path=[site]) if site else metadata.distributions()
    seen: set[tuple[str, str]] = set()
    for dist in dists:
        try:
            meta = dist.metadata
            name, version = meta["Name"] or "", dist.version or ""
            if not name or (normalise(name), version) in seen:
                continue
            seen.add((normalise(name), version))
            expression = python_expression(meta, name, policy)
        except Exception as exc:  # a corrupt METADATA file is a finding, not a crash
            folder = Path(str(getattr(dist, "_path", "?"))).name  # not dist.name: that reads the broken file again
            report(f"python:{folder}", "LIC-UNKNOWN", f"metadata cannot be read ({type(exc).__name__})")
            continue
        verdict(policy, report, f"python:{name}=={version}", f"pkg:pypi/{normalise(name)}@{version}", expression)


# --- JavaScript -----------------------------------------------------------------------------------------


def package_dirs(root: Path) -> list[Path]:
    return sorted(p.parent for p in root.rglob("package.json") if not IGNORED_DIRS & set(p.relative_to(root).parts))


def check_javascript(root: Path, policy: Policy, report: Report) -> None:
    for directory in package_dirs(root):
        label = directory.relative_to(root).as_posix() or "."
        manifest = (
            json.loads((directory / "package.json").read_text(encoding="utf-8") or "{}")
            if (directory / "package.json").is_file()
            else {}
        )
        wants = manifest.get("dependencies") or manifest.get("devDependencies") or manifest.get("optionalDependencies")
        if wants and not (directory / "node_modules").is_dir():
            report(f"js:{label}", "LIC-TOOL", "dependencies are not installed; run `just setup`")
            continue
        try:
            proc = subprocess.run(
                ["pnpm", "licenses", "list", "--json"],
                cwd=directory,
                capture_output=True,
                text=True,
                timeout=300,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            report(f"js:{label}", "LIC-TOOL", f"could not run pnpm: {type(exc).__name__}")
            continue
        if proc.returncode != 0:
            report(f"js:{label}", "LIC-TOOL", f"pnpm licenses failed with exit code {proc.returncode}")
            continue
        try:
            groups = json.loads(proc.stdout)
            if not isinstance(groups, dict):
                raise ValueError("not an object")
        except ValueError:
            report(f"js:{label}", "LIC-TOOL", "pnpm licenses printed something that is not JSON")
            continue
        for expression, packages in groups.items():
            for package in packages if isinstance(packages, list) else []:
                name = str(package.get("name", "?"))
                scope, _, rest = name.partition("/") if name.startswith("@") else ("", "", name)
                for version in package.get("versions") or ["?"]:
                    purl = f"pkg:npm/{quote(scope, safe='')}/{rest}@{version}" if scope else f"pkg:npm/{name}@{version}"
                    verdict(policy, report, f"js:{name}@{version}", purl, expression)


# --- container images -----------------------------------------------------------------------------------


def compose_images(root: Path) -> dict[str, str]:
    data = yaml.safe_load((root / COMPOSE).read_text(encoding="utf-8")) if (root / COMPOSE).is_file() else {}
    found: dict[str, str] = {}
    for service in (data.get("services") or {}).values():
        image = str(service.get("image", ""))
        if image:
            ref = image.split("@", 1)[0]
            repo, _, tag = ref.rpartition(":") if ":" in ref.rsplit("/", 1)[-1] else (ref, "", "latest")
            found[repo] = tag
    return found


def check_images(root: Path, policy: Policy, report: Report) -> None:
    images = compose_images(root)
    if not images:
        return
    try:
        rows = (yaml.safe_load((root / IMAGE_LICENSES).read_text(encoding="utf-8")) or {}).get("images") or []
    except OSError, yaml.YAMLError:
        rows = []
    by_image = {str(r.get("image")): r for r in rows if isinstance(r, dict)}
    for repo, tag in sorted(images.items()):
        what = f"image:{repo}:{tag}"
        row = by_image.get(repo)
        if row is None:
            report(what, "LIC-IMAGE", f"no reviewed licence entry in {IMAGE_LICENSES}")
        elif str(row.get("version")) != tag:
            report(
                what,
                "LIC-IMAGE",
                f"the licence was reviewed for version {row.get('version')}, but the stack uses {tag}: review it again",
            )
        elif not row.get("source"):
            report(what, "LIC-IMAGE", "the entry has no source saying where the licence was read")
        else:
            verdict(policy, report, what, f"pkg:docker/{repo}@{tag}", str(row.get("license", "")))
    for repo in sorted(set(by_image) - set(images)):
        report(f"image:{repo}", "LIC-IMAGE", f"{IMAGE_LICENSES} has an entry for an image the stack does not use")


# --- NOTICE ---------------------------------------------------------------------------------------------


def check_notice(root: Path, report: Report) -> None:
    try:
        lines = [line.strip() for line in (root / "NOTICE").read_text(encoding="utf-8").splitlines() if line.strip()]
    except OSError:
        report("NOTICE", "LIC-NOTICE", "the NOTICE file is missing")
        return
    if not lines or lines[0] != "REX":
        report("NOTICE", "LIC-NOTICE", "the first line must be the project name, REX")
    if not any(re.match(r"Copyright (\(c\) )?\d{4}(-\d{4})? \S", line) for line in lines):
        report("NOTICE", "LIC-NOTICE", "there is no `Copyright <year> <owner>` line")


# --------------------------------------------------------------------------------------------------------


def verdict(policy: Policy, report: Report, what: str, purl: str, expression: str | None) -> None:
    result = policy.judge(expression)
    if result is True or policy.excepted(purl):
        return
    if result is None:
        report(what, "LIC-UNKNOWN", f"no usable licence information ({expression!r}); {purl}")
    else:
        report(what, "LIC-DISALLOWED", f"{expression} is not allowed by the policy; {purl}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="REX dependency licence checker")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument(
        "--site-packages", help="read Python packages from this directory instead of the running environment"
    )
    parser.add_argument("--skip-js", action="store_true", help="do not check JavaScript packages")
    args = parser.parse_args(argv)
    root = args.root.resolve()
    report = Report()
    policy = load_policy(root)
    check_python(args.site_packages, policy, report)
    if not args.skip_js:
        check_javascript(root, policy, report)
    check_images(root, policy, report)
    check_notice(root, report)
    if report.lines:
        print("\n".join(report.lines))
        return 1
    print("licences OK: Python, JavaScript, container images and NOTICE")
    return 0


if __name__ == "__main__":
    sys.exit(main())
