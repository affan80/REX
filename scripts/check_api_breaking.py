#!/usr/bin/env python3
"""Breaking-change policy for the public API document (issue #86, docs/architecture/versioning.md). Standard library only.

Compares docs/api/openapi.json with the copy on the base branch (`origin/$GITHUB_BASE_REF`, default `origin/dev`).
Findings:

  API-BREAKING  a request or response that worked would stop working, and the API major was not raised. Requests
                break when they get stricter (a new required field or parameter, a removed field, a narrower type,
                enum, length or range); responses break when they get looser or lose something (a removed field or
                operation, a field no longer required, a changed type or format, a new enum value).
  API-VERSION   `info.version` went down, or the contract changed (anything but descriptions, summaries, titles and
                examples) without raising it. A breaking change needs a new major; an additive one a higher minor.

Additive changes are allowed: new paths and operations, new optional parameters and request fields, new response
fields and statuses. Removing a documented error response is not breaking. A composite schema (`anyOf`, `oneOf`,
`allOf`) is compared branch by branch and a different number of branches counts as breaking: the check errs towards
failing. Only local `$ref`s are followed.

If the baseline cannot be read the check fails (exit 2); it never passes silently. A document that does not exist on
the base branch yet is the first publication and passes.

Exit codes: 0 fine, 1 findings, 2 the check could not run.
Run (CI, through `just guards`): python3 scripts/check_api_breaking.py [--root DIR] [--base-ref REF | --old FILE]
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

DOC = "docs/api/openapi.json"
METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")
ANNOTATIONS = {"description", "summary", "title", "example", "examples", "externalDocs"}
NAME_MAPS = {"properties", "schemas", "paths", "responses", "content"}  # their keys are names, not keywords
MIN_KEYS = ("minimum", "exclusiveMinimum", "minLength", "minItems", "minProperties")
MAX_KEYS = ("maximum", "exclusiveMaximum", "maxLength", "maxItems", "maxProperties")
Json = dict[str, Any]


class BaselineError(Exception):
    """The document on the base branch could not be read."""


def resolve(doc: Json, node: Any, trail: tuple[str, ...] = ()) -> tuple[Any, tuple[str, ...]]:
    """Follow local `$ref`s. Returns the target and the chain of refs followed (to stop cycles)."""
    while isinstance(node, dict) and isinstance(node.get("$ref"), str):
        ref = node["$ref"]
        if not ref.startswith("#/") or ref in trail:
            return {}, trail
        target: Any = doc
        for part in ref[2:].split("/"):
            target = target.get(part.replace("~1", "/").replace("~0", "~"), {}) if isinstance(target, dict) else {}
        node, trail = target, (*trail, ref)
    return node, trail


def kinds(value: Any) -> set[str]:
    return set(value) if isinstance(value, list) else {value} if isinstance(value, str) else set()


class Differ:
    def __init__(self, old: Json, new: Json) -> None:
        self.old, self.new = old, new
        self.out: list[str] = []
        self.seen: set[tuple[tuple[str, ...], tuple[str, ...], str]] = set()

    def add(self, where: str, what: str) -> None:
        self.out.append(f"{where}: {what}")

    def schema(
        self, o: Any, n: Any, side: str, where: str, o_trail: tuple[str, ...] = (), n_trail: tuple[str, ...] = ()
    ) -> None:
        """`side` is "request" (the client sends it) or "response" (the client receives it)."""
        o, o_trail = resolve(self.old, o, o_trail)
        n, n_trail = resolve(self.new, n, n_trail)
        if not isinstance(o, dict) or not isinstance(n, dict) or not o:
            return
        key = (o_trail, n_trail, side + where)
        if o_trail and key in self.seen:
            return
        self.seen.add(key)
        request = side == "request"

        o_types, n_types = kinds(o.get("type")), kinds(n.get("type"))
        if o_types and n_types and ((request and not o_types <= n_types) or (not request and not n_types <= o_types)):
            self.add(where, f"type changed from {sorted(o_types)} to {sorted(n_types)}")
        o_format, n_format = o.get("format"), n.get("format")
        if (request and n_format and n_format != o_format) or (not request and o_format and n_format != o_format):
            self.add(where, f"format changed from {o_format!r} to {n_format!r}")
        o_enum, n_enum = o.get("enum"), n.get("enum")
        if request and n_enum is not None and (o_enum is None or set(map(str, o_enum)) - set(map(str, n_enum))):
            self.add(where, "enum narrowed for requests")
        if not request and o_enum is not None and n_enum is not None and set(map(str, n_enum)) - set(map(str, o_enum)):
            self.add(where, "enum value added to a response")
        self.limits(o, n, request, where)

        for name in ("anyOf", "oneOf", "allOf"):
            if name in o or name in n:
                o_branches, n_branches = o.get(name, []), n.get(name, [])
                if len(o_branches) != len(n_branches):
                    self.add(where, f"{name} changed")
                    continue
                for index, (ob, nb) in enumerate(zip(o_branches, n_branches, strict=True)):
                    self.schema(ob, nb, side, f"{where}.{name}[{index}]", o_trail, n_trail)

        if isinstance(o.get("items"), dict):
            if isinstance(n.get("items"), dict):
                self.schema(o["items"], n["items"], side, f"{where}[]", o_trail, n_trail)
            else:
                self.add(where, "array items removed")

        o_props, n_props = o.get("properties") or {}, n.get("properties") or {}
        for name, o_prop in o_props.items():
            if name not in n_props:
                self.add(where, f"property {name!r} removed")
            else:
                self.schema(o_prop, n_props[name], side, f"{where}.{name}", o_trail, n_trail)
        o_req, n_req = set(o.get("required") or []), set(n.get("required") or [])
        if request:
            for name in sorted(n_req - o_req):
                self.add(where, f"property {name!r} is now required")
        else:
            for name in sorted(o_req - n_req):
                if name in n_props:
                    self.add(where, f"property {name!r} is no longer always present")

    def limits(self, o: Json, n: Json, request: bool, where: str) -> None:
        for key in MIN_KEYS + MAX_KEYS:
            low = key in MIN_KEYS
            before, after = o.get(key), n.get(key)
            if request:  # stricter is breaking: a higher minimum, a lower maximum, a bound that was not there
                tighter = after is not None and (before is None or (after > before if low else after < before))
            else:  # looser is breaking: a lower minimum, a higher maximum, a bound that went away
                tighter = before is not None and (after is None or (after < before if low else after > before))
            if tighter:
                self.add(where, f"{key} changed from {before} to {after}")
        if request and n.get("pattern") and n.get("pattern") != o.get("pattern"):
            self.add(where, "pattern changed")

    def parameters(self, o_op: Json, n_op: Json, o_item: Json, n_item: Json, where: str) -> None:
        def collect(doc: Json, item: Json, op: Json) -> dict[tuple[str, str], Json]:
            found: dict[tuple[str, str], Json] = {}
            for raw in [*(item.get("parameters") or []), *(op.get("parameters") or [])]:
                param, _ = resolve(doc, raw)
                if isinstance(param, dict) and "name" in param:
                    found[(str(param.get("in")), str(param["name"]))] = param
            return found

        old, new = collect(self.old, o_item, o_op), collect(self.new, n_item, n_op)
        for key, o_param in old.items():
            if key not in new:
                self.add(where, f"parameter {key[1]!r} ({key[0]}) removed")
                continue
            if new[key].get("required") and not o_param.get("required"):
                self.add(where, f"parameter {key[1]!r} ({key[0]}) is now required")
            self.schema(o_param.get("schema"), new[key].get("schema"), "request", f"{where} parameter {key[1]}")
        for key, param in new.items():
            if key not in old and param.get("required"):
                self.add(where, f"new required parameter {key[1]!r} ({key[0]})")

    def body(self, o_op: Json, n_op: Json, where: str) -> None:
        o_body, _ = resolve(self.old, o_op.get("requestBody"))
        n_body, _ = resolve(self.new, n_op.get("requestBody"))
        if o_body and not n_body:
            self.add(where, "request body removed")
        elif n_body and not o_body:
            if n_body.get("required"):
                self.add(where, "a required request body was added")
        elif o_body and n_body:
            if n_body.get("required") and not o_body.get("required"):
                self.add(where, "request body is now required")
            self.content(o_body, n_body, "request", f"{where} request")

    def content(self, o: Json, n: Json, side: str, where: str) -> None:
        o_content, n_content = o.get("content") or {}, n.get("content") or {}
        for media, o_media in o_content.items():
            if media not in n_content:
                self.add(where, f"media type {media} removed")
            else:
                self.schema(
                    (o_media or {}).get("schema"), (n_content[media] or {}).get("schema"), side, f"{where} {media}"
                )

    def responses(self, o_op: Json, n_op: Json, where: str) -> None:
        o_resp, n_resp = o_op.get("responses") or {}, n_op.get("responses") or {}
        for status, o_raw in o_resp.items():
            if status not in n_resp:
                if status[:1] in ("2", "3"):
                    self.add(where, f"response {status} removed")
                continue
            o_one, _ = resolve(self.old, o_raw)
            n_one, _ = resolve(self.new, n_resp[status])
            self.content(o_one, n_one, "response", f"{where} response {status}")

    def run(self) -> list[str]:
        new_paths = self.new.get("paths") or {}
        for path, o_item in (self.old.get("paths") or {}).items():
            n_item = new_paths.get(path)
            if n_item is None:
                self.add(path, "path removed")
                continue
            for method in METHODS:
                if method not in o_item:
                    continue
                where = f"{method.upper()} {path}"
                if method not in n_item:
                    self.add(where, "operation removed")
                    continue
                self.parameters(o_item[method], n_item[method], o_item, n_item, where)
                self.body(o_item[method], n_item[method], where)
                self.responses(o_item[method], n_item[method], where)
        return self.out


def breaking_changes(old: Json, new: Json) -> list[str]:
    return Differ(old, new).run()


def strip(node: Any, names: bool = False) -> Any:
    """The contract without prose: drops annotations, but never a property that happens to be called `title`."""
    if isinstance(node, dict):
        return {key: strip(value, key in NAME_MAPS) for key, value in node.items() if names or key not in ANNOTATIONS}
    if isinstance(node, list):
        return [strip(item) for item in node]
    return node


def contract(doc: Json) -> Json:
    copy = json.loads(json.dumps(doc))
    copy.get("info", {}).pop("version", None)
    return strip(copy)


def version_of(doc: Json) -> tuple[int, int, int]:
    match = re.match(r"(\d+)\.(\d+)\.(\d+)", str(doc.get("info", {}).get("version", "")))
    if not match:
        raise ValueError("info.version must be MAJOR.MINOR.PATCH")
    return int(match[1]), int(match[2]), int(match[3])


def git(root: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["git", *args], cwd=root, capture_output=True, text=True, check=False)


def git_baseline(root: Path, ref: str) -> Json | None:
    if git(root, "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}").returncode != 0:
        remote, _, branch = ref.partition("/")
        fetched = git(root, "fetch", "--no-tags", "--depth=1", remote, f"+refs/heads/{branch}:refs/remotes/{ref}")
        if (
            fetched.returncode != 0
            or git(root, "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}").returncode != 0
        ):
            raise BaselineError(f"cannot find {ref} (git fetch failed: {fetched.stderr.strip()[:200]})")
    shown = git(root, "show", f"{ref}:{DOC}")
    if shown.returncode != 0:
        if git(root, "cat-file", "-e", f"{ref}:{DOC}").returncode != 0:
            return None  # not on the base branch yet: the first publication
        raise BaselineError(f"cannot read {DOC} at {ref}: {shown.stderr.strip()[:200]}")
    try:
        loaded = json.loads(shown.stdout)
    except json.JSONDecodeError as error:
        raise BaselineError(f"{DOC} at {ref} is not JSON: {error}") from error
    return loaded if isinstance(loaded, dict) else None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--base-ref", default=f"origin/{os.environ.get('GITHUB_BASE_REF') or 'dev'}")
    parser.add_argument("--old", type=Path, help="compare with this file instead of the base branch (tests)")
    parser.add_argument("--first-publication-ok", action="store_true", help="with --old: a missing file is fine")
    args = parser.parse_args(argv)
    try:
        new = json.loads((args.root / DOC).read_text(encoding="utf-8"))
        if args.old is not None:
            if args.old.is_file():
                old: Json | None = json.loads(args.old.read_text(encoding="utf-8"))
            elif args.first_publication_ok:
                old = None
            else:
                raise BaselineError(f"{args.old} does not exist")
        else:
            old = git_baseline(args.root, args.base_ref)
        if old is None:
            print(f"api OK: {DOC} is new on the base branch (first publication)")
            return 0
        old_version, new_version = version_of(old), version_of(new)
    except (OSError, ValueError, BaselineError) as error:
        print(f"check_api_breaking: cannot run: {error}", file=sys.stderr)
        return 2

    findings: list[str] = []
    breaking = breaking_changes(old, new)
    if new_version < old_version:
        findings.append(
            f"API-VERSION info.version went down: {'.'.join(map(str, old_version))} -> {'.'.join(map(str, new_version))}"
        )
    elif breaking and new_version[0] <= old_version[0]:
        findings += [f"API-BREAKING {item} (raise the API major, or make the change additive)" for item in breaking]
    elif contract(old) != contract(new) and new_version == old_version:
        findings.append(
            "API-VERSION the contract changed but info.version did not: raise the minor (additive) or major (breaking)"
        )
    for item in findings:
        print(item)
    if findings:
        return 1
    print(
        f"api OK: {DOC} {'.'.join(map(str, old_version))} -> {'.'.join(map(str, new_version))}, {len(breaking)} breaking"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
