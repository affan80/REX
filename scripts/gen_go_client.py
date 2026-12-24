#!/usr/bin/env python3
"""Generate packages/cli/internal/client/client.go from docs/api/openapi.json (issue #269).

The CLI's client.go header claimed it was generated from the OpenAPI document, but the
generator did not exist and the document did not even contain the artifacts/evidence
routes — the drift that left every CLI command 404-ing against the real API. This makes
the claim true: every (path, method) pair in the published contract becomes a typed Go
method, and a stale client.go is a plain diff:

  gen_go_client.py            rewrite packages/cli/internal/client/client.go
  gen_go_client.py --check    exit 1 if client.go is missing or differs (GO-CLIENT-STALE)

Standard library only. The output is deterministic (fixed section order, methods sorted
by path then HTTP method, gofmt-shaped indentation), so regeneration never churns.

Run: uv run python scripts/gen_go_client.py [--root DIR] [--check]
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

CLIENT = Path("packages") / "cli" / "internal" / "client" / "client.go"

HEADER = (
    "// Package client is the generated Go API client for REX (ADR-0006 condition 2).\n"
    "// Generated from docs/api/openapi.json by scripts/gen_go_client.py.\n"
    "// DO NOT EDIT BY HAND. Run `just gen-go-client` to regenerate.\n"
    "package client\n"
    "\n"
    "import (\n"
    '\t"fmt"\n'
    '\t"io"\n'
    '\t"net/http"\n'
    ")\n"
    "\n"
    "// Client is the REX API client. It is generated from the OpenAPI document.\n"
    "type Client struct {\n"
    "\tBaseURL string\n"
    "\tToken   string\n"
    "\tHTTP    *http.Client\n"
    "}\n"
    "\n"
    "// New creates a new API client.\n"
    "func New(baseURL, token string) *Client {\n"
    "\treturn &Client{\n"
    "\t\tBaseURL: baseURL,\n"
    "\t\tToken:   token,\n"
    "\t\tHTTP:    http.DefaultClient,\n"
    "\t}\n"
    "}\n"
    "\n"
    "// request is one generated API call: method + path plus the optional body,\n"
    "// content type, fixed content length and extra headers the contract declares.\n"
    "type request struct {\n"
    "\tmethod        string\n"
    "\tpath          string\n"
    "\tbody          io.Reader\n"
    "\tcontentType   string\n"
    "\tcontentLength int64 // -1: leave unset (streaming bodies pass the real size)\n"
    "\theaders       map[string]string\n"
    "}\n"
    "\n"
    "// do sends one request and returns the response body.\n"
    "func (c *Client) do(r request) ([]byte, error) {\n"
    "\turl := c.BaseURL + r.path\n"
    "\treq, err := http.NewRequest(r.method, url, r.body)\n"
    "\tif err != nil {\n"
    '\t\treturn nil, fmt.Errorf("cannot create request: %w", err)\n'
    "\t}\n"
    '\tif c.Token != "" {\n'
    '\t\treq.Header.Set("Authorization", "Bearer "+c.Token)\n'
    "\t}\n"
    "\tif r.body != nil {\n"
    "\t\t// JSON in, JSON out: without the content type the API answers 422\n"
    "\t\t// invalid_request to every POST (the authz conformance suite found it).\n"
    "\t\tcontentType := r.contentType\n"
    '\t\tif contentType == "" {\n'
    '\t\t\tcontentType = "application/json"\n'
    "\t\t}\n"
    '\t\treq.Header.Set("Content-Type", contentType)\n'
    "\t}\n"
    "\tif r.contentLength >= 0 {\n"
    "\t\treq.ContentLength = r.contentLength\n"
    "\t}\n"
    "\tfor key, value := range r.headers {\n"
    "\t\treq.Header.Set(key, value)\n"
    "\t}\n"
    "\tresp, err := c.HTTP.Do(req)\n"
    "\tif err != nil {\n"
    '\t\treturn nil, fmt.Errorf("request failed: %w", err)\n'
    "\t}\n"
    "\tdefer resp.Body.Close()\n"
    "\tpayload, err := io.ReadAll(resp.Body)\n"
    "\tif err != nil {\n"
    '\t\treturn nil, fmt.Errorf("cannot read response: %w", err)\n'
    "\t}\n"
    "\tif resp.StatusCode >= http.StatusBadRequest {\n"
    "\t\t// Non-2xx is an error for every CLI command: the body (the API's code/message\n"
    "\t\t// envelope or the JSONResponse detail) is attached verbatim.\n"
    '\t\treturn nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, payload)\n'
    "\t}\n"
    "\treturn payload, nil\n"
    "}\n"
)

# Bare CRUD verbs get the (singularized) tag prefix so names stay meaningful:
# notes_list -> ListNotes, notes_create -> CreateNote, artifacts_list_evidence -> ListEvidence.
BARE_VERBS = {"list", "create", "read", "update", "delete"}


def singular(tag: str) -> str:
    if tag.endswith("ies") and len(tag) > 4:
        return tag[:-3] + "y"
    if tag.endswith("s") and len(tag) > 3:
        return tag[:-1]
    return tag


def pascal(parts: list[str]) -> str:
    return "".join(word.capitalize() for word in parts)


def method_name(operation_id: str) -> str:
    """artifacts_upload_artifact -> UploadArtifact; notes_list -> ListNotes."""
    segments = operation_id.split("_")
    tag, rest = segments[0], segments[1:]
    if rest and rest[0] in BARE_VERBS:
        return pascal([rest[0], singular(tag)] + rest[1:])
    return pascal(rest)


def go_arg(name: str) -> str:
    """A contract parameter name -> Go camelCase argument (project_id -> projectID).

    Header parameters arrive kebab-case (x-rex-artifact-id); the x-rex- prefix is
    stripped and the remainder camelCased, so the argument is artifactID.
    """
    normalized = name.replace("-", "_")
    if normalized.startswith("x_rex_"):
        normalized = normalized[len("x_rex_") :]
    words = [word for word in normalized.split("_") if word]
    if len(words) > 1 and words[-1] == "id":
        pascal_head = "".join(word.capitalize() for word in words[:-1])
        return pascal_head[:1].lower() + pascal_head[1:] + "ID"
    if words[-1] == "id":
        return "idID"
    pascal_name = "".join(word.capitalize() for word in words)
    return pascal_name[:1].lower() + pascal_name[1:]


def go_path(path: str) -> str:
    return re.sub(r"\{([a-z_]+)\}", "%s", path)


def emit_fields(fields: list[tuple[str, str]], indent: str) -> list[str]:
    """gofmt-stable struct-literal lines: `key:` padded so values align."""
    width = max(len(key) for key, _ in fields)
    return [indent + key + ":" + " " * (width - len(key) + 1) + value + "," for key, value in fields]


def path_expr(path: str, path_params: list[str]) -> str:
    """A Go expression producing the request path (query params handled separately)."""
    if not path_params:
        return '"' + path + '"'
    sprintf_args = ", ".join(go_arg(p) for p in path_params)
    return 'fmt.Sprintf("' + go_path(path) + '", ' + sprintf_args + ")"


def render(doc: dict) -> str:
    operations: list[tuple[str, str, dict]] = []
    for path, methods in sorted(doc["paths"].items()):
        for method, operation in methods.items():
            if method.lower() in {"get", "post", "put", "delete", "patch"}:
                operations.append((path, method.upper(), operation))
    operations.sort(key=lambda item: (item[0], item[1]))

    needs_query = any(
        any(p["in"] == "query" for p in operation.get("parameters", [])) for _, _, operation in operations
    )
    header = HEADER
    if needs_query:
        header = header.replace('\t"net/http"\n', '\t"net/http"\n\t"net/url"\n')

    lines: list[str] = [header]  # header ends with a newline; methods follow after one blank line
    for path, method, operation in operations:
        params = operation.get("parameters", [])
        path_params = [p["name"] for p in params if p["in"] == "path"]
        header_params = [p["name"] for p in params if p["in"] == "header"]
        query_params = [p["name"] for p in params if p["in"] == "query"]

        body = operation.get("requestBody", {}).get("content", {})
        body_type = "none"
        if "application/octet-stream" in body:
            body_type = "octet-stream"
        elif "application/json" in body:
            body_type = "json"

        args: list[str] = [f"{go_arg(name)} string" for name in path_params]
        if body_type == "json":
            args.append("body io.Reader")
        elif body_type == "octet-stream":
            args.append("body io.Reader")
            args.append("contentLength int64")
        args.extend(f"{go_arg(name)} string" for name in header_params)
        args.extend(f"{go_arg(name)} string" for name in query_params)

        name = method_name(operation["operationId"])
        summary = str(operation.get("summary") or name).rstrip(".")
        lines.append("// " + name + " " + summary + " (generated from the OpenAPI path " + path + ").")
        lines.append("func (c *Client) " + name + "(" + ", ".join(args) + ") ([]byte, error) {")
        if query_params:
            lines.append("\tpath := " + path_expr(path, path_params))
            lines.append("\tquery := url.Values{}")
            for param in query_params:
                arg = go_arg(param)
                lines.append("\tif " + arg + ' != "" {')
                lines.append('\t\tquery.Add("' + param + '", ' + arg + ")")
                lines.append("\t}")
            lines.append("\tif len(query) > 0 {")
            lines.append('\t\tpath += "?" + query.Encode()')
            lines.append("\t}")
        fields: list[tuple[str, str]] = [("method", '"' + method + '"')]
        if query_params:
            fields.append(("path", "path"))
        else:
            fields.append(("path", path_expr(path, path_params)))
        if body_type == "octet-stream":
            fields.append(("body", "body"))
            fields.append(("contentType", '"application/octet-stream"'))
            fields.append(("contentLength", "contentLength"))
        elif body_type == "json":
            fields.append(("body", "body"))
            fields.append(("contentLength", "-1"))
        else:
            fields.append(("body", "nil"))
            fields.append(("contentLength", "-1"))
        lines.append("\treturn c.do(request{")
        lines.extend(emit_fields(fields, "\t\t"))
        if header_params:
            lines.append("\t\theaders: map[string]string{")
            # gofmt aligns VALUES; the colon sits directly on the (quoted) key.
            max_key_col = max(len('"' + param + '":') for param in header_params)
            for param in header_params:
                lines.append("\t\t\t" + ('"' + param + '":').ljust(max_key_col) + " " + go_arg(param) + ",")
            lines.append("\t\t},")
        lines.append("\t})")
        lines.append("}")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--check", action="store_true", help="fail if client.go is stale")
    args = parser.parse_args(argv)
    doc_path = args.root / "docs" / "api" / "openapi.json"
    target = args.root / CLIENT
    doc = json.loads(doc_path.read_text(encoding="utf-8"))
    text = render(doc)
    if args.check:
        current = target.read_text(encoding="utf-8") if target.is_file() else None
        if current != text:
            print(f"GO-CLIENT-STALE: {CLIENT} is missing or out of date; run `just gen-go-client`", file=sys.stderr)
            return 1
        print(f"go client OK: {CLIENT}")
        return 0
    target.write_text(text, encoding="utf-8")
    print(f"wrote {target.relative_to(args.root)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
