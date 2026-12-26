"""A 2xx from a write endpoint implies the write is committed (issue #93 finding).

FastAPI 0.106+ runs the exit code of yield dependencies — here the
``engine.begin()`` commit in ``notes.scoped`` — AFTER the response bytes are
sent. A write handler that relies on that implicit commit answers 201 before
its row is durable, so a client that writes and reads again immediately (the
authz-conformance Go leg does exactly that over a keep-alive connection)
reads the pre-commit snapshot: a real 404 on a note the same client just
created, observed in CI under load.

The fix is structural and therefore pinned structurally: every write handler
commits explicitly before returning, and the dependency documents why. The
race itself is timing-dependent and cannot be asserted deterministically in
a test — it fired as the flaky gate failure in the Compose lane — so the
guard asserts the invariant's shape instead.

The artifacts upload (#77) is not transaction-wrapped (engine.connect() plus
broker/storage side effects), and the evidence list transaction is
read-only, so there is nothing to pin there.
"""

from __future__ import annotations

import ast
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
NOTES = REPO / "services" / "api" / "src" / "rex_api" / "notes.py"


def module_tree() -> ast.Module:
    return ast.parse(NOTES.read_text(encoding="utf-8"))


def find_router_function(tree: ast.Module, name: str) -> ast.AsyncFunctionDef:
    """The nested route function `name` inside notes_router, with its decorator."""
    for node in ast.walk(tree):
        if isinstance(node, ast.AsyncFunctionDef) and node.name == name and node.decorator_list:
            return node
    raise AssertionError(f"route function {name!r} not found in {NOTES}")


def test_the_notes_create_route_commits_before_returning() -> None:
    create = find_router_function(module_tree(), "create")
    body = create.body
    assert len(body) >= 2, "the create handler must write, commit, then return"
    final, before = body[-1], body[-2]
    assert isinstance(final, ast.Return), "the create handler must end with a return"
    assert (
        isinstance(before, ast.Expr)
        and isinstance(before.value, ast.Await)
        and isinstance(before.value.value, ast.Call)
    ), "the statement before the return must be an await expression (the commit)"
    call = before.value.value
    assert isinstance(call.func, ast.Attribute) and call.func.attr == "commit", (
        "the create handler must `await connection.commit()` immediately before returning: FastAPI "
        "finishes yield-dependency transactions after the response is sent, so the handler "
        "commits explicitly to make a 2xx imply the write is durable"
    )


def test_the_scoped_dependency_documents_the_commit_timing() -> None:
    """The dependency carries the explanation, so the next reader does not
    reintroduce the implicit-commit shape."""
    text = NOTES.read_text(encoding="utf-8")
    for needle in (
        "FastAPI (0.106+) runs the exit code of yield dependencies",
        "write handler therefore commits explicitly",
        "must never observe the pre-commit snapshot",
    ):
        assert needle in text, f"the commit-timing rationale is missing: {needle!r}"


def transaction_sites(api_dir: Path) -> list[str]:
    sites: list[str] = []
    for path in sorted(api_dir.glob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.AsyncWith):
                for item in node.items:
                    call = item.context_expr
                    if (
                        isinstance(call, ast.Call)
                        and isinstance(call.func, ast.Attribute)
                        and call.func.attr == "begin"
                    ):
                        receiver = call.func.value
                        if isinstance(receiver, ast.Name):
                            sites.append(f"{path.name}: {receiver.id}.begin()")
    return sites


def test_the_transaction_is_the_only_engine_begin_in_the_api() -> None:
    """The write commits land inside their scoped transactions (notes create, the
    projects directory writes, the artifacts archived gate); the evidence read in
    artifacts.py opens its own (read-only) transaction. If a new begin site
    appears, this guard must grow with it and pin its write-commit shape.

    Issue #345 added the projects directory (create/list/scoped) and the upload
    path's archived gate: both open `engine.begin()` — the list and the gate are
    read-only, the three project write handlers commit before returning
    (pinned by `test_the_project_write_handlers_commit_before_returning`).
    """
    api_dir = REPO / "services" / "api" / "src" / "rex_api"
    sites = transaction_sites(api_dir)
    assert sites == [
        "artifacts.py: engine.begin()",
        "artifacts.py: connection.begin()",
        "memberships.py: engine.begin()",
        "memberships.py: engine.begin()",
        "notes.py: engine.begin()",
        "projects.py: engine.begin()",
        "projects.py: engine.begin()",
        "projects.py: engine.begin()",
    ], f"unexpected transaction sites: {sites}"


def test_the_project_write_handlers_commit_before_returning() -> None:
    """The same invariant notes pins, now for the projects directory (issue #345):
    create/update/archive must commit before the response bytes are sent."""
    text = (REPO / "services" / "api" / "src" / "rex_api" / "projects.py").read_text(encoding="utf-8")
    tree = ast.parse(text)
    for name in ("create_project", "update_project", "archive_project"):
        handler = None
        for node in ast.walk(tree):
            if isinstance(node, ast.AsyncFunctionDef) and node.name == name and node.decorator_list:
                handler = node
        assert handler is not None, f"route function {name!r} not found in projects.py"
        assert isinstance(handler.body[-1], ast.Return), f"{name} must end with a return"
        commits = [
            node
            for node in ast.walk(handler)
            if isinstance(node, ast.Await)
            and isinstance(node.value, ast.Call)
            and isinstance(node.value.func, ast.Attribute)
            and node.value.func.attr == "commit"
        ]
        assert commits, f"{name} must commit explicitly before returning"
