// The authorization contract driven through the TypeScript SDK against the
// real conformance API (issue #93, gate Phase 4). The pytest orchestrator
// (tests/integration/test_authz_conformance.py) boots one real API process,
// hands every client the same URL/tokens/projects, and asserts that this
// suite's outcome matrix matches the raw-API, Python SDK and Go CLI matrices
// exactly — one enforcement point, no client-specific bypass.
//
// Without the conformance environment (plain `pnpm test`), the suite skips:
// there is no API process to talk to in the TypeScript gate.

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { RexApiError, RexClient } from "../src/index.ts";

const confUrl = process.env.REX_CONF_URL;
const TOKEN_A = process.env.REX_CONF_TOKEN_A ?? "";
const TOKEN_B = process.env.REX_CONF_TOKEN_B ?? "";
const PROJECT_A = process.env.REX_CONF_PROJECT_A ?? "";
const PROJECT_B = process.env.REX_CONF_PROJECT_B ?? "";

const configured = Boolean(confUrl && TOKEN_A && TOKEN_B && PROJECT_A && PROJECT_B);

function clientFor(token: string): RexClient {
  return new RexClient({
    baseUrl: confUrl ?? "http://127.0.0.1:9",
    authenticate: async () => ({ authorization: `Bearer ${token}` }),
  });
}

describe("authz conformance (TypeScript SDK)", () => {
  it("creates and reads a note inside its own project", { skip: !configured }, async () => {
    const client = clientFor(TOKEN_A);
    const note = await client.notesCreate({ project_id: PROJECT_A }, { body: "ts-conformance" });
    assert.equal(note.body, "ts-conformance");
    assert.equal(note.project_id, PROJECT_A);
    const fetched = await client.notesRead({ project_id: PROJECT_A, note_id: note.id });
    assert.equal(fetched.id, note.id);
    const page = await client.notesList({ project_id: PROJECT_A }, { limit: 50 });
    assert.ok(page.items.some((item) => item.id === note.id));
  });

  it("a token bound to another project is forbidden", { skip: !configured }, async () => {
    const client = clientFor(TOKEN_A);
    await assert.rejects(
      client.notesList({ project_id: PROJECT_B }, { limit: 50 }),
      (error: unknown): error is RexApiError => {
        assert.ok(error instanceof RexApiError);
        assert.equal(error.status, 403);
        assert.equal(error.code, "forbidden");
        assert.ok(error.requestId);
        return true;
      },
    );
  });

  it("a missing or unknown token is unauthorized", { skip: !configured }, async () => {
    const anonymous = new RexClient({ baseUrl: confUrl ?? "http://127.0.0.1:9" });
    await assert.rejects(
      anonymous.notesList({ project_id: PROJECT_A }, { limit: 50 }),
      (error: unknown): error is RexApiError => {
        assert.ok(error instanceof RexApiError);
        assert.equal(error.status, 401);
        assert.equal(error.code, "unauthorized");
        return true;
      },
    );
    await assert.rejects(
      clientFor("not-a-real-token").notesList({ project_id: PROJECT_A }, { limit: 50 }),
      (error: unknown): error is RexApiError => {
        assert.ok(error instanceof RexApiError);
        assert.equal(error.status, 401);
        assert.equal(error.code, "unauthorized");
        return true;
      },
    );
  });

  it("reading a foreign project's note id is forbidden, not leaked", { skip: !configured }, async () => {
    const client = clientFor(TOKEN_B);
    const note = await clientFor(TOKEN_A).notesCreate({ project_id: PROJECT_A }, { body: "private" });
    // token B on project A's path: the authorizer denies before any query
    await assert.rejects(
      client.notesRead({ project_id: PROJECT_A, note_id: note.id }),
      (error: unknown): error is RexApiError => {
        assert.ok(error instanceof RexApiError);
        assert.equal(error.status, 403);
        assert.equal(error.code, "forbidden");
        return true;
      },
    );
  });

  it("a foreign note id read through the token's own project path is hidden", { skip: !configured }, async () => {
    // token B creates in its own project; token A then reads that id through
    // project A's path — row-level security hides it (404, not a leak)
    const foreignNote = await clientFor(TOKEN_B).notesCreate({ project_id: PROJECT_B }, { body: "theirs" });
    await assert.rejects(
      clientFor(TOKEN_A).notesRead({ project_id: PROJECT_A, note_id: foreignNote.id }),
      (error: unknown): error is RexApiError => {
        assert.ok(error instanceof RexApiError);
        assert.equal(error.status, 404);
        assert.equal(error.code, "not_found");
        return true;
      },
    );
  });

  it("browser headers change nothing: Origin and cookies are not credentials", { skip: !configured }, async () => {
    const client = new RexClient({
      baseUrl: confUrl ?? "http://127.0.0.1:9",
      authenticate: async () => ({
        authorization: `Bearer ${TOKEN_B}`,
        origin: "http://localhost:3000",
        referer: "http://localhost:3000/projects",
        cookie: "session=forged-value",
      }),
    });
    await assert.rejects(
      client.notesList({ project_id: PROJECT_A }, { limit: 50 }),
      (error: unknown): error is RexApiError => {
        assert.ok(error instanceof RexApiError);
        assert.equal(error.status, 403);
        assert.equal(error.code, "forbidden");
        return true;
      },
    );
  });
});
