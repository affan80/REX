// The client against a real HTTP server on 127.0.0.1: real sockets, real fetch, no mocked transport.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { after, before, describe, it } from "node:test";

import { API_VERSION, RexApiError, RexClient, SDK_VERSION, paginate } from "../src/index.ts";
import { listAllNotes } from "../examples/list-notes.ts";

interface Seen {
  method: string;
  url: string;
  headers: IncomingMessage["headers"];
  body: string;
}

type Handler = (seen: Seen, res: ServerResponse) => void;
let handler: Handler = (_seen, res) => res.end();
const seen: Seen[] = [];
const server = createServer((req, res) => {
  let body = "";
  req.on("data", (chunk: Buffer) => (body += chunk.toString()));
  req.on("end", () => {
    const record = { method: req.method ?? "", url: req.url ?? "", headers: req.headers, body };
    seen.push(record);
    handler(record, res);
  });
});
let baseUrl = "";

function json(res: ServerResponse, status: number, value: unknown, headers: Record<string, string> = {}): void {
  res.writeHead(status, { "content-type": "application/json", ...headers });
  res.end(JSON.stringify(value));
}

function client(options: Partial<ConstructorParameters<typeof RexClient>[0]> = {}): RexClient {
  return new RexClient({ baseUrl, ...options });
}

const PROJECT = "00000000-0000-4000-8000-000000000001";
const NOTE = { id: "n1", project_id: PROJECT, body: "hello", created_at: "2026-12-05T00:00:00Z" };

async function drainNotes(): Promise<void> {
  for await (const _ of paginate((cursor) => client().notesList({ project_id: PROJECT }, { cursor }))) {
    // only walking the pages
  }
}

before(async () => {
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
after(() => {
  server.closeAllConnections();
  server.close();
});

describe("requests", () => {
  it("sends JSON with the version, request id and idempotency key, and returns the typed body", async () => {
    handler = (_s, res) => json(res, 201, NOTE);
    const note = await client().notesCreate({ project_id: PROJECT }, { body: "hello" }, { idempotencyKey: "k-1" });
    assert.deepEqual(note, NOTE);
    const last = seen.at(-1)!;
    assert.equal(last.method, "POST");
    assert.equal(last.url, `/v1/projects/${PROJECT}/notes`);
    assert.deepEqual(JSON.parse(last.body), { body: "hello" });
    assert.equal(last.headers["content-type"], "application/json");
    assert.equal(last.headers["user-agent"], `rex-typescript-sdk/${SDK_VERSION} (api ${API_VERSION})`);
    assert.match(String(last.headers["x-request-id"]), /^[0-9a-f-]{36}$/);
    assert.equal(last.headers["idempotency-key"], "k-1");
  });

  it("encodes path parameters, so a value cannot change the path", async () => {
    handler = (_s, res) => json(res, 200, NOTE);
    await client().notesRead({ project_id: "a/../../admin", note_id: "x?y#z" });
    assert.equal(seen.at(-1)!.url, "/v1/projects/a%2F..%2F..%2Fadmin/notes/x%3Fy%23z");
  });

  it("sends set query values and leaves out missing ones", async () => {
    handler = (_s, res) => json(res, 200, { items: [], next_cursor: null });
    await client().notesList({ project_id: PROJECT }, { limit: 5, cursor: null });
    assert.equal(seen.at(-1)!.url, `/v1/projects/${PROJECT}/notes?limit=5`);
  });

  it("adds the authentication headers the caller supplies", async () => {
    handler = (_s, res) => json(res, 200, NOTE);
    await client({ authenticate: async () => ({ authorization: "Bearer test-token" }) }).notesRead({ project_id: PROJECT, note_id: "n1" });
    assert.equal(seen.at(-1)!.headers.authorization, "Bearer test-token");
  });

  it("keeps a base path", async () => {
    handler = (_s, res) => json(res, 200, NOTE);
    await new RexClient({ baseUrl: `${baseUrl}/rex/` }).notesRead({ project_id: PROJECT, note_id: "n1" });
    assert.equal(seen.at(-1)!.url, `/rex/v1/projects/${PROJECT}/notes/n1`);
  });
});

describe("errors", () => {
  it("turns an ApiError body into a RexApiError with the server's request id", async () => {
    handler = (_s, res) => json(res, 404, { code: "not_found", message: "No such note.", request_id: "r-1" }, { "x-request-id": "r-1" });
    await assert.rejects(client().notesRead({ project_id: PROJECT, note_id: "n2" }), (error: unknown) => {
      assert.ok(error instanceof RexApiError);
      assert.equal(error.status, 404);
      assert.equal(error.code, "not_found");
      assert.equal(error.message, "No such note.");
      assert.equal(error.requestId, "r-1");
      return true;
    });
  });

  it("never echoes a non-contract error body", async () => {
    handler = (_s, res) => {
      res.writeHead(502, { "content-type": "text/html" });
      res.end("<html>proxy secret-internal-host</html>");
    };
    await assert.rejects(client().notesRead({ project_id: PROJECT, note_id: "n1" }), (error: unknown) => {
      assert.ok(error instanceof RexApiError);
      assert.equal(error.code, "http_error");
      assert.ok(!error.message.includes("secret-internal-host"));
      return true;
    });
  });

  it("refuses to follow a redirect, so credentials never go to another host", async () => {
    handler = (_s, res) => {
      res.writeHead(302, { location: "http://169.254.169.254/" });
      res.end();
    };
    await assert.rejects(
      client({ authenticate: () => ({ authorization: "Bearer t" }) }).notesRead({ project_id: PROJECT, note_id: "n1" }),
      (error: unknown) => error instanceof RexApiError && error.code === "redirect_refused",
    );
  });

  it("times out", async () => {
    handler = (_s, res) => setTimeout(() => json(res, 200, NOTE), 2_000);
    await assert.rejects(
      client({ timeoutMs: 100 }).notesRead({ project_id: PROJECT, note_id: "n1" }),
      (error: unknown) => error instanceof RexApiError && error.code === "timeout",
    );
  });

  it("refuses plain http to anything but this machine, and URLs with credentials", () => {
    assert.throws(() => new RexClient({ baseUrl: "http://rex.example.com" }), /https/);
    assert.throws(() => new RexClient({ baseUrl: "https://user:pass@rex.example.com" }), /credentials/);
    assert.ok(new RexClient({ baseUrl: "https://rex.example.com" }));
    assert.ok(new RexClient({ baseUrl: "http://rex.internal", allowInsecureHttp: true }));
  });
});

describe("pagination", () => {
  it("walks every page once and stops at the last", async () => {
    const pages: Record<string, unknown> = {
      "": { items: [{ ...NOTE, id: "1" }, { ...NOTE, id: "2" }], next_cursor: "c2" },
      c2: { items: [{ ...NOTE, id: "3" }], next_cursor: null },
    };
    handler = (s, res) => json(res, 200, pages[new URL(s.url, baseUrl).searchParams.get("cursor") ?? ""]);
    const ids: string[] = [];
    for await (const note of paginate((cursor) => client().notesList({ project_id: PROJECT }, { cursor, limit: 2 }))) {
      ids.push(note.id);
    }
    assert.deepEqual(ids, ["1", "2", "3"]);
  });

  it("stops when a server repeats a cursor instead of looping forever", async () => {
    handler = (_s, res) => json(res, 200, { items: [NOTE], next_cursor: "same" });
    await assert.rejects(drainNotes(), /did not advance/);
  });
});

describe("versioning and examples", () => {
  it("has the API's major version and states both versions", () => {
    const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")) as { version: string };
    assert.equal(pkg.version, SDK_VERSION);
    assert.equal(SDK_VERSION.split(".")[0], API_VERSION.split(".")[0]);
  });

  it("the list example lists every note", async () => {
    handler = (_s, res) => json(res, 200, { items: [NOTE], next_cursor: null });
    assert.deepEqual(await listAllNotes(client(), PROJECT), ["hello"]);
  });
});
