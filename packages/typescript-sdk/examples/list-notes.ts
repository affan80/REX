// List every note of a project, page by page.
//   REX_API_URL=https://rex.example.com REX_TOKEN=... node examples/list-notes.ts <project-id>
// The token comes from the environment, never from code. Identity is not decided yet (#3); the header is an example.
import { paginate, RexApiError, RexClient } from "../src/index.ts";

export async function listAllNotes(client: RexClient, projectId: string): Promise<string[]> {
  const bodies: string[] = [];
  for await (const note of paginate((cursor) => client.notesList({ project_id: projectId }, { cursor, limit: 100 }))) {
    bodies.push(note.body);
  }
  return bodies;
}

if (import.meta.main) {
  const projectId = process.argv[2];
  if (!projectId) throw new Error("usage: node examples/list-notes.ts <project-id>");
  const client = new RexClient({
    baseUrl: process.env.REX_API_URL ?? "http://127.0.0.1:8000",
    authenticate: (): Record<string, string> => (process.env.REX_TOKEN ? { authorization: `Bearer ${process.env.REX_TOKEN}` } : {}),
  });
  try {
    for (const body of await listAllNotes(client, projectId)) console.log(body);
  } catch (error) {
    if (error instanceof RexApiError) console.error(`${error.code}: ${error.message} (request ${error.requestId})`);
    process.exitCode = 1;
  }
}
