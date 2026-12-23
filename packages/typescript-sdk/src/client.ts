// The fetch transport for the generated `RexApi`: errors, timeouts, request ids, and safe defaults.
import { API_VERSION, type ApiRequest, RexApi, type Transport } from "./generated/api.ts";
import { SDK_VERSION } from "./version.ts";

const USER_AGENT = `rex-typescript-sdk/${SDK_VERSION} (api ${API_VERSION})`;
const LOCAL_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);
const MAX_MESSAGE = 1024;

export interface RexClientOptions {
  /** Where the API is, for example `https://rex.example.com`. Plain `http` is refused except for this machine. */
  baseUrl: string;
  /** Headers that authenticate each request. Identity is not decided yet (#3), so the caller supplies them. */
  authenticate?: () => Record<string, string> | Promise<Record<string, string>>;
  /** Time limit per request, in milliseconds. Default 30 000. */
  timeoutMs?: number;
  /** Allow plain `http` to another host (a private network you trust). Default false. */
  allowInsecureHttp?: boolean;
  /** A `fetch` to use instead of the global one. */
  fetch?: typeof fetch;
}

/** Every failure: an `ApiError` from the server, or `timeout`, `network_error`, `redirect_refused`, `http_error`. */
export class RexApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly requestId: string | undefined;

  constructor(status: number, code: string, message: string, requestId?: string, options?: ErrorOptions) {
    super(message, options);
    this.name = "RexApiError";
    this.status = status;
    this.code = code;
    this.requestId = requestId;
  }
}

/** The base URL, checked, and its path without a trailing slash ("" for the root). */
function checkedBase(raw: string, allowInsecureHttp: boolean): { origin: string; path: string } {
  const url = new URL(raw);
  if (url.username || url.password) {
    throw new Error("baseUrl must not contain credentials; use `authenticate`");
  }
  const local = LOCAL_HOSTS.has(url.hostname);
  if (url.protocol !== "https:" && !(url.protocol === "http:" && (local || allowInsecureHttp))) {
    throw new Error("baseUrl must use https (plain http is allowed only for localhost, or with allowInsecureHttp)");
  }
  return { origin: url.origin, path: url.pathname.replace(/\/+$/, "") };
}

function errorFrom(status: number, text: string, requestId: string): RexApiError {
  try {
    const body: unknown = JSON.parse(text);
    if (body && typeof body === "object" && "code" in body && "message" in body) {
      const { code, message } = body as { code: unknown; message: unknown };
      if (typeof code === "string" && typeof message === "string") {
        return new RexApiError(status, code, message.slice(0, MAX_MESSAGE), requestId);
      }
    }
  } catch {
    // Not the error contract: fall through. The body is never echoed, it may come from a proxy.
  }
  return new RexApiError(status, "http_error", `The server answered HTTP ${status}.`, requestId);
}

class FetchTransport implements Transport {
  readonly #origin: string;
  readonly #basePath: string;
  readonly #authenticate: RexClientOptions["authenticate"];
  readonly #timeoutMs: number;
  readonly #fetch: typeof fetch;

  constructor(options: RexClientOptions) {
    const base = checkedBase(options.baseUrl, options.allowInsecureHttp ?? false);
    this.#origin = base.origin;
    this.#basePath = base.path;
    this.#authenticate = options.authenticate;
    this.#timeoutMs = options.timeoutMs ?? 30_000;
    this.#fetch = options.fetch ?? globalThis.fetch;
  }

  async request<T>(request: ApiRequest): Promise<T> {
    const url = new URL(this.#basePath + request.path, this.#origin);
    for (const [name, value] of Object.entries(request.query ?? {})) {
      if (value !== undefined && value !== null) url.searchParams.set(name, String(value));
    }
    const requestId = request.options?.requestId ?? crypto.randomUUID();
    const headers: Record<string, string> = {
      accept: "application/json",
      "user-agent": USER_AGENT,
      ...(await this.#authenticate?.()),
      "x-request-id": requestId,
    };
    if (request.options?.idempotencyKey) headers["idempotency-key"] = request.options.idempotencyKey;
    let body: string | undefined;
    if (request.body !== undefined) {
      headers["content-type"] = "application/json";
      body = JSON.stringify(request.body);
    }
    const signals = [AbortSignal.timeout(this.#timeoutMs)];
    if (request.options?.signal) signals.push(request.options.signal);

    let response: Response;
    try {
      // `manual`: a redirect is refused, so the authentication headers never travel to another host.
      response = await this.#fetch(url, { method: request.method, headers, body, signal: AbortSignal.any(signals), redirect: "manual" });
    } catch (error) {
      if (error instanceof DOMException && error.name === "TimeoutError") {
        throw new RexApiError(0, "timeout", "The request took too long.", requestId, { cause: error });
      }
      if (error instanceof DOMException && error.name === "AbortError") throw error;
      throw new RexApiError(0, "network_error", "The request could not be sent.", requestId, { cause: error });
    }
    const serverId = response.headers.get("x-request-id") ?? requestId;
    if (response.type === "opaqueredirect" || (response.status >= 300 && response.status < 400)) {
      await response.body?.cancel();
      throw new RexApiError(response.status, "redirect_refused", "The server answered with a redirect, which is not followed.", serverId);
    }
    const text = await response.text();
    if (!response.ok) throw errorFrom(response.status, text, serverId);
    return (text === "" ? undefined : JSON.parse(text)) as T;
  }
}

/** The REX API client: every operation of `RexApi`, sent with `fetch`. */
export class RexClient extends RexApi {
  constructor(options: RexClientOptions) {
    super(new FetchTransport(options));
  }
}

/** A page of a list endpoint. */
export interface Page<T> {
  items: T[];
  next_cursor: string | null;
}

/**
 * Every item of a paginated list, page by page: `paginate((cursor) => client.notesList({ project_id }, { cursor }))`.
 * Stops at the last page; throws if the server repeats a cursor, so a bad server cannot cause an endless loop.
 */
export async function* paginate<T>(fetchPage: (cursor: string | undefined) => Promise<Page<T>>): AsyncGenerator<T> {
  let cursor: string | undefined;
  for (;;) {
    const page = await fetchPage(cursor);
    yield* page.items;
    if (page.next_cursor === null) return;
    if (page.next_cursor === cursor) throw new Error("the pagination cursor did not advance");
    cursor = page.next_cursor;
  }
}
