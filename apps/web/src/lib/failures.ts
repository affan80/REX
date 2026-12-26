// Failure classification and fixed user-facing copy (issue #315).
//
// One typed mapping from what an API call or the network produced to one of
// the states the issue requires to be distinguishable. The copy is written
// here, once: concise, actionable, and free of internals — no tokens, stack
// traces, storage keys or provider wording ever reach these strings.

export type FailureKind =
  | "unauthorized" // 401: not signed in / session expired
  | "forbidden" // 403: signed in, not allowed
  | "network" // fetch threw / offline
  | "not-ready" // 503: API starting or dependencies not ready
  | "server" // 5xx otherwise
  | "invalid" // 4xx validation / bad cursor / bad request
  | "not-implemented" // the capability has no public API yet
  | "wildcard" // the dev-wildcard directory refusal (#419): 400 wildcard_not_enumerable
  | "unknown";

export type FailureInput = {
  /** HTTP status of the failing response, when one was received. */
  status?: number;
  /** The API's stable error code (`ApiError.code`), when present. */
  code?: string;
  /** The thrown error, when the call never produced a response. */
  message?: unknown;
  /** Set by callers that know the request never left the browser. */
  network?: boolean;
};

/** The API declares a capability absent; used by planned-state screens. */
export const NOT_IMPLEMENTED_CODE = "not_implemented";

/** Stable API codes with their own state; anything else falls through. */
const CODE_KINDS: Record<string, FailureKind> = {
  [NOT_IMPLEMENTED_CODE]: "not-implemented",
  invalid_cursor: "invalid",
  // The dev-wildcard identity (authorization.py accessible_projects) may open
  // any project but may not enumerate the directory; a plain 400 would read
  // as "the request was wrong", which it is not (#419).
  wildcard_not_enumerable: "wildcard",
};

export function classifyFailure(input: FailureInput): { kind: FailureKind } {
  if (input.code && CODE_KINDS[input.code]) return { kind: CODE_KINDS[input.code] };
  if (input.network === true) return { kind: "network" };
  if (typeof input.status === "number") {
    if (input.status === 401) return { kind: "unauthorized" };
    if (input.status === 403) return { kind: "forbidden" };
    if (input.status === 503) return { kind: "not-ready" };
    if (input.status >= 500) return { kind: "server" };
    // Only statuses the API contract actually uses map to "invalid"; an
    // exotic 4xx stays "unknown" instead of a claim we cannot back.
    if (input.status === 400 || input.status === 404 || input.status === 409 || input.status === 413 || input.status === 422) {
      return { kind: "invalid" };
    }
  }
  if (input.message instanceof Error) {
    // fetch() throws TypeError when the request never leaves the browser and
    // AbortError when a caller cancels it; any other error is an application
    // fault we cannot name for the user, so it stays "unknown".
    if (input.message.name === "AbortError") return { kind: "server" };
    if (input.message.name === "TypeError") return { kind: "network" };
  }
  return { kind: "unknown" };
}

export const FAILURE_COPY: Record<
  Exclude<FailureKind, never>,
  { title: string; body: string }
> = {
  unauthorized: {
    title: "Sign in required",
    body: "Your session is missing or has expired. Sign in again to continue.",
  },
  forbidden: {
    title: "Not allowed",
    body: "You do not have access to this resource with your current account. Check with the project owner.",
  },
  network: {
    title: "Cannot reach the platform",
    body: "The request did not go through. Check your connection and try again.",
  },
  "not-ready": {
    title: "The service is starting",
    body: "The API is not ready yet. Wait a moment and try again.",
  },
  server: {
    title: "Something failed on our side",
    body: "The platform hit an unexpected error. Try again; if it keeps failing, come back later.",
  },
  invalid: {
    title: "The request was not valid",
    body: "Check what you entered or the link you followed, then try again.",
  },
  "not-implemented": {
    title: "Not available yet",
    body: "This capability has no public interface yet. It is planned, not broken — check back when it ships.",
  },
  wildcard: {
    title: "The project directory is not available for this identity",
    body: "This identity can open any project directly, but the project directory cannot be enumerated for it. Open a project from its direct link, or check with the operator if this is unexpected.",
  },
  unknown: {
    title: "Something went wrong",
    body: "The result could not be loaded. Try again.",
  },
};
