// A scriptable Keycloak-realm-shaped fake OIDC provider for the browser E2E
// suite (issue #307, refresh lifecycle issue #341).
//
// It is a real HTTP server on its own port (127.0.0.1:3101), started by the
// suite's beforeAll. That matters: the app's login route fetches discovery
// server-side, the callback exchanges the code server-side, the refresh route
// posts the refresh grant server-side, and jose pulls the JWKS server-side —
// none of that passes through the browser, so it cannot be stubbed with
// page.route. With a real listener, every hop of the authorization-code +
// PKCE flow (and the refresh grant) is exercised over actual HTTP against an
// RSA key generated at test time.
//
// The URL shape mirrors a real Keycloak realm (issue #341): discovery at
// /realms/{realm}/.well-known/openid-configuration, the openid-connect
// endpoints under /realms/{realm}/protocol/openid-connect/, and Keycloak's
// token-response fields (refresh_token, refresh_expires_in, session_state,
// scope, not-before-policy). Grant semantics match Keycloak too: authorization
// codes are single-use, refresh tokens rotate (a consumed refresh token is
// rejected with invalid_grant), and a used code errors the same way.
import { createHash } from "node:crypto";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { createPrivateKey, generateKeyPairSync, randomBytes } from "node:crypto";

import { SignJWT } from "jose";

export const FAKE_IDP_PORT = 3101;
export const FAKE_IDP_ISSUER = `http://127.0.0.1:${FAKE_IDP_PORT}/realms/rex`;

type Mode = "normal" | "tamper-state" | "deny" | "fail-discovery" | "rotate-keys" | "deny-refresh";

interface IssuedCode {
  nonce: string;
  challenge: string;
  consumed: boolean;
}

interface SigningKey {
  kid: string;
  jwk: JsonWebKey & { kid: string; alg: string; use: string };
  privateKey: ReturnType<typeof createPrivateKey>;
}

function generateKey(kid: string): SigningKey {
  const { publicKey, privateKey } = generateKeyPairSync("rsa", {
    modulusLength: 2048,
    publicKeyEncoding: { type: "spki", format: "jwk" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
  const jwk = publicKey as SigningKey["jwk"];
  jwk.kid = kid;
  jwk.alg = "RS256";
  jwk.use = "sig";
  return { kid, jwk, privateKey: createPrivateKey(privateKey) };
}

let mode: Mode = "normal";
let keys: SigningKey[] = [generateKey("e2e-key")];
let activeKeyIndex = 0;
let codeCounter = 0;
let refreshCounter = 0;
const issuedCodes = new Map<string, IssuedCode>();
let currentRefreshToken: string | null = null;
let captured = {
  nonce: "",
  state: "",
  verifier: "",
  code: "",
  authQuery: {} as Record<string, string>,
  tokenRequests: 0,
  authRequests: 0,
};

export const E2E_SUBJECT = "e2e-user";

function json(response: ServerResponse, body: unknown, status = 200): void {
  response.writeHead(status, { "content-type": "application/json" });
  response.end(JSON.stringify(body));
}

function redirect(response: ServerResponse, location: string): void {
  response.writeHead(302, { location });
  response.end();
}

function pkceS256(verifier: string): string {
  return createHash("sha256").update(verifier).digest("base64url");
}

async function issueIdToken(nonce: string | undefined): Promise<string> {
  const key = keys[activeKeyIndex];
  const builder = new SignJWT(nonce === undefined ? {} : { nonce });
  return builder
    .setProtectedHeader({ alg: "RS256", kid: key.kid })
    .setIssuer(FAKE_IDP_ISSUER)
    .setAudience("rex-web")
    .setSubject(E2E_SUBJECT)
    .setIssuedAt()
    .setExpirationTime("10m")
    .sign(key.privateKey);
}

/** Keycloak-shaped token response for a successful grant. */
async function tokenResponse(nonce: string | undefined): Promise<Record<string, unknown>> {
  const refreshToken = `e2e-refresh-${randomBytes(12).toString("hex")}-${refreshCounter++}`;
  currentRefreshToken = refreshToken;
  return {
    access_token: "e2e-access-token",
    expires_in: 600,
    refresh_expires_in: 1800,
    refresh_token: refreshToken,
    token_type: "Bearer",
    id_token: await issueIdToken(nonce),
    "not-before-policy": 0,
    session_state: "e2e-session-state",
    scope: "openid",
  };
}

function keycloakError(response: ServerResponse, error: string, description: string): void {
  json(response, { error, error_description: description }, 400);
}

async function tokenEndpoint(body: string, response: ServerResponse): Promise<void> {
  captured.tokenRequests += 1;
  const params = new URLSearchParams(body);

  // The refresh grant (issue #341): Keycloak rotates refresh tokens; a
  // consumed or unknown refresh token is an invalid_grant failure.
  if (params.get("grant_type") === "refresh_token") {
    const presented = params.get("refresh_token") ?? "";
    if (mode === "deny-refresh") {
      mode = "normal"; // the armed mode is consumed by the next refresh grant
      keycloakError(response, "invalid_grant", "Token is not active");
      return;
    }
    if (!currentRefreshToken || presented !== currentRefreshToken) {
      keycloakError(response, "invalid_grant", "Token is not active");
      return;
    }
    // Keycloak issues the refreshed ID token without a new nonce binding.
    json(response, await tokenResponse(undefined));
    return;
  }

  if (params.get("grant_type") !== "authorization_code") {
    keycloakError(response, "unsupported_grant_type", "only authorization_code and refresh_token");
    return;
  }
  const code = params.get("code") ?? "";
  const issued = issuedCodes.get(code);
  // Codes are single-use (RFC 6749 4.1.2; Keycloak behaviour): a replayed or
  // unknown code is an invalid_grant, whatever else is right.
  if (!issued || issued.consumed) {
    keycloakError(response, "invalid_grant", "Code not valid");
    return;
  }
  // PKCE is enforced the way Keycloak enforces it: S256(verifier) must match
  // the challenge bound to the authorization request.
  const verifier = params.get("code_verifier") ?? "";
  if (pkceS256(verifier) !== issued.challenge) {
    issued.consumed = true;
    keycloakError(response, "invalid_grant", "PKCE verification failed");
    return;
  }
  issued.consumed = true;
  captured.verifier = verifier;
  captured.code = code;
  json(response, await tokenResponse(issued.nonce));
}

async function handle(request: IncomingMessage, response: ServerResponse): Promise<void> {
  const url = new URL(request.url ?? "/", FAKE_IDP_ISSUER);
  if (url.pathname === "/realms/rex/.well-known/openid-configuration") {
    if (mode === "fail-discovery") {
      mode = "normal"; // only the failure mode is consumed by discovery
      json(response, { error: "internal" }, 500);
      return;
    }
    json(response, {
      issuer: FAKE_IDP_ISSUER,
      authorization_endpoint: `${FAKE_IDP_ISSUER}/protocol/openid-connect/auth`,
      token_endpoint: `${FAKE_IDP_ISSUER}/protocol/openid-connect/token`,
      jwks_uri: `${FAKE_IDP_ISSUER}/protocol/openid-connect/certs`,
      end_session_endpoint: `${FAKE_IDP_ISSUER}/protocol/openid-connect/logout`,
      id_token_signing_alg_values_supported: ["RS256"],
      code_challenge_methods_supported: ["S256"],
    });
    return;
  }
  if (url.pathname === "/realms/rex/protocol/openid-connect/certs") {
    json(response, { keys: keys.map((key) => key.jwk) });
    return;
  }
  if (url.pathname === "/realms/rex/protocol/openid-connect/auth") {
    captured.authRequests += 1;
    captured.authQuery = Object.fromEntries(url.searchParams);
    captured.nonce = url.searchParams.get("nonce") ?? "";
    captured.state = url.searchParams.get("state") ?? "";
    const callback = url.searchParams.get("redirect_uri") as string;
    const currentMode = mode;
    mode = "normal"; // every authorization request consumes the armed mode
    if (currentMode === "deny") {
      redirect(response, `${callback}?error=access_denied&error_description=user+cancelled&state=${captured.state}`);
      return;
    }
    if (currentMode === "rotate-keys") {
      // Rotate the signing key: new tokens carry the new kid while the JWKS
      // serves both keys, exactly as a Keycloak realm does after rotation.
      keys.push(generateKey("e2e-key-2"));
      activeKeyIndex = keys.length - 1;
    }
    const state = currentMode === "tamper-state" ? "tampered-state" : captured.state;
    const code = `e2e-code-${codeCounter++}`;
    issuedCodes.set(code, {
      nonce: captured.nonce,
      challenge: url.searchParams.get("code_challenge") ?? "",
      consumed: false,
    });
    redirect(response, `${callback}?code=${code}&state=${state}`);
    return;
  }
  if (url.pathname === "/realms/rex/protocol/openid-connect/token") {
    const chunks: Buffer[] = [];
    for await (const chunk of request) chunks.push(chunk as Buffer);
    await tokenEndpoint(Buffer.concat(chunks).toString("utf8"), response);
    return;
  }
  json(response, { error: "not_found" }, 404);
}

let server: Server | null = null;

/** Start the fake IdP; resolves when it accepts connections. */
export async function startFakeIdp(): Promise<void> {
  mode = "normal";
  keys = [generateKey("e2e-key")];
  activeKeyIndex = 0;
  codeCounter = 0;
  refreshCounter = 0;
  issuedCodes.clear();
  currentRefreshToken = null;
  captured = {
    nonce: "",
    state: "",
    verifier: "",
    code: "",
    authQuery: {},
    tokenRequests: 0,
    authRequests: 0,
  };
  server = createServer((request, response) => {
    void handle(request, response);
  });
  await new Promise<void>((resolve) => server!.listen(FAKE_IDP_PORT, "127.0.0.1", resolve));
}

export async function stopFakeIdp(): Promise<void> {
  await new Promise<void>((resolve, reject) => {
    if (!server) return resolve();
    server.close((error) => (error ? reject(error) : resolve()));
    server = null;
  });
}

/** Arm the next grant or authorization request (consumed by that one alone). */
export function setFakeIdpMode(next: Exclude<Mode, "normal">): void {
  mode = next;
}

/** Values captured from the most recent authorization request and grants. */
export function fakeIdpCaptured(): {
  nonce: string;
  state: string;
  verifier: string;
  code: string;
  authQuery: Record<string, string>;
  authRequests: number;
  tokenRequests: number;
  currentRefreshToken: string | null;
} {
  return {
    nonce: captured.nonce,
    state: captured.state,
    verifier: captured.verifier,
    code: captured.code,
    authQuery: captured.authQuery,
    authRequests: captured.authRequests,
    tokenRequests: captured.tokenRequests,
    currentRefreshToken,
  };
}
