// A scriptable fake OIDC provider for the browser E2E suite (issue #307).
//
// It is a real HTTP server on its own port (127.0.0.1:3101), started by the
// suite's beforeAll. That matters: the app's login route fetches discovery
// server-side, the callback exchanges the code server-side, and jose pulls
// the JWKS server-side — none of that passes through the browser, so it
// cannot be stubbed with page.route. With a real listener, every hop of the
// authorization-code + PKCE flow is exercised over actual HTTP against an
// RSA key generated at test time.
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { createPrivateKey, generateKeyPairSync } from "node:crypto";

import { SignJWT } from "jose";

export const FAKE_IDP_PORT = 3101;
export const FAKE_IDP_ISSUER = `http://127.0.0.1:${FAKE_IDP_PORT}/oidc-fake`;

type Mode = "normal" | "tamper-state" | "deny" | "fail-discovery";

let mode: Mode = "normal";
let captured = { nonce: "", state: "", verifier: "", code: "", authQuery: {} as Record<string, string> };

const { publicKey, privateKey } = generateKeyPairSync("rsa", {
  modulusLength: 2048,
  publicKeyEncoding: { type: "spki", format: "jwk" },
  privateKeyEncoding: { type: "pkcs8", format: "pem" },
});
const jwk = publicKey as unknown as JsonWebKey & { kid: string; alg: string; use: string };
jwk.kid = "e2e-key";
jwk.alg = "RS256";
jwk.use = "sig";
const signingKey = createPrivateKey(privateKey);

function json(response: ServerResponse, body: unknown, status = 200): void {
  response.writeHead(status, { "content-type": "application/json" });
  response.end(JSON.stringify(body));
}

function redirect(response: ServerResponse, location: string): void {
  response.writeHead(302, { location });
  response.end();
}

async function tokenEndpoint(body: string, response: ServerResponse): Promise<void> {
  const params = new URLSearchParams(body);
  if (params.get("grant_type") !== "authorization_code" || params.get("code") !== captured.code) {
    json(response, { error: "invalid_grant" }, 400);
    return;
  }
  captured.verifier = params.get("code_verifier") ?? "";
  const idToken = await new SignJWT({ nonce: captured.nonce })
    .setProtectedHeader({ alg: "RS256", kid: "e2e-key" })
    .setIssuer(FAKE_IDP_ISSUER)
    .setAudience("rex-web")
    .setSubject("e2e-user")
    .setIssuedAt()
    .setExpirationTime("10m")
    .sign(signingKey);
  json(response, { id_token: idToken, access_token: "e2e-access-token" });
}

async function handle(request: IncomingMessage, response: ServerResponse): Promise<void> {
  const url = new URL(request.url ?? "/", FAKE_IDP_ISSUER);
  if (url.pathname === "/oidc-fake/.well-known/openid-configuration") {
    if (mode === "fail-discovery") {
      mode = "normal"; // only the failure mode is consumed by discovery
      json(response, { error: "internal" }, 500);
      return;
    }
    json(response, {
      authorization_endpoint: `${FAKE_IDP_ISSUER}/auth`,
      token_endpoint: `${FAKE_IDP_ISSUER}/token`,
      jwks_uri: `${FAKE_IDP_ISSUER}/jwks`,
    });
    return;
  }
  if (url.pathname === "/oidc-fake/jwks") {
    json(response, { keys: [jwk] });
    return;
  }
  if (url.pathname === "/oidc-fake/auth") {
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
    const state = currentMode === "tamper-state" ? "tampered-state" : captured.state;
    captured.code = "e2e-code";
    redirect(response, `${callback}?code=e2e-code&state=${state}`);
    return;
  }
  if (url.pathname === "/oidc-fake/token") {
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

/** Arm the next authorization request (consumed by that request alone). */
export function setFakeIdpMode(next: Exclude<Mode, "normal">): void {
  mode = next;
}

/** Values captured from the most recent authorization request. */
export function fakeIdpCaptured(): {
  nonce: string;
  state: string;
  verifier: string;
  authQuery: Record<string, string>;
} {
  return { nonce: captured.nonce, state: captured.state, verifier: captured.verifier, authQuery: captured.authQuery };
}
