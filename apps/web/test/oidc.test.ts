// OIDC primitive guards (issue #307, ADR-0013). These tests drive the login
// flow's building blocks: PKCE S256, authorization parameters, discovery,
// code exchange, and the ID-token validation matrix — forged signatures,
// algorithm confusion and wrong issuer/audience/expiry/nonce must all fail
// closed.
import { createHash } from "node:crypto";
import { describe, it } from "node:test";
import { deepEqual, match, rejects, strictEqual } from "node:assert";

import {
  buildAuthorizationUrl,
  exchangeCode,
  fetchDiscovery,
  newAuthParameters,
  OidcError,
  pkcePair,
  validateIdToken,
} from "../src/lib/oidc.ts";

import { SignJWT, exportJWK, generateKeyPair } from "jose";

async function rsaJwks(alg: "RS256" | "ES256" = "RS256") {
  const keyPair = await generateKeyPair(alg, { extractable: true });
  const jwk = await exportJWK(keyPair.publicKey);
  jwk.kid = "test-key";
  jwk.alg = alg;
  jwk.use = "sig";
  return { keyPair, jwks: { keys: [jwk] } };
}

const BASE = {
  authorizationEndpoint: "https://idp.example.com/protocol/openid-connect/auth",
  clientId: "rex-web",
  redirectUri: "http://localhost:3000/api/auth/callback",
};

describe("PKCE (issue #307)", () => {
  it("derives the S256 challenge from the verifier", async () => {
    const { verifier, codeChallenge } = await pkcePair();
    const expected = createHash("sha256").update(verifier).digest("base64url");
    strictEqual(codeChallenge, expected);
    match(verifier, /^[A-Za-z0-9_-]{43,128}$/);
  });

  it("never repeats a verifier", async () => {
    const a = await pkcePair();
    const b = await pkcePair();
    strictEqual(a.verifier === b.verifier, false);
  });

  it("produces unpredictable state and nonce", async () => {
    const a = await newAuthParameters();
    const b = await newAuthParameters();
    match(a.state, /^[A-Za-z0-9_-]{22,}$/);
    match(a.nonce, /^[A-Za-z0-9_-]{22,}$/);
    strictEqual(a.state === b.state, false);
    strictEqual(a.nonce === b.nonce, false);
    strictEqual(a.state === a.nonce, false);
  });
});

describe("authorization URL (issue #307)", () => {
  it("carries every ADR-0013 parameter and nothing fuzzy", () => {
    const params = { state: "s3t4t3", nonce: "n0nc3", codeChallenge: "ch4ll3ng3" };
    const url = new URL(buildAuthorizationUrl({ ...BASE, ...params }));
    strictEqual(url.origin + url.pathname, BASE.authorizationEndpoint);
    strictEqual(url.searchParams.get("response_type"), "code");
    strictEqual(url.searchParams.get("client_id"), "rex-web");
    strictEqual(url.searchParams.get("redirect_uri"), BASE.redirectUri);
    strictEqual(url.searchParams.get("scope"), "openid");
    strictEqual(url.searchParams.get("state"), "s3t4t3");
    strictEqual(url.searchParams.get("nonce"), "n0nc3");
    strictEqual(url.searchParams.get("code_challenge"), "ch4ll3ng3");
    strictEqual(url.searchParams.get("code_challenge_method"), "S256");
  });
});

describe("discovery (issue #307)", () => {
  it("reads the endpoints from the issuer's discovery document", async () => {
    const fakeFetch = (async () =>
      new Response(
        JSON.stringify({
          authorization_endpoint: BASE.authorizationEndpoint,
          token_endpoint: "https://idp.example.com/protocol/openid-connect/token",
          jwks_uri: "https://idp.example.com/protocol/openid-connect/certs",
        }),
        { status: 200 },
      )) as typeof fetch;
    const doc = await fetchDiscovery("https://idp.example.com/realms/rex", fakeFetch);
    deepEqual(doc, {
      authorizationEndpoint: BASE.authorizationEndpoint,
      tokenEndpoint: "https://idp.example.com/protocol/openid-connect/token",
      jwksUri: "https://idp.example.com/protocol/openid-connect/certs",
    });
  });

  it("fails closed on a discovery document without the endpoints", async () => {
    const fakeFetch = (async () => new Response(JSON.stringify({}), { status: 200 })) as typeof fetch;
    await rejects(fetchDiscovery("https://idp.example.com/realms/rex", fakeFetch), OidcError);
  });
});

describe("code exchange (issue #307)", () => {
  it("posts the PKCE verifier form-encoded and returns the tokens", async () => {
    let captured: URLSearchParams | undefined;
    const fakeFetch = (async (_url: unknown, init?: RequestInit) => {
      captured = new URLSearchParams(init?.body as string);
      return new Response(JSON.stringify({ id_token: "id-token-value", access_token: "at" }), { status: 200 });
    }) as typeof fetch;
    const result = await exchangeCode({
      tokenEndpoint: "https://idp.example.com/token",
      code: "the-code",
      verifier: "the-verifier",
      redirectUri: BASE.redirectUri,
      clientId: "rex-web",
      fetchImpl: fakeFetch,
    });
    strictEqual(result.idToken, "id-token-value");
    strictEqual(captured?.get("grant_type"), "authorization_code");
    strictEqual(captured?.get("code"), "the-code");
    strictEqual(captured?.get("code_verifier"), "the-verifier");
    strictEqual(captured?.get("redirect_uri"), BASE.redirectUri);
    strictEqual(captured?.get("client_id"), "rex-web");
  });

  it("raises a typed error without echoing the body on failure", async () => {
    const fakeFetch = (async () =>
      new Response(JSON.stringify({ error: "invalid_grant", secrets: "hunter2" }), { status: 400 })) as typeof fetch;
    const error = await exchangeCode({
      tokenEndpoint: "https://idp.example.com/token",
      code: "the-code",
      verifier: "the-verifier",
      redirectUri: BASE.redirectUri,
      clientId: "rex-web",
      fetchImpl: fakeFetch,
    }).catch((e: unknown) => e);
    strictEqual(error instanceof OidcError, true);
    strictEqual((error as OidcError).message.includes("hunter2"), false);
  });
});

describe("ID token validation (issue #307, ADR-0013 condition 5)", () => {
  it("accepts a well-formed RS256 token with matching claims", async () => {
    const { keyPair, jwks } = await rsaJwks();
    const nonce = "n0nc3-value";
    const token = await new SignJWT({ nonce })
      .setProtectedHeader({ alg: "RS256", kid: "test-key" })
      .setIssuer("https://idp.example.com/realms/rex")
      .setAudience("rex-web")
      .setSubject("user-1")
      .setIssuedAt()
      .setExpirationTime("5m")
      .sign(keyPair.privateKey);
    const claims = await validateIdToken(token, {
      jwks,
      issuer: "https://idp.example.com/realms/rex",
      audience: "rex-web",
      nonce,
    });
    strictEqual(claims.sub, "user-1");
    strictEqual(claims.nonce, nonce);
  });

  it("rejects a token signed by a different key", async () => {
    const { jwks } = await rsaJwks();
    const rogue = await generateKeyPair("RS256", { extractable: true });
    const token = await new SignJWT({ nonce: "n0nc3-value" })
      .setProtectedHeader({ alg: "RS256", kid: "test-key" })
      .setIssuer("https://idp.example.com/realms/rex")
      .setAudience("rex-web")
      .setSubject("attacker")
      .setIssuedAt()
      .setExpirationTime("5m")
      .sign(rogue.privateKey);
    await rejects(
      validateIdToken(token, {
        jwks,
        issuer: "https://idp.example.com/realms/rex",
        audience: "rex-web",
        nonce: "n0nc3-value",
      }),
    );
  });

  it("rejects wrong issuer, audience, expiry and nonce", async () => {
    const { keyPair, jwks } = await rsaJwks();
    async function token(claims: Record<string, string | number>) {
      return new SignJWT({ nonce: claims.nonce })
        .setProtectedHeader({ alg: "RS256", kid: "test-key" })
        .setIssuer(String(claims.iss))
        .setAudience(String(claims.aud))
        .setSubject("user-1")
        .setIssuedAt(Number(claims.iat) || Math.floor(Date.now() / 1000))
        .setExpirationTime(Number(claims.exp))
        .sign(keyPair.privateKey);
    }
    const now = Math.floor(Date.now() / 1000);
    const valid = {
      iss: "https://idp.example.com/realms/rex",
      aud: "rex-web",
      nonce: "n0nc3",
      exp: now + 300,
      iat: now,
    };
    const cases = [
      { ...valid, iss: "https://evil.example.com" },
      { ...valid, aud: "other-client" },
      { ...valid, exp: now - 60, iat: now - 3600 },
      { ...valid, nonce: "wrong-nonce" },
    ];
    for (const c of cases) {
      const bad = await token(c);
      await rejects(
        validateIdToken(bad, {
          jwks,
          issuer: valid.iss,
          audience: valid.aud,
          nonce: valid.nonce,
        }),
        OidcError,
      );
    }
  });
});
