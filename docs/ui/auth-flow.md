# REX web authentication flow

Status: implemented by #307 following [ADR-0013](../adr/0013-keycloak-oidc-identity-provider.md)
(Keycloak, Authorization Code Flow **with PKCE**, fail-closed token validation). This page describes
what the frontend actually does today, the configuration it needs, and what is deliberately deferred.

## The flow

1. **Sign in** — `/api/auth/login` (server route):
   - fails closed if `REX_SESSION_SECRET` is unset or shorter than 32 bytes;
   - if a valid session cookie is already present, redirects straight to `/overview`;
   - otherwise fetches the issuer's discovery document (`{issuer}/.well-known/openid-configuration`,
     bounded fetch) and fails closed on an unreachable or incomplete document;
   - generates `state`, `nonce` and a PKCE S256 pair (WebCrypto), seals them with a validated
     same-origin `returnTo` into a 10-minute HttpOnly attempt cookie (`rex.auth.attempt`), and
     redirects to the provider's authorization endpoint with
     `response_type=code`, `client_id`, `redirect_uri`, `scope=openid`, `state`, `nonce`,
     `code_challenge`, `code_challenge_method=S256`.
2. **Callback** — `/api/auth/callback`:
   - a provider `error` → the cancelled page with fixed copy (nothing from the provider is echoed);
   - missing/expired attempt cookie → cancelled (`expired`);
   - `state` mismatch → cancelled (`state`) — the response is never accepted without the binding;
   - exchanges the code with the verifier (optionally `client_secret_post` when
     `REX_OIDC_CLIENT_SECRET` is configured);
   - validates the ID token with `jose`: signature against the provider's JWKS (`kid`),
     `iss`, `aud`, `exp`, `nonce`, and algorithms limited to `RS256`/`ES256`/`EdDSA` —
     `none` and `HS256` are rejected by policy;
   - seals a session JWE (`dir` + `A256GCM`) into the `rex.session` cookie: `HttpOnly`,
     `SameSite=Lax`, `Path=/`, `Secure` on https, Max-Age bounded by the token expiry and 8 h;
   - clears the attempt cookie and redirects to the validated `returnTo` (same-origin relative
     paths only — no open redirect).
3. **Workspace boundary** — two layers:
   - the middleware redirects cookie-less requests to workspace paths into the login flow with a
     `next` parameter;
   - the `(workspace)` layout is the authoritative check: it decrypts the session cookie (Node
     runtime — the sealing secret stays server-side; middleware runs in the edge runtime where
     build-time environment inlining would make runtime secrets unsafe) and redirects when the
     session is missing, tampered with or expired.
4. **Sign out** — `/api/auth/logout`, POST-only (a GET returns 405), clears the session cookie and
   returns to the landing page.

## Tokens and secrets

- Tokens live **only** inside the encrypted HttpOnly cookie. They never reach browser JavaScript,
  `localStorage`, `sessionStorage`, URLs or logs — enforced by
  `tests/security/test_web_app.py::test_session_tokens_never_reach_browser_storage` and asserted in
  the browser E2E.
- The only client-side persistent value remains the theme preference (`rex.theme`, #305).
- Error pages carry fixed copy; provider bodies, token material and internals are never surfaced.

## Configuration

| Variable | Meaning |
|---|---|
| `REX_OIDC_ISSUER` | Keycloak realm issuer URL (discovery is fetched from it) |
| `REX_OIDC_CLIENT_ID` | The public OIDC client for the web app (`rex-web`) |
| `REX_OIDC_REDIRECT_URI` | Exact callback URL — must match the browsing origin, which keeps the session cookie on a single host |
| `REX_OIDC_CLIENT_SECRET` | Optional; enables confidential-client authentication on the token endpoint |
| `REX_SESSION_SECRET` | ≥ 32 bytes (base64 or UTF-8); seals the session and attempt cookies; **required** — without it authentication is unavailable and the workspace is closed |

## Deliberately deferred (do not assume them)

- **API token forwarding:** the REX API does not validate OIDC tokens yet — its
  `ProjectAuthorizer` is `DenyAll` by default with the dev-token stand-in
  (`services/api/src/rex_api/authorization.py`). Forwarding the browser session to the API arrives
  with API-side OIDC validation (ADR-0013 condition 1); until then no authenticated API call can be
  made from the UI.
- **Refresh tokens:** not stored or refreshed; an expired session means signing in again.
- **RP-initiated logout** (IdP end-session redirect): needs the end-session contract; sign-out
  clears the REX session only.

## Test map

- `apps/web/test/oidc.test.ts` — PKCE S256, authorization parameters, discovery fail-closed, code
  exchange (no body echo), the full ID-token rejection matrix.
- `apps/web/test/session.test.ts` — session roundtrip, tamper/foreign-secret/expiry rejection,
  cookie attributes, `returnTo` validation.
- `apps/web/e2e/fake-idp.ts` — a real HTTP IdP stand-in owned by the suite (discovery/authorization/
  token/JWKS with a test-generated RSA key; the app talks to it server-side, which page.route
  interception cannot cover).
- `apps/web/e2e/web.spec.ts` — unauthenticated redirect, fail-closed discovery, full happy path
  (session cookie flags, no tokens in storage), forged-state rejection, cancellation, sign-out.
- `tests/security/test_web_app.py` — repository-level guards for the CSP location, the OIDC route
  trio, PKCE usage, POST-only logout, server-side workspace protection and browser-storage rules.
