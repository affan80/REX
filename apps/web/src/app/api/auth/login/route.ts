// OIDC login redirect (issue #91, ADR-0013).

import { NextResponse } from "next/server";

export async function GET() {
  const issuer = process.env.REX_OIDC_ISSUER || "http://localhost:8080/realms/rex";
  const clientId = process.env.REX_OIDC_CLIENT_ID || "rex-web";
  const redirectUri = process.env.REX_OIDC_REDIRECT_URI || "http://localhost:3000/api/auth/callback";
  const authUrl = `${issuer}/protocol/openid-connect/auth?client_id=${clientId}&redirect_uri=${encodeURIComponent(redirectUri)}&response_type=code&scope=openid`;

  return NextResponse.redirect(authUrl);
}
