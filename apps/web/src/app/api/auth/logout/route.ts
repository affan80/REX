// Logout (issue #307): POST-only so a cross-site GET or image request cannot
// end a session. Clears the session cookie and returns to the landing page.
// RP-initiated IdP logout is deliberately deferred (needs the end-session
// contract); this clears the REX session itself.

import { NextResponse } from "next/server";
import { SESSION_COOKIE_NAME } from "@/lib/session";

export async function POST(request: Request) {
  const response = NextResponse.redirect(new URL("/", request.url), { status: 303 });
  response.cookies.set(SESSION_COOKIE_NAME, "", {
    httpOnly: true,
    sameSite: "lax",
    path: "/",
    maxAge: 0,
    secure: new URL(request.url).protocol === "https:",
  });
  return response;
}

export async function GET() {
  return new Response("Method not allowed", { status: 405, headers: { Allow: "POST" } });
}
