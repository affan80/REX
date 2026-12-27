// The authenticated workspace route group (issues #306, #307 and the refresh
// lifecycle #341). Every screen in this group renders inside AppShell and
// behind the session boundary: this layout is the authoritative server-side
// check — it decrypts the session cookie (Node runtime, so the sealing secret
// stays server-side) and refuses the workspace when the session is missing,
// tampered with or expired.
//
// Refresh (issue #341): an expired-but-refreshable session is redirected into
// /api/auth/refresh with the deep link preserved, so an expired provider
// token renews transparently inside the bounded session window instead of
// costing a full re-login. Sessions close to expiry are proactively renewed
// the same way. A session that cannot be refreshed falls back to the login
// flow, which preserves the deep link too.

import type { ReactNode } from "react";
import { cookies, headers } from "next/headers";
import { redirect } from "next/navigation";

import { AppShell } from "@/components/shell/app-shell";
import { ThemeToggle } from "@/components/theme-toggle";
import {
  REFRESH_WINDOW_SECONDS,
  SESSION_COOKIE_NAME,
  openRefreshableSession,
  openSession,
  sessionSecretFromEnv,
} from "@/lib/session";

/** The deep link this request was addressed to, as noted by the middleware. */
async function currentPath(): Promise<string> {
  const noted = (await headers()).get("x-rex-path");
  return noted && noted.startsWith("/") && !noted.startsWith("//") ? noted : "/overview";
}

export default async function WorkspaceLayout({ children }: { children: ReactNode }) {
  const secret = sessionSecretFromEnv(process.env.REX_SESSION_SECRET);
  const sessionCookie = (await cookies()).get(SESSION_COOKIE_NAME)?.value;
  const session = secret && sessionCookie ? await openSession(sessionCookie, secret) : null;
  const path = await currentPath();

  if (!session) {
    // Fail closed: no session, forged cookie, or expired session. An expired
    // session that still carries a refresh token gets a transparent renewal
    // (bounded window, deep link preserved); everything else re-authenticates.
    const refreshable =
      secret && sessionCookie ? await openRefreshableSession(sessionCookie, secret) : null;
    if (refreshable) {
      redirect(`/api/auth/refresh?next=${encodeURIComponent(path)}`);
    }
    redirect(`/api/auth/login?next=${encodeURIComponent(path)}`);
  }

  // Proactive renewal: a session inside the refresh window is renewed before
  // it expires, again preserving the deep link. The refreshed session is
  // far from expiry, so this never loops.
  if (
    session.refreshToken &&
    session.expiresAt - Math.floor(Date.now() / 1000) < REFRESH_WINDOW_SECONDS
  ) {
    redirect(`/api/auth/refresh?next=${encodeURIComponent(path)}`);
  }

  return (
    <AppShell actions={<ThemeToggle />} statusNote={`Signed in as ${session.subject}`}>
      {children}
    </AppShell>
  );
}
