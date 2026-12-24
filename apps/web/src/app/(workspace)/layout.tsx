// The authenticated workspace route group (issues #306 and #307). Every
// screen in this group renders inside AppShell and behind the session
// boundary: this layout is the authoritative server-side check — it decrypts
// the session cookie (Node runtime, so the sealing secret stays server-side)
// and redirects to the OIDC flow when the session is missing, tampered with
// or expired.

import type { ReactNode } from "react";
import { cookies } from "next/headers";
import { redirect } from "next/navigation";

import { AppShell } from "@/components/shell/app-shell";
import { ThemeToggle } from "@/components/theme-toggle";
import { SESSION_COOKIE_NAME, openSession, sessionSecretFromEnv } from "@/lib/session";

export default async function WorkspaceLayout({ children }: { children: ReactNode }) {
  const secret = sessionSecretFromEnv(process.env.REX_SESSION_SECRET);
  const sessionCookie = (await cookies()).get(SESSION_COOKIE_NAME)?.value;
  const session = secret && sessionCookie ? await openSession(sessionCookie, secret) : null;
  if (!session) {
    // Fail closed: no session, forged cookie, or expired session.
    redirect("/api/auth/login?next=/overview");
  }

  return (
    <AppShell actions={<ThemeToggle />} statusNote={`Signed in as ${session.subject}`}>
      {children}
    </AppShell>
  );
}
