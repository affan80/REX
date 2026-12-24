// REX web app home page (issue #91; session-aware since #307). Public
// landing: signed-out visitors get the sign-in entry, signed-in users get
// the workspace link and the POST-only sign-out control.

import { cookies } from "next/headers";

import { ThemeToggle } from "@/components/theme-toggle";
import { SESSION_COOKIE_NAME, openSession, sessionSecretFromEnv } from "@/lib/session";

export default async function Home() {
  const secret = sessionSecretFromEnv(process.env.REX_SESSION_SECRET);
  const sessionCookie = (await cookies()).get(SESSION_COOKIE_NAME)?.value;
  const session = secret && sessionCookie ? await openSession(sessionCookie, secret) : null;

  return (
    <main>
      <div className="landing-theme-toggle">
        <ThemeToggle />
      </div>
      <h1>REX</h1>
      <p>AI-assisted reverse-engineering and security-research platform.</p>
      {session ? (
        <>
          <p>
            <a href="/overview">Open workspace</a>
          </p>
          <form action="/api/auth/logout" method="post">
            <button type="submit">Sign out</button>
          </form>
        </>
      ) : (
        <p>
          <a href="/api/auth/login">Sign in</a>
        </p>
      )}
    </main>
  );
}
