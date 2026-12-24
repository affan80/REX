// REX web app home page (issue #91). Public landing: the workspace shell
// lives under the (workspace) route group (issue #306); sign-in leads there.

import { ThemeToggle } from "@/components/theme-toggle";

export default function Home() {
  return (
    <main>
      <div className="landing-theme-toggle">
        <ThemeToggle />
      </div>
      <h1>REX</h1>
      <p>AI-assisted reverse-engineering and security-research platform.</p>
      <p>
        <a href="/api/auth/login">Sign in</a>
      </p>
    </main>
  );
}
