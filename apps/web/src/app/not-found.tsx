// Global not-found page (issue #315): restrained, actionable, no internals.

import Link from "next/link";

export default function NotFound() {
  return (
    <main>
      <h1>Page not found</h1>
      <p>The address does not match anything in this workspace.</p>
      <p>
        <Link href="/overview">Go to the workspace</Link> or <Link href="/">return to the start</Link>.
      </p>
    </main>
  );
}
