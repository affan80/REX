// Sign-in outcome page (issue #307). Fixed, honest copy per reason; nothing
// about the provider, the request or any token is disclosed. Reasons come
// only from the app's own redirects (enum), never from user input.

import Link from "next/link";

const REASONS: Record<string, string> = {
  denied: "You cancelled sign-in, or the identity provider refused the request.",
  expired: "The sign-in attempt expired or was incomplete. Start again.",
  state: "We could not verify that this response belongs to the sign-in you started, so it was rejected.",
  invalid: "The sign-in response could not be verified, so it was rejected.",
  unavailable: "Authentication is temporarily unavailable. Try again shortly.",
};

export default async function AuthCancelledPage({
  searchParams,
}: {
  searchParams: Promise<{ reason?: string }>;
}) {
  const { reason } = await searchParams;
  const explanation = (reason && REASONS[reason]) || "Sign-in did not complete.";
  return (
    <main>
      <h1>Sign-in did not complete</h1>
      <p>{explanation}</p>
      <p>
        <Link href="/overview">Try again</Link>
      </p>
    </main>
  );
}
