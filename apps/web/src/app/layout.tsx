import type { Metadata } from "next";
import { headers } from "next/headers";

import { ThemeToggle } from "@/components/theme-toggle";
import { THEME_INIT_SCRIPT } from "@/lib/theme";

// oxlint-disable-next-line import/no-unassigned-import -- Next.js CSS entry point
import "./globals.css";

export const metadata: Metadata = {
  title: "REX",
  description: "AI-assisted reverse-engineering and security-research platform",
};

export default async function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  // The nonce comes from the CSP middleware; Next.js also reads the same CSP
  // header and stamps the nonce on its own inline bootstrap scripts. Reading
  // headers() makes routes render per request, which is what keeps every
  // nonce matching the response it ships with.
  const nonce = (await headers()).get("x-nonce") ?? undefined;
  return (
    // suppressHydrationWarning: the pre-paint init script may have set
    // data-theme from the stored preference before React hydrates.
    <html lang="en" suppressHydrationWarning>
      <body>
        {/* CSP-noncéd static initializer: applies the stored theme before
            first paint so a light-theme user sees no dark flash. */}
        <script nonce={nonce} dangerouslySetInnerHTML={{ __html: THEME_INIT_SCRIPT }} />
        <ThemeToggle />
        {children}
      </body>
    </html>
  );
}
