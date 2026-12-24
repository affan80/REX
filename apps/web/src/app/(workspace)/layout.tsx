// The authenticated workspace route group (issue #306). Every screen that
// belongs to the signed-in workstation renders inside AppShell via this
// layout. Authentication itself lands with #307; until then the shell is
// reachable without a session and every data-driven control stays disabled.

import type { ReactNode } from "react";

import { AppShell } from "@/components/shell/app-shell";
import { ThemeToggle } from "@/components/theme-toggle";

export default function WorkspaceLayout({ children }: { children: ReactNode }) {
  return (
    <AppShell actions={<ThemeToggle />}>{children}</AppShell>
  );
}
