"use client";

// AppShell: the workspace chrome for REX (issue #306).
//
// Layout: left sidebar (240px, collapsible to 68px), topbar (~60px), flexible
// main, optional right inspector (300–340px), bottom status strip (~28px).
// Below 1024px the sidebar becomes a drawer opened from the topbar.
//
// Keyboard support: a skip link, real links/buttons throughout, Escape closes
// the drawer and returns focus to the trigger.

import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";

import { ContextInspector } from "@/components/shell/context-inspector";
import { Sidebar } from "@/components/shell/sidebar";
import { StatusBar } from "@/components/shell/status-bar";
import { Topbar } from "@/components/shell/topbar";
type AppShellProps = {
  /** Page content; the shell never touches it beyond layout. */
  children: ReactNode;
  /** Right-hand controls for the topbar (theme toggle). */
  actions?: ReactNode;
  /** Whether the current page offers inspector context. Default: no. */
  inspectorAvailable?: boolean;
  /** Optional inspector content for pages that have real context. */
  inspectorContent?: ReactNode;
  /** Status-strip note; the server layout computes it from the session. */
  statusNote?: string;
};

export function AppShell({ children, actions, inspectorAvailable = false, inspectorContent, statusNote }: AppShellProps) {
  const [collapsed, setCollapsed] = useState(false);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [inspectorOpen, setInspectorOpen] = useState(false);
  const drawerTriggerRef = useRef<HTMLButtonElement>(null);
  const drawerNavRef = useRef<HTMLElement>(null);
  const returnFocusToTrigger = useRef(false);

  // Escape closes the drawer; focus returns to the trigger afterwards.
  useEffect(() => {
    if (!drawerOpen) return;
    function onKeyDown(event: KeyboardEvent) {
      if (event.key === "Escape") {
        // The trigger button is not mounted while the drawer is open (the
        // topbar renders the close control instead), so the ref is null
        // here. Flag it and focus after the state flip remounts it.
        returnFocusToTrigger.current = true;
        setDrawerOpen(false);
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [drawerOpen]);

  // Move focus into the drawer when it opens (mount effect of the nav).
  useEffect(() => {
    if (drawerOpen) drawerNavRef.current?.focus();
  }, [drawerOpen]);

  // Focus return: effects run after the commit, so the remounted trigger's
  // ref is live by now (issue #316: focus is never lost behind the drawer).
  useEffect(() => {
    if (!drawerOpen && returnFocusToTrigger.current) {
      returnFocusToTrigger.current = false;
      drawerTriggerRef.current?.focus();
    }
  }, [drawerOpen]);

  const closeDrawer = useCallback(() => setDrawerOpen(false), []);

  return (
    <div
      className={[
        "shell",
        collapsed ? "shell--collapsed" : "",
        drawerOpen ? "shell--drawer-open" : "",
        inspectorOpen && inspectorAvailable ? "shell--inspector" : "",
      ]
        .filter(Boolean)
        .join(" ")}
    >
      <a className="shell__skip-link" href="#shell-main">
        Skip to content
      </a>

      <div className="shell__drawer-backdrop" onClick={closeDrawer} />

      <Sidebar
        collapsed={collapsed}
        drawerOpen={drawerOpen}
        onCollapseToggle={() => setCollapsed((value) => !value)}
        onDrawerClose={closeDrawer}
        navRef={drawerNavRef}
      />

      <Topbar
        drawerOpen={drawerOpen}
        onDrawerOpen={() => setDrawerOpen(true)}
        onDrawerClose={closeDrawer}
        inspectorOpen={inspectorOpen}
        onInspectorToggle={() => setInspectorOpen((value) => !value)}
        actions={actions}
        drawerTriggerRef={drawerTriggerRef}
      />

      <main className="shell__main" id="shell-main" tabIndex={-1}>
        <div className="shell__content">{children}</div>
        <ContextInspector open={inspectorOpen}>{inspectorContent}</ContextInspector>
      </main>

      <StatusBar note={statusNote ?? "No authenticated session"} />
    </div>
  );
}
