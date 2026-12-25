"use client";

// Topbar for the REX workspace shell (issue #306): drawer trigger on narrow
// screens, breadcrumbs, and the right-hand controls. There is deliberately no
// account menu: authentication is not wired yet (#307), so no account control
// may pretend to exist.

import type { ReactNode, RefObject } from "react";

import { Breadcrumbs } from "@/components/shell/breadcrumbs";

type TopbarProps = {
  drawerOpen: boolean;
  onDrawerOpen: () => void;
  onDrawerClose: () => void;
  inspectorOpen: boolean;
  onInspectorToggle: () => void;
  /** Right-hand controls; the shell passes the theme toggle here. */
  actions?: ReactNode;
  /** Ref to the drawer trigger, so Escape can return focus to it (#316). */
  drawerTriggerRef?: RefObject<HTMLButtonElement | null>;
};

export function Topbar({
  drawerOpen,
  onDrawerOpen,
  onDrawerClose,
  inspectorOpen,
  onInspectorToggle,
  actions,
  drawerTriggerRef,
}: TopbarProps) {
  return (
    <header className="shell__topbar">
      {drawerOpen ? (
        <button
          type="button"
          className="shell__drawer-close"
          onClick={onDrawerClose}
          aria-label="Close navigation"
        >
          {"\u2190"}
        </button>
      ) : (
        <button
          type="button"
          className="shell__drawer-open"
          onClick={onDrawerOpen}
          aria-label="Open navigation"
          aria-expanded={drawerOpen}
          ref={drawerTriggerRef}
        >
          <span aria-hidden="true">{"\u2261"}</span>
        </button>
      )}

      <Breadcrumbs />

      <div className="shell__topbar-actions">
        <button
          type="button"
          className={["shell__topbar-btn", inspectorOpen ? "shell__topbar-btn--active" : ""]
            .filter(Boolean)
            .join(" ")}
          onClick={onInspectorToggle}
          aria-pressed={inspectorOpen}
          aria-label="Toggle context inspector"
          title="Toggle context inspector"
        >
          Inspector
        </button>
        {actions}
      </div>
    </header>
  );
}
