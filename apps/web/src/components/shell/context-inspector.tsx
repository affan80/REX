"use client";

// The optional right-hand context inspector (issue #306). It is a placeholder
// by design: it will carry artifact, evidence and finding context once those
// screens exist. Until then it renders an explicit empty state — never mock
// content — and it collapses away so it cannot force horizontal overflow.

import type { ReactNode } from "react";

export function ContextInspector({ open, children }: { open: boolean; children?: ReactNode }) {
  if (!open) return null;
  return (
    <aside className="shell__inspector" aria-label="Context inspector">
      <h2 className="shell__inspector-title">Context</h2>
      {children ?? (
        <p className="shell__inspector-empty">
          Nothing selected. Artifact and evidence context appear here once those screens are
          available; there is no live data to show yet.
        </p>
      )}
    </aside>
  );
}
