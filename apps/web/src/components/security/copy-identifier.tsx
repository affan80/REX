"use client";

// CopyIdentifier (issue #313): copies a contract identifier (hash, id, jti)
// to the clipboard. The value is never truncated or rewrapped by the UI; the
// outcome is announced through a polite live region so screen readers get the
// "Copied" confirmation. No clipboard access means an honest failure message,
// never a fake success.

import { useCallback, useEffect, useRef, useState } from "react";

type CopyState = "idle" | "copied" | "failed";

export function CopyIdentifier({
  label,
  value,
  mono = true,
  inline = false,
}: {
  label: string;
  value: string;
  /** Render the value in the monospace face (default for identifiers). */
  mono?: boolean;
  /** Compact layout for embedding inside a provenance row. */
  inline?: boolean;
}) {
  const [state, setState] = useState<CopyState>("idle");
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    return () => {
      if (timer.current) clearTimeout(timer.current);
    };
  }, []);

  const copy = useCallback(async () => {
    try {
      await navigator.clipboard.writeText(value);
      setState("copied");
    } catch {
      // Clipboard can be unavailable (permissions, non-secure context).
      setState("failed");
    } finally {
      if (timer.current) clearTimeout(timer.current);
      timer.current = setTimeout(() => setState("idle"), 2_000);
    }
  }, [value]);

  return (
    <span className={inline ? "sec__copy sec__copy--inline" : "sec__copy"}>
      <span className={mono ? "sec__mono" : undefined}>{value}</span>
      <button
        type="button"
        className="sec__copy-button"
        onClick={() => void copy()}
        aria-label={`Copy ${label}`}
      >
        Copy
      </button>
      <span className="sec__copy-status" role="status" aria-live="polite">
        {state === "copied" ? "Copied" : state === "failed" ? "Copy failed — select the text instead" : ""}
      </span>
    </span>
  );
}
