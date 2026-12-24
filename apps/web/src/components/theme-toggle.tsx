"use client";

// The theme toggle (issue #305): the only UI needed to make the light theme
// selectable. It flips one attribute on <html> and persists only the
// appearance preference. No provider, no context, no dependency.

import { useEffect, useState } from "react";

import { applyTheme, storeTheme, type Theme } from "@/lib/theme";

function opposite(theme: Theme): Theme {
  return theme === "dark" ? "light" : "dark";
}

export function ThemeToggle() {
  // Server render and first client render both say "dark": the init script
  // may have set data-theme="light" before hydration, so the effect below
  // corrects the label once on mount (a label swap, not a style flash —
  // the CSS was already right).
  const [theme, setTheme] = useState<Theme>("dark");

  useEffect(() => {
    const current = document.documentElement.dataset.theme;
    if (current === "light" || current === "dark") {
      setTheme(current);
    } else {
      // No preference stored yet: record the dark default so the toggle
      // shows a real state before the first click.
      applyTheme("dark");
    }
  }, []);

  function toggle() {
    const next = opposite(
      document.documentElement.dataset.theme === "light" ? "light" : "dark",
    );
    applyTheme(next);
    storeTheme(next, window.localStorage);
    setTheme(next);
  }

  return (
    <button
      type="button"
      onClick={toggle}
      data-testid="theme-toggle"
      aria-label={`Switch to ${opposite(theme)} theme`}
      style={{
        position: "fixed",
        top: "var(--rex-space-3)",
        right: "var(--rex-space-3)",
        padding: "var(--rex-space-2) var(--rex-space-3)",
        fontSize: "var(--rex-text-sm)",
        color: "var(--rex-color-text-secondary)",
        backgroundColor: "var(--rex-color-surface-1)",
        border: "1px solid var(--rex-color-border)",
        borderRadius: "var(--rex-radius-md)",
        cursor: "pointer",
      }}
    >
      {opposite(theme) === "light" ? "Light" : "Dark"}
    </button>
  );
}
