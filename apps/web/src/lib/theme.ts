// Theme helpers for the REX dark-first foundation (issue #305).
//
// The theme is one attribute on <html>: absent or "dark" = the dark default
// (`:root` in globals.css), "light" switches to `[data-theme="light"]`.
// The ONLY thing persisted is the appearance preference in localStorage —
// never credentials or tokens (issue #305 task 4).

export const THEME_STORAGE_KEY = "rex.theme";

export type Theme = "dark" | "light";

/**
 * The static, CSP-pinned inline script that runs before first paint.
 *
 * It re-applies the stored preference so a returning light-theme user does
 * not get a dark flash. It sets no defaults of its own: absent storage means
 * the CSS dark default stands. `script-src` in next.config.mjs carries the
 * SHA-256 hash of this exact string; `test/theme-csp.test.ts` fails if the
 * two drift apart.
 */
export const THEME_INIT_SCRIPT =
  '(function(){try{var t=localStorage.getItem("rex.theme");if(t==="light"||t==="dark"){document.documentElement.dataset.theme=t}}catch(e){}})()';

export function readStoredTheme(storage: Pick<Storage, "getItem">): Theme | null {
  try {
    const value = storage.getItem(THEME_STORAGE_KEY);
    return value === "light" || value === "dark" ? value : null;
  } catch {
    return null;
  }
}

export function applyTheme(theme: Theme): void {
  document.documentElement.dataset.theme = theme;
}

export function storeTheme(theme: Theme, storage: Pick<Storage, "setItem">): void {
  try {
    storage.setItem(THEME_STORAGE_KEY, theme);
  } catch {
    // A blocked or full localStorage must not break the toggle: the
    // in-memory attribute still switches the current view.
  }
}
