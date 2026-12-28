/* global document, localStorage, window */
/* Pre-paint theme/language/dir hydrator (`C4-016` / `W4-R4-08`).
 * Loaded as an external `/boot-theme.js` script to comply strictly with `script-src 'self'` CSP.
 */
(() => {
  try {
    const raw = localStorage.getItem("vtx-boot-prefs");
    if (!raw) return;
    const parsed = JSON.parse(raw);
    if (typeof parsed !== "object" || parsed === null) return;

    const root = document.documentElement;
    if (parsed.language === "ar" || parsed.language === "en") {
      root.lang = parsed.language;
      root.dir = parsed.language === "ar" ? "rtl" : "ltr";
    }

    if (parsed.theme === "light" || parsed.theme === "dark") {
      root.setAttribute("data-theme", parsed.theme);
    } else if (parsed.theme === "system") {
      const prefersLight =
        typeof window.matchMedia === "function" &&
        window.matchMedia("(prefers-color-scheme: light)").matches;
      root.setAttribute("data-theme", prefersLight ? "light" : "dark");
    }
  } catch {
    // Ignore corrupt or restricted storage; defaults in index.html remain active.
  }
})();
