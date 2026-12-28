/**
 * Global Workspace Shortcuts, `"system"` Theme Resolver & Pre-Paint Boot Pref Sync (`C4-020`).
 */

import { useEffect, useRef, useState } from "react";
import type { ThemePreference } from "../../bindings/client.js";

const INTERACTIVE_SPACE_SELECTOR =
  "button, a, input, textarea, select, [contenteditable='true'], [role='button'], [role='checkbox'], [role='tab']";

/** Persists `{ theme, language }` into `localStorage["vtx-boot-prefs"]` for `/boot-theme.js`. */
export function syncBootPrefsStorage(theme: ThemePreference, language: string): void {
  try {
    if (typeof window !== "undefined" && window.localStorage !== undefined) {
      window.localStorage.setItem(
        "vtx-boot-prefs",
        JSON.stringify({ theme, language: language === "ar" ? "ar" : "en" }),
      );
    }
  } catch {
    // Ignore restricted/private storage
  }
}

/** Resolves `ThemePreference` (`"system" | "dark" | "light"`) to an active `"dark" | "light"` theme. */
export function useResolvedTheme(preference: ThemePreference): "dark" | "light" {
  const [systemTheme, setSystemTheme] = useState<"dark" | "light">(() => {
    if (typeof window !== "undefined" && typeof window.matchMedia === "function") {
      return window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
    }
    return "dark";
  });

  useEffect(() => {
    if (
      preference !== "system" ||
      typeof window === "undefined" ||
      typeof window.matchMedia !== "function"
    ) {
      return undefined;
    }
    const media = window.matchMedia("(prefers-color-scheme: light)");
    setSystemTheme(media.matches ? "light" : "dark");
    const onChange = (ev: MediaQueryListEvent): void => {
      setSystemTheme(ev.matches ? "light" : "dark");
    };
    media.addEventListener?.("change", onChange);
    return () => media.removeEventListener?.("change", onChange);
  }, [preference]);

  return preference === "system" ? systemTheme : preference;
}

export interface WorkspaceShortcutsOptions {
  readonly enabled: boolean;
  readonly anyModalOpen: boolean;
  readonly onNewUrl: () => void;
  readonly onFocusSearch: () => void;
  readonly onPauseAll: () => void;
  readonly onOpenSettings: () => void;
  readonly onOpenDiagnostics: () => void;
  readonly onTogglePauseSelected: () => void;
  readonly onSoftDeleteSelected: () => void;
  readonly onPermanentDeleteSelected: () => void;
  readonly onEscape: () => void;
}

export function useWorkspaceShortcuts(options: WorkspaceShortcutsOptions): void {
  const optRef = useRef(options);
  optRef.current = options;

  useEffect(() => {
    if (!options.enabled) return undefined;

    const onKeyDown = (ev: KeyboardEvent): void => {
      const cur = optRef.current;
      const target = ev.target instanceof Element ? ev.target : null;
      const tag = target?.tagName ?? "";
      const inEditable =
        tag === "INPUT" ||
        tag === "TEXTAREA" ||
        tag === "SELECT" ||
        target?.getAttribute("contenteditable") === "true";

      if (ev.key === "Escape") {
        cur.onEscape();
        return;
      }

      const lower = ev.key.toLowerCase();
      if (ev.ctrlKey && !ev.altKey && !ev.shiftKey && lower === "n" && !cur.anyModalOpen) {
        ev.preventDefault();
        cur.onNewUrl();
        return;
      }
      if (ev.ctrlKey && !ev.altKey && !ev.shiftKey && lower === "f" && !cur.anyModalOpen) {
        ev.preventDefault();
        cur.onFocusSearch();
        return;
      }
      if (ev.ctrlKey && ev.shiftKey && !ev.altKey && lower === "p" && !cur.anyModalOpen) {
        ev.preventDefault();
        cur.onPauseAll();
        return;
      }
      if (ev.ctrlKey && !ev.altKey && !ev.shiftKey && ev.key === "," && !cur.anyModalOpen) {
        ev.preventDefault();
        cur.onOpenSettings();
        return;
      }
      if (ev.ctrlKey && ev.shiftKey && !ev.altKey && lower === "d" && !cur.anyModalOpen) {
        ev.preventDefault();
        cur.onOpenDiagnostics();
        return;
      }

      if (inEditable || cur.anyModalOpen) return;

      if (ev.key === " ") {
        if (target !== null && target.closest(INTERACTIVE_SPACE_SELECTOR) !== null) {
          return;
        }
        ev.preventDefault();
        cur.onTogglePauseSelected();
      } else if (ev.key === "Delete") {
        ev.preventDefault();
        if (ev.shiftKey) {
          cur.onPermanentDeleteSelected();
        } else {
          cur.onSoftDeleteSelected();
        }
      }
    };

    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [options.enabled]);
}
