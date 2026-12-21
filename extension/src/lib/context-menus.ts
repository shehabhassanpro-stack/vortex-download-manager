/**
 * MV3-Safe Idempotent Context Menus & Bilingual Title Sync (`P2-T11`).
 *
 * Registers 3 context menu items cleanly across SW restarts (via `removeAll` + `lastError` guard)
 * and updates all 3 localized titles live whenever `"en"` <-> `"ar"` changes.
 */

import { CONTEXT_MENU_LABELS, type ExtensionLocale } from "./i18n";

export const CONTEXT_MENU_LINK_ID = "vortex-download-link";
export const CONTEXT_MENU_GRAB_ALL_ID = "vortex-grab-all-links";
export const CONTEXT_MENU_GRAB_SELECTED_ID = "vortex-grab-selected-links";

export type VortexMenuContext = "link" | "page" | "selection";

export interface ContextMenuCreateSpec {
  readonly id: string;
  readonly title: string;
  readonly contexts: readonly [VortexMenuContext, ...VortexMenuContext[]];
}

export interface ContextMenusApiLike {
  removeAll(callback?: () => void): void;
  create(
    createProperties: chrome.contextMenus.CreateProperties,
    callback?: () => void,
  ): number | string;
  update(
    id: string | number,
    updateProperties: { readonly title?: string },
    callback?: () => void,
  ): void;
}

export function buildVortexContextMenuSpecs(
  locale: ExtensionLocale,
): readonly ContextMenuCreateSpec[] {
  const labels = CONTEXT_MENU_LABELS[locale];
  return [
    {
      id: CONTEXT_MENU_LINK_ID,
      title: labels.contextMenuTitle,
      contexts: ["link"],
    },
    {
      id: CONTEXT_MENU_GRAB_ALL_ID,
      title: labels.contextMenuGrabAllTitle,
      contexts: ["page"],
    },
    {
      id: CONTEXT_MENU_GRAB_SELECTED_ID,
      title: labels.contextMenuGrabSelectedTitle,
      contexts: ["selection"],
    },
  ];
}

function consumeRuntimeLastError(): void {
  if (typeof chrome !== "undefined" && chrome.runtime !== undefined) {
    void chrome.runtime.lastError;
  }
}

/**
 * Idempotently clears and registers all 3 Vortex MV3 context menu items without duplicate-ID errors.
 */
export function registerVortexContextMenus(
  api: ContextMenusApiLike | undefined,
  locale: ExtensionLocale,
): void {
  if (api === undefined) {
    return;
  }
  const specs = buildVortexContextMenuSpecs(locale);
  api.removeAll(() => {
    consumeRuntimeLastError();
    for (const spec of specs) {
      try {
        const contexts: [VortexMenuContext, ...VortexMenuContext[]] = [
          spec.contexts[0],
          ...spec.contexts.slice(1),
        ];
        api.create(
          {
            id: spec.id,
            title: spec.title,
            contexts,
          },
          consumeRuntimeLastError,
        );
      } catch {
        // Ignore duplicate-ID race across concurrent SW wake events
      }
    }
  });
}

/**
 * Updates all 3 context menu titles live when the user or Core switches `"en"` <-> `"ar"`.
 */
export function updateVortexContextMenuTitles(
  api: ContextMenusApiLike | undefined,
  locale: ExtensionLocale,
): void {
  if (api === undefined) {
    return;
  }
  for (const spec of buildVortexContextMenuSpecs(locale)) {
    try {
      api.update(spec.id, { title: spec.title }, consumeRuntimeLastError);
    } catch {
      // Menu item not yet registered
    }
  }
}
