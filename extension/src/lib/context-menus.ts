/**
 * MV3-Safe Idempotent Serialized Context Menus & Bilingual Title Sync (`P2-T11` / `C4-040`).
 *
 * Registers 3 context menu items cleanly across `onInstalled` and `onStartup` (serializing
 * `removeAll` -> `create` so concurrent `update` calls never race) and expands the link item
 * to `["link", "video", "audio"]` so `info.srcUrl` is live.
 */

import { CONTEXT_MENU_LABELS, type ExtensionLocale } from "./i18n";

export const CONTEXT_MENU_LINK_ID = "vortex-download-link";
export const CONTEXT_MENU_GRAB_ALL_ID = "vortex-grab-all-links";
export const CONTEXT_MENU_GRAB_SELECTED_ID = "vortex-grab-selected-links";

export type VortexMenuContext = "link" | "video" | "audio" | "page" | "selection";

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

let inFlightMenuOp: Promise<void> | null = null;

export function buildVortexContextMenuSpecs(
  locale: ExtensionLocale,
): readonly ContextMenuCreateSpec[] {
  const labels = CONTEXT_MENU_LABELS[locale];
  return [
    {
      id: CONTEXT_MENU_LINK_ID,
      title: labels.contextMenuTitle,
      contexts: ["link", "video", "audio"],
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

function runSerializedMenuOp(task: (done: () => void) => void): Promise<void> {
  const runNow = (): Promise<void> => {
    let finishedSync = false;
    let resolveFn: (() => void) | undefined;
    const p = new Promise<void>((resolve) => {
      resolveFn = resolve;
    });
    const done = (): void => {
      finishedSync = true;
      if (inFlightMenuOp === p) {
        inFlightMenuOp = null;
      }
      resolveFn?.();
    };
    try {
      task(done);
    } catch {
      done();
    }
    if (!finishedSync) {
      inFlightMenuOp = p;
    }
    return p;
  };

  if (inFlightMenuOp === null) {
    return runNow();
  }
  const chained = inFlightMenuOp.catch(() => undefined).then(() => runNow());
  inFlightMenuOp = chained;
  void chained.finally(() => {
    if (inFlightMenuOp === chained) {
      inFlightMenuOp = null;
    }
  });
  return chained;
}

/**
 * Idempotently clears and registers all 3 Vortex MV3 context menu items without duplicate-ID races.
 */
export function registerVortexContextMenus(
  api: ContextMenusApiLike | undefined,
  locale: ExtensionLocale,
): Promise<void> {
  if (api === undefined) {
    return Promise.resolve();
  }
  const specs = buildVortexContextMenuSpecs(locale);
  return runSerializedMenuOp((done) => {
    api.removeAll(() => {
      consumeRuntimeLastError();
      let remaining = specs.length;
      if (remaining === 0) {
        done();
        return;
      }
      const onCreated = (): void => {
        consumeRuntimeLastError();
        remaining -= 1;
        if (remaining <= 0) {
          done();
        }
      };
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
            onCreated,
          );
        } catch {
          onCreated();
        }
      }
    });
  });
}

/**
 * Updates all 3 context menu titles live after any pending registration settles (`C4-040`).
 */
export function updateVortexContextMenuTitles(
  api: ContextMenusApiLike | undefined,
  locale: ExtensionLocale,
): Promise<void> {
  if (api === undefined) {
    return Promise.resolve();
  }
  const specs = buildVortexContextMenuSpecs(locale);
  return runSerializedMenuOp((done) => {
    let remaining = specs.length;
    if (remaining === 0) {
      done();
      return;
    }
    const onUpdated = (): void => {
      consumeRuntimeLastError();
      remaining -= 1;
      if (remaining <= 0) {
        done();
      }
    };
    for (const spec of specs) {
      try {
        api.update(spec.id, { title: spec.title }, onUpdated);
      } catch {
        onUpdated();
      }
    }
  });
}
