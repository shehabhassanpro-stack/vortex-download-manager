/**
 * MV3 Background Context-Menu, Batch-Grab & Privacy-Gated Passive Observer Helpers (`C4-039` / `C4-040` / `C4-043` / `C4-050`).
 *
 * Extracted cleanly from `entrypoints/background.ts` so the service worker entrypoint stays
 * focused, well under the `<= 650` Prod LOC ceiling, and strictly preserves compile-time
 * `import.meta.env.BROWSER === "firefox"` tree-shaking in `background.ts`.
 */

import { isAllowedTransferUrl } from "@vortex/protocol";
import { dispatchOriginSafeBatch } from "./batch-dispatch";
import type { BatchScanScope, ScannedBatchLink } from "./batch-grabber";
import type { CaptureDecisionEngine } from "./capture-engine";
import {
  CONTEXT_MENU_GRAB_ALL_ID,
  CONTEXT_MENU_GRAB_SELECTED_ID,
  CONTEXT_MENU_LINK_ID,
} from "./context-menus";
import {
  collectIsolatedMergedCookies,
  deriveTopLevelSite,
  type CookiesApiWithStores,
} from "./cookies";
import type { NativeBridgeClient } from "./live-handoff";
import { classifyWebRequestMedia, type TabMediaCatalog } from "./media-detector";
import { generateUuidV7, type ExtensionRingBuffer } from "./ring-buffer";
import type { BrowserFallbackBypass, CoalescingSessionGate } from "./session-hydration";

export interface ExtendedTab extends chrome.tabs.Tab {
  readonly cookieStoreId?: string;
}

export interface ExtendedWebRequestDetails extends chrome.webRequest.WebResponseHeadersDetails {
  readonly incognito?: boolean;
  readonly cookieStoreId?: string;
  readonly documentUrl?: string;
}

export interface BackgroundObserverDeps {
  readonly engine: CaptureDecisionEngine;
  readonly bridge: NativeBridgeClient;
  readonly catalog: TabMediaCatalog;
  readonly ring: ExtensionRingBuffer;
  readonly cookiesApi: CookiesApiWithStores;
  readonly sessionGate: CoalescingSessionGate;
  readonly fallbackBypass: BrowserFallbackBypass;
  readonly tabIncognitoMap: Map<number, boolean>;
  readonly updateTabBadge: (tabId: number) => void;
  readonly persistSessionState: () => void;
}

export function createTabLinkGrabber(deps: BackgroundObserverDeps): (
  tabId: number,
  scope: BatchScanScope,
) => Promise<{
  readonly ok: boolean;
  readonly sent: number;
  readonly truncatedByCount?: boolean;
  readonly truncatedBySize?: boolean;
  readonly error?: string;
}> {
  return async (tabId, scope) => {
    await deps.sessionGate.whenHydrated();
    const traceId = generateUuidV7();
    try {
      const tab = (await chrome.tabs.get(tabId)) as ExtendedTab;
      const tabUrl = tab.url ?? "";
      const isIncognito = tab.incognito === true || tab.cookieStoreId === "firefox-private";
      const rules = deps.engine.currentRules();
      if (isIncognito && !rules.captureInIncognito) {
        return { ok: false, sent: 0, error: "Incognito capture disabled" };
      }
      if (!isAllowedTransferUrl(tabUrl)) {
        return { ok: false, sent: 0, error: "Active tab is not an HTTP(S) page" };
      }
      // `C4-046`: Do NOT expose global `excludedHosts` to content scripts; `dispatchOriginSafeBatch` filters in SW
      const scanResp = (await chrome.tabs.sendMessage(tabId, {
        kind: "vortex.scanLinks",
        scope,
        extensions: rules.extensions,
      })) as { readonly ok?: boolean; readonly links?: readonly ScannedBatchLink[] } | undefined;

      const links = Array.isArray(scanResp?.links) ? scanResp.links : [];
      if (links.length === 0) {
        return { ok: true, sent: 0 };
      }
      const res = await dispatchOriginSafeBatch(
        links,
        {
          tabUrl,
          incognito: isIncognito,
          userAgent: navigator.userAgent,
          cookiesApi: deps.cookiesApi,
          excludedHosts: rules.excludedHosts,
          rules,
          tabId,
          ...(tab.cookieStoreId !== undefined ? { cookieStoreId: tab.cookieStoreId } : {}),
        },
        deps.bridge,
        traceId,
      );
      deps.ring.push("INFO", traceId, "batch.sent", `scope=${scope} count=${res.sent}`);
      deps.persistSessionState();
      return {
        ok: true,
        sent: res.sent,
        truncatedByCount: res.truncatedByCount,
        truncatedBySize: res.truncatedBySize,
      };
    } catch (err: unknown) {
      const detail = err instanceof Error ? err.message : String(err);
      deps.ring.push("WARN", traceId, "batch.err", `scope=${scope} ${detail}`);
      deps.persistSessionState();
      return { ok: false, sent: 0, error: detail };
    }
  };
}

export function createContextMenuClickHandler(
  deps: BackgroundObserverDeps,
  grabTabLinks: (tabId: number, scope: BatchScanScope) => Promise<unknown>,
): (info: chrome.contextMenus.OnClickData, rawTab?: chrome.tabs.Tab) => void {
  return (info, rawTab) => {
    const tab = rawTab as ExtendedTab | undefined;
    if (
      info.menuItemId === CONTEXT_MENU_GRAB_ALL_ID ||
      info.menuItemId === CONTEXT_MENU_GRAB_SELECTED_ID
    ) {
      if (tab?.id !== undefined && tab.id >= 0) {
        const scope: BatchScanScope =
          info.menuItemId === CONTEXT_MENU_GRAB_SELECTED_ID ? "selection" : "page";
        void grabTabLinks(tab.id, scope);
      }
      return;
    }

    if (info.menuItemId !== CONTEXT_MENU_LINK_ID) {
      return;
    }
    const targetUrl = info.linkUrl ?? info.srcUrl ?? "";
    if (!isAllowedTransferUrl(targetUrl)) {
      return;
    }

    const rawPageUrl = tab?.url ?? info.pageUrl ?? "";
    const validReferrer = isAllowedTransferUrl(rawPageUrl) ? rawPageUrl : "";
    const isIncognito = tab?.incognito === true || tab?.cookieStoreId === "firefox-private";
    const traceId = generateUuidV7();

    void (async (): Promise<void> => {
      await deps.sessionGate.whenHydrated();
      const rules = deps.engine.currentRules();
      if (isIncognito && !rules.captureInIncognito) {
        deps.ring.push("INFO", traceId, "contextMenu.incognito_blocked", targetUrl);
        deps.persistSessionState();
        return;
      }

      try {
        const topLevelSite = deriveTopLevelSite(validReferrer, targetUrl);
        const cookies = await collectIsolatedMergedCookies(
          deps.cookiesApi,
          rules,
          targetUrl,
          topLevelSite,
          {
            incognito: isIncognito,
            explicitStoreId: tab?.cookieStoreId,
            tabId: tab?.id,
          },
        );
        await deps.bridge.sendDownloadHandoff(
          {
            url: targetUrl,
            finalUrl: targetUrl,
            referrer: validReferrer,
            suggestedName: "",
            mimeType: "",
            userAgent: navigator.userAgent,
            cookies,
            headers: {},
            incognito: isIncognito,
            source: "context-menu",
            autoStart: false,
            topLevelSite,
          },
          traceId,
        );
        deps.ring.push("INFO", traceId, "contextMenu.sent", targetUrl);
      } catch (err) {
        const detail = err instanceof Error ? err.message : String(err);
        // `C4-040`: NEVER call `chrome.downloads.download` on Incognito tabs (leaks into normal history!)
        if (isIncognito) {
          deps.ring.push(
            "WARN",
            traceId,
            "contextMenu.incognito_fallback_skipped",
            `${detail} ${targetUrl}`,
          );
        } else {
          deps.ring.push("WARN", traceId, "contextMenu.fallback_browser", `${detail} ${targetUrl}`);
          deps.fallbackBypass.registerUrl(targetUrl);
          try {
            const downloadId = await chrome.downloads.download({ url: targetUrl });
            if (typeof downloadId === "number") {
              deps.fallbackBypass.registerDownloadId(downloadId);
            }
          } catch {
            // Browser rejected fallback download
          }
        }
      } finally {
        deps.persistSessionState();
      }
    })();
  };
}

export function createPassiveWebRequestObserver(
  deps: BackgroundObserverDeps,
): (rawDetails: chrome.webRequest.WebResponseHeadersDetails) => void {
  return (rawDetails) => {
    const details = rawDetails as ExtendedWebRequestDetails;
    deps.sessionGate.enqueueOrRun(() => {
      const rules = deps.engine.currentRules();
      if (!rules.enabled) {
        return;
      }
      const isIncognito =
        details.incognito === true ||
        details.cookieStoreId === "firefox-private" ||
        deps.tabIncognitoMap.get(details.tabId) === true;
      if (isIncognito && !rules.captureInIncognito) {
        return;
      }
      const knownPageUrl =
        deps.catalog.getTabPageUrl(details.tabId) ??
        (typeof details.documentUrl === "string" && isAllowedTransferUrl(details.documentUrl)
          ? details.documentUrl
          : undefined);
      if (
        deps.engine.isExcludedTransfer(
          details.url,
          details.initiator,
          knownPageUrl ?? details.documentUrl,
        )
      ) {
        return;
      }

      const detected = classifyWebRequestMedia(
        {
          tabId: details.tabId,
          url: details.url,
          method: details.method,
          statusCode: details.statusCode,
          ...(details.initiator !== undefined ? { initiator: details.initiator } : {}),
          ...(details.documentUrl !== undefined ? { documentUrl: details.documentUrl } : {}),
          ...(details.responseHeaders !== undefined
            ? { responseHeaders: details.responseHeaders }
            : {}),
        },
        knownPageUrl !== undefined ? { pageUrl: knownPageUrl } : undefined,
      );
      if (detected === null) {
        return;
      }
      const { addedOrUpdated } = deps.catalog.addDetected(detected);
      if (addedOrUpdated) {
        deps.updateTabBadge(details.tabId);
        deps.persistSessionState();
        deps.bridge.notifyMediaDetectedIfConnected(
          {
            pageUrl: detected.pageUrl,
            mediaUrl: detected.mediaUrl,
            title: detected.title,
            mimeType: detected.mimeType,
            options: [],
            mediaKind: detected.kind,
            ...(detected.sizeBytes !== undefined ? { sizeBytes: detected.sizeBytes } : {}),
            tabId: detected.tabId,
          },
          generateUuidV7(),
        );
      }
    });
  };
}
