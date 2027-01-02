/**
 * MV3 Background Context-Menu, Batch-Grab & Privacy-Gated Passive Observer Helpers (`C4-039` / `C4-040` / `C4-048` / `C4-050`).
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
import {
  getOptionalCookieStoreId,
  getProp,
  getStringProp,
  isIncognitoContext,
  isRecord,
} from "./runtime-guards";
import type { BrowserFallbackBypass, CoalescingSessionGate } from "./session-hydration";

interface BackgroundObserverDeps {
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

function parseScannedLinksResponse(raw: unknown): readonly ScannedBatchLink[] {
  if (!isRecord(raw) || !Array.isArray(raw["links"])) return [];
  const out: ScannedBatchLink[] = [];
  for (const item of raw["links"]) {
    if (
      isRecord(item) &&
      typeof item["url"] === "string" &&
      typeof item["suggestedName"] === "string"
    ) {
      out.push({ url: item["url"], suggestedName: item["suggestedName"] });
    }
  }
  return out;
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
      const tab = await chrome.tabs.get(tabId);
      const tabUrl = tab.url ?? "";
      const cookieStoreId = getOptionalCookieStoreId(tab);
      const isIncognito = isIncognitoContext(tab);
      const rules = deps.engine.currentRules();
      if (isIncognito && !rules.captureInIncognito) {
        return { ok: false, sent: 0, error: "Incognito capture disabled" };
      }
      if (!isAllowedTransferUrl(tabUrl)) {
        return { ok: false, sent: 0, error: "Active tab is not an HTTP(S) page" };
      }
      const scanResp: unknown = await chrome.tabs.sendMessage(tabId, {
        kind: "vortex.scanLinks",
        scope,
        extensions: rules.extensions,
      });
      const links = parseScannedLinksResponse(scanResp);
      if (links.length === 0) return { ok: true, sent: 0 };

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
          ...(cookieStoreId !== undefined ? { cookieStoreId } : {}),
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

async function executeContextMenuLinkDownload(
  deps: BackgroundObserverDeps,
  targetUrl: string,
  validReferrer: string,
  isIncognito: boolean,
  cookieStoreId: string | undefined,
  tabId: number | undefined,
): Promise<void> {
  const traceId = generateUuidV7();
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
      { incognito: isIncognito, explicitStoreId: cookieStoreId, tabId },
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
        if (typeof downloadId === "number") deps.fallbackBypass.registerDownloadId(downloadId);
      } catch {
        // Browser rejected fallback download
      }
    }
  } finally {
    deps.persistSessionState();
  }
}

export function createContextMenuClickHandler(
  deps: BackgroundObserverDeps,
  grabTabLinks: (tabId: number, scope: BatchScanScope) => Promise<unknown>,
): (info: chrome.contextMenus.OnClickData, rawTab?: chrome.tabs.Tab) => void {
  return (info, rawTab) => {
    if (
      info.menuItemId === CONTEXT_MENU_GRAB_ALL_ID ||
      info.menuItemId === CONTEXT_MENU_GRAB_SELECTED_ID
    ) {
      if (rawTab?.id !== undefined && rawTab.id >= 0) {
        const scope: BatchScanScope =
          info.menuItemId === CONTEXT_MENU_GRAB_SELECTED_ID ? "selection" : "page";
        void grabTabLinks(rawTab.id, scope);
      }
      return;
    }

    if (info.menuItemId !== CONTEXT_MENU_LINK_ID) return;
    const targetUrl = info.linkUrl ?? info.srcUrl ?? "";
    if (!isAllowedTransferUrl(targetUrl)) return;

    const rawPageUrl = rawTab?.url ?? info.pageUrl ?? "";
    const validReferrer = isAllowedTransferUrl(rawPageUrl) ? rawPageUrl : "";
    const isIncognito = isIncognitoContext(rawTab);
    const cookieStoreId = getOptionalCookieStoreId(rawTab);
    void executeContextMenuLinkDownload(
      deps,
      targetUrl,
      validReferrer,
      isIncognito,
      cookieStoreId,
      rawTab?.id,
    );
  };
}

export function createPassiveWebRequestObserver(
  deps: BackgroundObserverDeps,
): (details: chrome.webRequest.WebResponseHeadersDetails) => void {
  return (details) => {
    const documentUrl = getStringProp(details, "documentUrl");
    const isIncognito =
      isIncognitoContext(details) || deps.tabIncognitoMap.get(details.tabId) === true;

    deps.sessionGate.enqueueOrRun(() => {
      const rules = deps.engine.currentRules();
      if (!rules.enabled || (isIncognito && !rules.captureInIncognito)) return;
      const knownPageUrl =
        deps.catalog.getTabPageUrl(details.tabId) ??
        (documentUrl !== undefined && isAllowedTransferUrl(documentUrl) ? documentUrl : undefined);
      if (
        deps.engine.isExcludedTransfer(details.url, details.initiator, knownPageUrl ?? documentUrl)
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
          ...(documentUrl !== undefined ? { documentUrl } : {}),
          ...(details.responseHeaders !== undefined
            ? { responseHeaders: details.responseHeaders }
            : {}),
        },
        knownPageUrl !== undefined ? { pageUrl: knownPageUrl } : undefined,
      );
      if (detected === null) return;
      const { addedOrUpdated } = deps.catalog.addDetected(detected);
      if (addedOrUpdated && getProp(details, "tabId") === details.tabId) {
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
