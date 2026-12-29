/**
 * MV3 Background Message Router enforcing strict `TH-33` sender validation, `C4-046` confused-deputy
 * SOP authorization, and `C4-043` store-isolated on-demand cookie collection (`P2-T09` / `P2-T10`).
 */

import {
  isAllowedTransferUrl,
  isMediaKind,
  isValidCaptureRules,
  type CaptureRules,
  type MediaKind,
  type UiLanguage,
} from "@vortex/protocol";
import {
  executeMediaDownload,
  executeMediaInspect,
  handleContentPillMessage,
  resolvePopupTabContext,
} from "./background-media-rpc";
import type { BatchScanScope } from "./batch-grabber";
import type { CaptureDecisionEngine } from "./capture-engine";
import type { CookieIsolationContext, CookiesApiWithStores } from "./cookies";
import { normalizeLocale, type ExtensionLocale } from "./i18n";
import type { LinkRefreshRegistry } from "./link-refresh-state";
import type { NativeBridgeClient } from "./live-handoff";
import type { DetectedMediaItem, TabMediaCatalog } from "./media-detector";
import {
  resolveTargetMediaItem,
  sanitizeFormatId,
  sanitizeSubtitleLangs,
  selectBestTabMediaTarget,
  type ResolvedMediaTarget,
} from "./media-target-selector";
import { ExtensionRingBuffer, generateUuidV7 } from "./ring-buffer";
import {
  extractHardenedContentScriptTabContext,
  isAuthenticatedExtensionUiSender,
  isStrictSameOriginUrl,
  type BackgroundSenderLike,
} from "./sender-guard";

export {
  isAuthenticatedExtensionUiSender,
  selectBestTabMediaTarget,
  type BackgroundSenderLike,
  type ResolvedMediaTarget,
};

export interface ExtensionUiMessage {
  readonly kind:
    | "vortex.altKey"
    | "vortex.spaNavigate"
    | "vortex.pillGetState"
    | "vortex.pillInspect"
    | "vortex.pillDownload"
    | "vortex.pillExcludeSite"
    | "vortex.getStatus"
    | "vortex.updateRules"
    | "vortex.setLanguage"
    | "vortex.quickDownload"
    | "vortex.getLogs"
    | "vortex.getTabMedia"
    | "vortex.mediaInspect"
    | "vortex.mediaDownload"
    | "vortex.grabTabLinks"
    | "vortex.getLinkRefreshes"
    | "vortex.cancelLinkRefresh"
    | "vortex.permissionsUpdated";
  readonly rules?: CaptureRules;
  readonly language?: UiLanguage;
  readonly url?: string;
  readonly title?: string;
  readonly tabId?: number;
  readonly scope?: BatchScanScope;
  readonly downloadId?: string;
  readonly itemId?: string;
  readonly mediaUrl?: string;
  readonly pageUrl?: string;
  readonly videoSrc?: string;
  readonly mediaKind?: MediaKind;
  readonly formatId?: string;
  readonly subtitleLangs?: readonly string[];
  readonly isPlaylist?: boolean;
}

export interface BackgroundRouterDeps {
  readonly runtimeId: string;
  readonly extensionOrigin?: string;
  readonly engine: CaptureDecisionEngine;
  readonly bridge: Pick<
    NativeBridgeClient,
    "ensureHandshake" | "sendDownloadHandoff" | "sendMediaInspect" | "sendMediaDownload"
  > & {
    readonly sendSettingsChangedIfConnected?: (
      rules: CaptureRules,
      language: UiLanguage | undefined,
      traceId?: string,
    ) => boolean;
    readonly sendLinkRefreshCancelIfConnected?: (downloadId: string, traceId?: string) => boolean;
  };
  readonly catalog: TabMediaCatalog;
  readonly ring: ExtensionRingBuffer;
  readonly cookiesApi: CookiesApiWithStores;
  readonly userAgent: string;
  readonly getLanguage: () => ExtensionLocale;
  readonly setLanguage: (lang: ExtensionLocale) => void;
  readonly markAltBypass: (tabId?: number, pageUrl?: string) => void;
  readonly persistSessionState: () => void;
  readonly persistLocalSettings?: (pendingSync: boolean) => void;
  readonly updateTabBadge: (tabId: number) => void;
  readonly broadcastSettings?: () => void;
  readonly linkRefresh?: LinkRefreshRegistry;
  readonly onLinkRefreshChanged?: () => void;
  readonly getTabIsolationContext?: (tabId: number) => Promise<CookieIsolationContext | null>;
  readonly hasHostPermissions?: () => Promise<boolean>;
  readonly onPermissionsUpdated?: () => void;
  readonly grabTabLinks?: (
    tabId: number,
    scope: BatchScanScope,
  ) => Promise<{
    readonly ok: boolean;
    readonly sent: number;
    readonly truncatedByCount?: boolean;
    readonly truncatedBySize?: boolean;
    readonly error?: string;
  }>;
}

/**
 * Creates the MV3 `chrome.runtime.onMessage` handler with strict `TH-33` origin/sender checks,
 * `C4-046` confused-deputy SOP guards, and `C4-043` store-scoped cookie isolation.
 */
export function createBackgroundMessageHandler(
  deps: BackgroundRouterDeps,
): (
  rawMsg: unknown,
  sender: BackgroundSenderLike,
  sendResponse: (response: unknown) => void,
) => boolean {
  return (rawMsg, sender, sendResponse) => {
    if (sender.id !== deps.runtimeId || deps.runtimeId.length === 0) {
      return false;
    }
    if (typeof rawMsg !== "object" || rawMsg === null || !("kind" in rawMsg)) {
      return false;
    }
    const msg = rawMsg as ExtensionUiMessage;

    if (msg.kind === "vortex.altKey") {
      deps.markAltBypass(sender.tab?.id, sender.tab?.url ?? sender.url);
      sendResponse({ ok: true });
      return false;
    }

    if (msg.kind === "vortex.spaNavigate") {
      return handleSpaNavigate(deps, msg, sender, sendResponse);
    }

    if (
      msg.kind === "vortex.pillGetState" ||
      msg.kind === "vortex.pillInspect" ||
      msg.kind === "vortex.pillDownload" ||
      msg.kind === "vortex.pillExcludeSite"
    ) {
      return handleContentPillMessage(deps, msg, sender, sendResponse);
    }

    // Privileged Popup/Options commands — NEVER callable from webpage content scripts (`TH-33`)
    if (!isAuthenticatedExtensionUiSender(sender, deps.runtimeId, deps.extensionOrigin)) {
      return false;
    }

    return handlePrivilegedUiMessage(deps, msg, sendResponse);
  };
}

function handleSpaNavigate(
  deps: BackgroundRouterDeps,
  msg: ExtensionUiMessage,
  sender: BackgroundSenderLike,
  sendResponse: (response: unknown) => void,
): boolean {
  const ctx = extractHardenedContentScriptTabContext(sender);
  if (ctx === null) {
    return false;
  }
  const navUrl = typeof msg.url === "string" ? msg.url.trim() : ctx.pageUrl;
  // `C4-046`: Content scripts may only report SPA navigations sharing `sender.tab.url`'s exact origin
  if (!isStrictSameOriginUrl(ctx.pageUrl, navUrl)) {
    return false;
  }
  const rules = deps.engine.currentRules();
  // `C4-050`: Respect capture enabled, Incognito privacy, and excludedHosts on passive SPA tracking
  if (!rules.enabled || (ctx.incognito && !rules.captureInIncognito)) {
    return false;
  }
  if (deps.engine.isUrlExcluded(navUrl, ctx.pageUrl)) {
    return false;
  }
  const navTitle = typeof msg.title === "string" ? msg.title : ctx.tabTitle;
  const result = deps.catalog.handleNavigation(ctx.tabId, navUrl, navTitle);
  if (result.changed) {
    deps.updateTabBadge(ctx.tabId);
    deps.persistSessionState();
  }
  sendResponse({ ok: true, count: result.items.length });
  return false;
}

function handlePrivilegedUiMessage(
  deps: BackgroundRouterDeps,
  msg: ExtensionUiMessage,
  sendResponse: (response: unknown) => void,
): boolean {
  if (msg.kind === "vortex.getStatus") {
    const tid = generateUuidV7();
    const pendingRefreshes = deps.linkRefresh?.listActive() ?? [];
    const permPromise = deps.hasHostPermissions
      ? deps.hasHostPermissions().catch(() => false)
      : Promise.resolve(true);
    void Promise.all([
      deps.bridge
        .ensureHandshake(tid)
        .then(() => true)
        .catch(() => false),
      permPromise,
    ]).then(([connected, hostPermissionsGranted]) => {
      sendResponse({
        connected,
        rules: deps.engine.currentRules(),
        language: deps.getLanguage(),
        pendingRefreshes,
        hostPermissionsGranted,
      });
    });
    return true;
  }

  if (msg.kind === "vortex.permissionsUpdated") {
    deps.onPermissionsUpdated?.();
    sendResponse({ ok: true });
    return false;
  }

  if (msg.kind === "vortex.getLinkRefreshes") {
    sendResponse({
      ok: true,
      entries: deps.linkRefresh?.listActive() ?? [],
      language: deps.getLanguage(),
    });
    return false;
  }

  if (msg.kind === "vortex.cancelLinkRefresh") {
    const id = typeof msg.downloadId === "string" ? msg.downloadId.trim() : "";
    if (id.length > 0) {
      deps.linkRefresh?.cancel(id);
      deps.bridge.sendLinkRefreshCancelIfConnected?.(id);
    } else {
      for (const entry of deps.linkRefresh?.listActive() ?? []) {
        deps.bridge.sendLinkRefreshCancelIfConnected?.(entry.downloadId);
      }
      deps.linkRefresh?.cancelAll();
    }
    deps.onLinkRefreshChanged?.();
    deps.persistSessionState();
    sendResponse({ ok: true, entries: deps.linkRefresh?.listActive() ?? [] });
    return false;
  }

  if (msg.kind === "vortex.grabTabLinks") {
    const tabId = typeof msg.tabId === "number" ? msg.tabId : -1;
    if (tabId < 0 || deps.grabTabLinks === undefined) {
      sendResponse({ ok: false, sent: 0, error: "Invalid tab for batch link scan" });
      return false;
    }
    const scope: BatchScanScope = msg.scope === "selection" ? "selection" : "page";
    void deps
      .grabTabLinks(tabId, scope)
      .then((res) => sendResponse(res))
      .catch((err: unknown) =>
        sendResponse({
          ok: false,
          sent: 0,
          error: err instanceof Error ? err.message : String(err),
        }),
      );
    return true;
  }

  if (msg.kind === "vortex.updateRules") {
    if (!isValidCaptureRules(msg.rules)) {
      sendResponse({ ok: false, error: "VTX-SEC-001: Invalid capture rules" });
      return false;
    }
    deps.engine.updateRules(msg.rules);
    const synced = deps.bridge.sendSettingsChangedIfConnected?.(msg.rules, deps.getLanguage());
    deps.persistLocalSettings?.(synced === false);
    deps.persistSessionState();
    deps.broadcastSettings?.();
    sendResponse({ ok: true, rules: deps.engine.currentRules() });
    return false;
  }

  if (msg.kind === "vortex.setLanguage" && msg.language !== undefined) {
    const lang = normalizeLocale(msg.language);
    deps.setLanguage(lang);
    const synced = deps.bridge.sendSettingsChangedIfConnected?.(deps.engine.currentRules(), lang);
    deps.persistLocalSettings?.(synced === false);
    deps.persistSessionState();
    deps.broadcastSettings?.();
    sendResponse({ ok: true, language: lang });
    return false;
  }

  if (msg.kind === "vortex.getLogs") {
    sendResponse({ logs: deps.ring.snapshot() });
    return false;
  }

  if (msg.kind === "vortex.getTabMedia") {
    const tabId = typeof msg.tabId === "number" ? msg.tabId : -1;
    const items: readonly DetectedMediaItem[] = tabId >= 0 ? deps.catalog.getTabItems(tabId) : [];
    sendResponse({ items, language: deps.getLanguage() });
    return false;
  }

  if (msg.kind === "vortex.quickDownload") {
    const targetUrl = typeof msg.url === "string" ? msg.url.trim() : "";
    if (!isAllowedTransferUrl(targetUrl)) {
      sendResponse({ ok: false, error: "VTX-SEC-001: Invalid download URL" });
      return false;
    }
    const tid = generateUuidV7();
    void deps.bridge
      .sendDownloadHandoff(
        {
          url: targetUrl,
          finalUrl: targetUrl,
          referrer: "",
          suggestedName: "",
          mimeType: "",
          userAgent: deps.userAgent,
          cookies: "",
          headers: {},
          incognito: false,
          source: "context-menu",
          autoStart: false,
          topLevelSite: "",
        },
        tid,
      )
      .then((ack) => {
        deps.persistSessionState();
        sendResponse({ ok: ack.accepted, ack });
      })
      .catch((err: unknown) => {
        deps.persistSessionState();
        sendResponse({
          ok: false,
          error: err instanceof Error ? err.message : String(err),
        });
      });
    return true;
  }

  if (msg.kind === "vortex.mediaInspect") {
    if (msg.mediaKind !== undefined && !isMediaKind(msg.mediaKind)) {
      sendResponse({ ok: false, error: "VTX-SEC-001: Invalid media kind" });
      return false;
    }
    const resolved = resolveTargetMediaItem(deps.catalog, msg);
    if (resolved === null) {
      sendResponse({ ok: false, error: "VTX-SEC-001: Invalid media URL" });
      return false;
    }
    void resolvePopupTabContext(deps, msg.tabId).then((cookieCtx) =>
      executeMediaInspect(deps, resolved, cookieCtx, sendResponse),
    );
    return true;
  }

  if (msg.kind === "vortex.mediaDownload") {
    if (msg.mediaKind !== undefined && !isMediaKind(msg.mediaKind)) {
      sendResponse({ ok: false, error: "VTX-SEC-001: Invalid media kind" });
      return false;
    }
    const resolved = resolveTargetMediaItem(deps.catalog, msg);
    const formatId = sanitizeFormatId(msg.formatId);
    if (resolved === null || formatId === null) {
      sendResponse({ ok: false, error: "VTX-SEC-001: Invalid media download request" });
      return false;
    }
    const subtitleLangs = sanitizeSubtitleLangs(msg.subtitleLangs);
    void resolvePopupTabContext(deps, msg.tabId).then((cookieCtx) =>
      executeMediaDownload(deps, resolved, formatId, subtitleLangs, cookieCtx, sendResponse),
    );
    return true;
  }

  return false;
}
