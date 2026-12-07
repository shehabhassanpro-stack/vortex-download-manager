/**
 * MV3 Background Message Router enforcing strict `TH-33` sender validation and on-demand-only
 * `TH-08` / `TH-28` cookie collection (`P2-T09` / `P2-T10`).
 *
 * Extracted as a pure testable module so Vitest can verify:
 * 1. Cross-extension senders (`sender.id !== runtimeId`) are unconditionally rejected.
 * 2. Untrusted webpage content scripts (`https://...`) may ONLY send `vortex.altKey`,
 *    `vortex.spaNavigate`, and tab-scoped Closed Shadow DOM video-pill commands (`vortex.pillGetState`,
 *    `vortex.pillInspect`, `vortex.pillDownload`, `vortex.pillExcludeSite` strictly bound to
 *    `sender.tab.id` and `sender.tab.url`), NEVER arbitrary-tab/privileged settings/log actions.
 * 3. Cookies (normal + CHIPS) are collected ONLY on explicit user-confirmed media inspect/download
 *    inside the service worker and NEVER returned to content scripts or persisted to session storage.
 */

import {
  isAllowedTransferUrl,
  type CaptureRules,
  type MediaDownloadAck,
  type MediaInspectResp,
  type MediaKind,
  type UiLanguage,
} from "@vortex/protocol";
import type { BatchScanScope } from "./batch-grabber";
import type { CaptureDecisionEngine } from "./capture-engine";
import { collectMergedCookies, deriveTopLevelSite, type CookiesApiLike } from "./cookies";
import { normalizeLocale, type ExtensionLocale } from "./i18n";
import type { LinkRefreshRegistry } from "./link-refresh-state";
import type { NativeBridgeClient } from "./live-handoff";
import type { DetectedMediaItem, TabMediaCatalog } from "./media-detector";
import {
  extractContentScriptTabContext,
  extractLowerHostname,
  isTabEligibleForRules,
  resolveSameOriginPageUrl,
  resolveTargetMediaItem,
  sanitizeFormatId,
  sanitizeSubtitleLangs,
  selectBestTabMediaTarget,
  type ResolvedMediaTarget,
} from "./media-target-selector";
import { ExtensionRingBuffer, generateUuidV7 } from "./ring-buffer";

export { selectBestTabMediaTarget, type ResolvedMediaTarget };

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
    | "vortex.cancelLinkRefresh";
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

export interface BackgroundSenderLike {
  readonly id?: string | undefined;
  readonly origin?: string | undefined;
  readonly url?: string | undefined;
  readonly tab?:
    | {
        readonly id?: number | undefined;
        readonly url?: string | undefined;
        readonly title?: string | undefined;
      }
    | undefined;
}

export interface BackgroundRouterDeps {
  readonly runtimeId: string;
  readonly extensionOrigin?: string;
  readonly engine: CaptureDecisionEngine;
  readonly bridge: Pick<
    NativeBridgeClient,
    "ensureHandshake" | "sendDownloadHandoff" | "sendMediaInspect" | "sendMediaDownload"
  >;
  readonly catalog: TabMediaCatalog;
  readonly ring: ExtensionRingBuffer;
  readonly cookiesApi: CookiesApiLike;
  readonly userAgent: string;
  readonly getLanguage: () => ExtensionLocale;
  readonly setLanguage: (lang: ExtensionLocale) => void;
  readonly markAltBypass: () => void;
  readonly persistSessionState: () => void;
  readonly updateTabBadge: (tabId: number) => void;
  readonly broadcastSettings?: () => void;
  readonly linkRefresh?: LinkRefreshRegistry;
  readonly onLinkRefreshChanged?: () => void;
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

function isValidMozExtensionUrlOrOrigin(raw: string, requirePath: boolean): boolean {
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== "moz-extension:" || parsed.hostname.length === 0) {
      return false;
    }
    return !requirePath || parsed.pathname.startsWith("/");
  } catch {
    return false;
  }
}

/**
 * Validates privileged Popup/Options senders (`TH-33`) across both Chromium
 * (`chrome-extension://<runtime.id>/`) and Firefox (`moz-extension://<runtime.uuid>/`),
 * always enforcing `sender.id === runtimeId`.
 */
export function isAuthenticatedExtensionUiSender(
  sender: BackgroundSenderLike,
  runtimeId: string,
  expectedOrigin?: string,
): boolean {
  if (sender.id !== runtimeId || runtimeId.length === 0) {
    return false;
  }

  if (expectedOrigin !== undefined && expectedOrigin.length > 0) {
    if (sender.origin !== undefined && sender.origin !== expectedOrigin) {
      return false;
    }
    return (
      sender.origin === expectedOrigin ||
      (sender.url !== undefined && sender.url.startsWith(`${expectedOrigin}/`))
    );
  }

  const chromeOrigin = `chrome-extension://${runtimeId}`;
  if (sender.origin !== undefined) {
    if (sender.origin === chromeOrigin) {
      return sender.url === undefined || sender.url.startsWith(`${chromeOrigin}/`);
    }
    if (isValidMozExtensionUrlOrOrigin(sender.origin, false)) {
      return sender.url === undefined || sender.url.startsWith(`${sender.origin}/`);
    }
    return false;
  }

  if (sender.url === undefined) {
    return false;
  }
  return (
    sender.url.startsWith(`${chromeOrigin}/`) || isValidMozExtensionUrlOrOrigin(sender.url, true)
  );
}

/**
 * Creates the MV3 `chrome.runtime.onMessage` handler with strict `TH-33` origin/sender checks.
 * Returns `true` when `sendResponse` will be invoked asynchronously, `false` otherwise.
 */
export function createBackgroundMessageHandler(
  deps: BackgroundRouterDeps,
): (
  rawMsg: unknown,
  sender: BackgroundSenderLike,
  sendResponse: (response: unknown) => void,
) => boolean {
  return (rawMsg, sender, sendResponse) => {
    // 1. Strict MV3 sender verification (`TH-33`): reject any foreign or unauthenticated sender
    if (sender.id !== deps.runtimeId || deps.runtimeId.length === 0) {
      return false;
    }
    if (typeof rawMsg !== "object" || rawMsg === null || !("kind" in rawMsg)) {
      return false;
    }
    const msg = rawMsg as ExtensionUiMessage;

    // 2. Content-script-callable non-privileged signals (`Alt+Click` & SPA route change)
    if (msg.kind === "vortex.altKey") {
      deps.markAltBypass();
      sendResponse({ ok: true });
      return false;
    }

    if (msg.kind === "vortex.spaNavigate") {
      const tabId = sender.tab?.id;
      const navUrl = typeof msg.url === "string" ? msg.url : (sender.tab?.url ?? "");
      if (tabId === undefined || tabId < 0 || !isAllowedTransferUrl(navUrl)) {
        return false;
      }
      const navTitle = typeof msg.title === "string" ? msg.title : sender.tab?.title;
      const result = deps.catalog.handleNavigation(tabId, navUrl, navTitle);
      if (result.changed) {
        deps.updateTabBadge(tabId);
        deps.persistSessionState();
      }
      sendResponse({ ok: true, count: result.items.length });
      return false;
    }

    // 2b. Tab-scoped Closed Shadow DOM Video Pill commands (`P2-T10` / `TH-13` / `TH-33`).
    // Strictly pinned to `sender.tab.id` & `sender.tab.url` — cookies NEVER leave the service worker!
    if (
      msg.kind === "vortex.pillGetState" ||
      msg.kind === "vortex.pillInspect" ||
      msg.kind === "vortex.pillDownload" ||
      msg.kind === "vortex.pillExcludeSite"
    ) {
      return handleContentPillMessage(deps, msg, sender, sendResponse);
    }

    // 3. Privileged Popup/Options commands — NEVER callable from webpage content scripts (`TH-33`)!
    if (!isAuthenticatedExtensionUiSender(sender, deps.runtimeId, deps.extensionOrigin)) {
      return false;
    }

    if (msg.kind === "vortex.getStatus") {
      const tid = generateUuidV7();
      const pendingRefreshes = deps.linkRefresh?.listActive() ?? [];
      void deps.bridge
        .ensureHandshake(tid)
        .then(() => {
          sendResponse({
            connected: true,
            rules: deps.engine.currentRules(),
            language: deps.getLanguage(),
            pendingRefreshes,
          });
        })
        .catch(() => {
          sendResponse({
            connected: false,
            rules: deps.engine.currentRules(),
            language: deps.getLanguage(),
            pendingRefreshes,
          });
        });
      return true;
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
      } else {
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

    if (msg.kind === "vortex.updateRules" && msg.rules !== undefined) {
      deps.engine.updateRules(msg.rules);
      deps.persistSessionState();
      deps.broadcastSettings?.();
      sendResponse({ ok: true, rules: deps.engine.currentRules() });
      return false;
    }

    if (msg.kind === "vortex.setLanguage" && msg.language !== undefined) {
      const lang = normalizeLocale(msg.language);
      deps.setLanguage(lang);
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
      const items: readonly DetectedMediaItem[] =
        tabId >= 0 ? deps.catalog.getTabItems(tabId) : [];
      sendResponse({ items, language: deps.getLanguage() });
      return false;
    }

    if (msg.kind === "vortex.quickDownload" && typeof msg.url === "string") {
      const targetUrl = msg.url.trim();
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
      const resolved = resolveTargetMediaItem(deps.catalog, msg);
      if (resolved === null) {
        sendResponse({ ok: false, error: "VTX-SEC-001: Invalid media URL" });
        return false;
      }
      executeMediaInspect(deps, resolved, sendResponse);
      return true;
    }

    if (msg.kind === "vortex.mediaDownload") {
      const resolved = resolveTargetMediaItem(deps.catalog, msg);
      const formatId = sanitizeFormatId(msg.formatId);
      if (resolved === null || formatId === null) {
        sendResponse({ ok: false, error: "VTX-SEC-001: Invalid media download request" });
        return false;
      }
      executeMediaDownload(
        deps,
        resolved,
        formatId,
        sanitizeSubtitleLangs(msg.subtitleLangs),
        sendResponse,
      );
      return true;
    }

    return false;
  };
}

function handleContentPillMessage(
  deps: BackgroundRouterDeps,
  msg: ExtensionUiMessage,
  sender: BackgroundSenderLike,
  sendResponse: (response: unknown) => void,
): boolean {
  const ctx = extractContentScriptTabContext(sender);
  if (ctx === null) {
    return false;
  }

  if (msg.kind === "vortex.pillGetState") {
    sendResponse({
      ok: true,
      rules: deps.engine.currentRules(),
      language: deps.getLanguage(),
      items: deps.catalog.getTabItems(ctx.tabId),
    });
    return false;
  }

  if (msg.kind === "vortex.pillExcludeSite") {
    const excludedHost = extractLowerHostname(ctx.pageUrl);
    if (excludedHost === null) {
      sendResponse({ ok: false, error: "VTX-SEC-001: Invalid page host" });
      return false;
    }
    const cur = deps.engine.currentRules();
    const alreadyExcluded = cur.excludedHosts.some(
      (host) => host.trim().toLowerCase() === excludedHost,
    );
    if (!alreadyExcluded) {
      deps.engine.updateRules({
        ...cur,
        excludedHosts: [...cur.excludedHosts, excludedHost],
      });
      deps.persistSessionState();
      deps.broadcastSettings?.();
    }
    sendResponse({ ok: true, excludedHost, rules: deps.engine.currentRules() });
    return false;
  }

  const effectivePageUrl = resolveSameOriginPageUrl(ctx.pageUrl, msg.pageUrl);
  if (!isTabEligibleForRules(deps.engine.currentRules(), effectivePageUrl)) {
    sendResponse({ ok: false, error: "Site excluded or capture disabled" });
    return false;
  }
  const effectiveTitle =
    typeof msg.title === "string" && msg.title.trim().length > 0
      ? msg.title.trim().slice(0, 200)
      : ctx.tabTitle;

  if (msg.kind === "vortex.pillInspect") {
    const target = selectBestTabMediaTarget(
      ctx.tabId,
      effectivePageUrl,
      effectiveTitle,
      deps.catalog,
      msg.videoSrc,
    );
    if (target === null) {
      sendResponse({ ok: false, error: "VTX-SEC-001: Invalid media URL" });
      return false;
    }
    executeMediaInspect(deps, target, sendResponse);
    return true;
  }

  const formatId = sanitizeFormatId(msg.formatId);
  if (formatId === null) {
    sendResponse({ ok: false, error: "VTX-SEC-001: Invalid media format" });
    return false;
  }
  const subtitleLangs = sanitizeSubtitleLangs(msg.subtitleLangs);
  const explicitMediaUrl = typeof msg.mediaUrl === "string" ? msg.mediaUrl.trim() : "";
  const target: ResolvedMediaTarget | null = isAllowedTransferUrl(explicitMediaUrl)
    ? {
        pageUrl: effectivePageUrl,
        mediaUrl: explicitMediaUrl,
        isPlaylist: msg.isPlaylist === true,
        ...(msg.mediaKind !== undefined ? { mediaKind: msg.mediaKind } : {}),
        ...(effectiveTitle !== undefined ? { title: effectiveTitle } : {}),
      }
    : selectBestTabMediaTarget(
        ctx.tabId,
        effectivePageUrl,
        effectiveTitle,
        deps.catalog,
        msg.videoSrc,
      );
  if (target === null) {
    sendResponse({ ok: false, error: "VTX-SEC-001: Invalid media download request" });
    return false;
  }
  executeMediaDownload(deps, target, formatId, subtitleLangs, sendResponse);
  return true;
}

function executeMediaInspect(
  deps: BackgroundRouterDeps,
  resolved: ResolvedMediaTarget,
  sendResponse: (response: unknown) => void,
): void {
  const tid = generateUuidV7();
  void (async (): Promise<void> => {
    try {
      // On-demand normal + CHIPS cookie collection ONLY when user clicks Inspect (`TH-08` / `TH-28`)
      const topLevelSite = deriveTopLevelSite(resolved.pageUrl);
      const cookies = await collectMergedCookies(
        deps.cookiesApi,
        resolved.mediaUrl,
        topLevelSite,
      );
      const resp: MediaInspectResp = await deps.bridge.sendMediaInspect(
        {
          pageUrl: resolved.pageUrl,
          mediaUrl: resolved.mediaUrl,
          referrer: resolved.pageUrl,
          userAgent: deps.userAgent,
          cookies,
          topLevelSite,
          isPlaylist: resolved.isPlaylist,
          ...(resolved.mediaKind !== undefined ? { mediaKind: resolved.mediaKind } : {}),
        },
        tid,
      );
      deps.ring.push("INFO", tid, "media.inspect.ok", resolved.mediaUrl);
      deps.persistSessionState();
      sendResponse({ ok: true, result: resp });
    } catch (err: unknown) {
      const detail = err instanceof Error ? err.message : String(err);
      deps.ring.push("WARN", tid, "media.inspect.err", `${detail} ${resolved.mediaUrl}`);
      deps.persistSessionState();
      sendResponse({ ok: false, error: detail });
    }
  })();
}

function executeMediaDownload(
  deps: BackgroundRouterDeps,
  resolved: ResolvedMediaTarget,
  formatId: string,
  subtitleLangs: readonly string[],
  sendResponse: (response: unknown) => void,
): void {
  const tid = generateUuidV7();
  void (async (): Promise<void> => {
    try {
      // On-demand normal + CHIPS cookie collection ONLY when user confirms Download (`TH-08` / `TH-28`)
      const topLevelSite = deriveTopLevelSite(resolved.pageUrl);
      const cookies = await collectMergedCookies(
        deps.cookiesApi,
        resolved.mediaUrl,
        topLevelSite,
      );
      const ack: MediaDownloadAck = await deps.bridge.sendMediaDownload(
        {
          pageUrl: resolved.pageUrl,
          mediaUrl: resolved.mediaUrl,
          formatId,
          subtitleLangs,
          userAgent: deps.userAgent,
          cookies,
          topLevelSite,
          isPlaylist: resolved.isPlaylist,
          referrer: resolved.pageUrl,
          ...(resolved.title !== undefined ? { title: resolved.title } : {}),
          ...(resolved.mediaKind !== undefined ? { mediaKind: resolved.mediaKind } : {}),
        },
        tid,
      );
      deps.ring.push("INFO", tid, "media.download.ok", `${formatId} ${resolved.mediaUrl}`);
      deps.persistSessionState();
      sendResponse({ ok: ack.accepted, ack });
    } catch (err: unknown) {
      const detail = err instanceof Error ? err.message : String(err);
      deps.ring.push("WARN", tid, "media.download.err", `${detail} ${resolved.mediaUrl}`);
      deps.persistSessionState();
      sendResponse({ ok: false, error: detail });
    }
  })();
}
