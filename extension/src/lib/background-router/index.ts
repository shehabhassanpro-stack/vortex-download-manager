/**
 * MV3 Background Message Router enforcing strict `TH-33` sender validation, `C4-046` confused-deputy
 * SOP authorization, `C4-043` store-isolated cookies, and runtime message validation (`C4-048`).
 */

import type { CaptureRules, MediaKind, UiLanguage } from "@vortex/protocol";
import type { BatchScanScope } from "../batch-grabber";
import type { CaptureDecisionEngine } from "../capture-engine";
import type { CookieIsolationContext, CookiesApiWithStores } from "../cookies";
import type { ExtensionLocale } from "../i18n";
import type { LinkRefreshRegistry } from "../link-refresh-state";
import type { NativeBridgeClient } from "../live-handoff";
import type { TabMediaCatalog } from "../media-detector";
import { ExtensionRingBuffer } from "../ring-buffer";
import { isRecord } from "../runtime-guards";
import {
  extractHardenedContentScriptTabContext,
  isAuthenticatedExtensionUiSender,
  isStrictSameOriginUrl,
  type BackgroundSenderLike,
} from "../sender-guard";
import { handleContentPillMessage } from "./pill-routes";
import { handlePrivilegedUiMessage } from "./ui-routes";

const EXTENSION_UI_MESSAGE_KINDS = new Set<string>([
  "vortex.altKey",
  "vortex.spaNavigate",
  "vortex.pillGetState",
  "vortex.pillInspect",
  "vortex.pillDownload",
  "vortex.pillExcludeSite",
  "vortex.getStatus",
  "vortex.updateRules",
  "vortex.setLanguage",
  "vortex.quickDownload",
  "vortex.getLogs",
  "vortex.getTabMedia",
  "vortex.mediaInspect",
  "vortex.mediaDownload",
  "vortex.grabTabLinks",
  "vortex.getLinkRefreshes",
  "vortex.cancelLinkRefresh",
  "vortex.permissionsUpdated",
]);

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

function isExtensionUiMessage(raw: unknown): raw is ExtensionUiMessage {
  return (
    isRecord(raw) && typeof raw["kind"] === "string" && EXTENSION_UI_MESSAGE_KINDS.has(raw["kind"])
  );
}

function handleSpaNavigate(
  deps: BackgroundRouterDeps,
  msg: ExtensionUiMessage,
  sender: BackgroundSenderLike,
  sendResponse: (response: unknown) => void,
): boolean {
  const ctx = extractHardenedContentScriptTabContext(sender);
  if (ctx === null) return false;
  const navUrl = typeof msg.url === "string" ? msg.url.trim() : ctx.pageUrl;
  if (!isStrictSameOriginUrl(ctx.pageUrl, navUrl)) return false;
  const rules = deps.engine.currentRules();
  if (!rules.enabled || (ctx.incognito && !rules.captureInIncognito)) return false;
  if (deps.engine.isUrlExcluded(navUrl, ctx.pageUrl)) return false;
  const navTitle = typeof msg.title === "string" ? msg.title : ctx.tabTitle;
  const result = deps.catalog.handleNavigation(ctx.tabId, navUrl, navTitle);
  if (result.changed) {
    deps.updateTabBadge(ctx.tabId);
    deps.persistSessionState();
  }
  sendResponse({ ok: true, count: result.items.length });
  return false;
}

/** Creates the MV3 `chrome.runtime.onMessage` handler with strict `TH-33` & `C4-046` guards. */
export function createBackgroundMessageHandler(
  deps: BackgroundRouterDeps,
): (
  rawMsg: unknown,
  sender: BackgroundSenderLike,
  sendResponse: (response: unknown) => void,
) => boolean {
  return (rawMsg, sender, sendResponse) => {
    if (sender.id !== deps.runtimeId || deps.runtimeId.length === 0) return false;
    if (!isExtensionUiMessage(rawMsg)) return false;

    if (rawMsg.kind === "vortex.altKey") {
      deps.markAltBypass(sender.tab?.id, sender.tab?.url ?? sender.url);
      sendResponse({ ok: true });
      return false;
    }
    if (rawMsg.kind === "vortex.spaNavigate") {
      return handleSpaNavigate(deps, rawMsg, sender, sendResponse);
    }
    if (
      rawMsg.kind === "vortex.pillGetState" ||
      rawMsg.kind === "vortex.pillInspect" ||
      rawMsg.kind === "vortex.pillDownload" ||
      rawMsg.kind === "vortex.pillExcludeSite"
    ) {
      return handleContentPillMessage(deps, rawMsg, sender, sendResponse);
    }
    if (!isAuthenticatedExtensionUiSender(sender, deps.runtimeId, deps.extensionOrigin)) {
      return false;
    }
    return handlePrivilegedUiMessage(deps, rawMsg, sendResponse);
  };
}
