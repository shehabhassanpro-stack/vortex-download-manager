/**
 * Chromium `chrome.downloads.onDeterminingFilename` Live-Stream Hold Coordinator (`P1-T28` / `C4-044` / `C4-048` / `C4-050`).
 *
 * Holds Chromium's `suggest()` WITHOUT `downloads.pause()`, shares one `1,700ms` `AbortController`
 * deadline across `hello` + `download.handoff`, enforces `C4-050` LinkRefresh exclusions and
 * `C4-043` store-isolated cookies, and discards late Core probes cleanly.
 */

import {
  SAFE_SUGGEST_GUARD_TIMEOUT_MS,
  isAllowedTransferUrl,
  type CaptureRules,
  type DownloadHandoff,
  type DownloadHandoffAck,
  type HelloRequest,
  type LinkRefreshCandidate,
} from "@vortex/protocol";
import type { CaptureDecisionEngine } from "../capture-engine";
import {
  collectIsolatedMergedCookies,
  deriveTopLevelSite,
  type CookiesApiWithStores,
} from "../cookies";
import type { LinkRefreshRegistry, PendingLinkRefreshEntry } from "../link-refresh-state";
import { ExtensionRingBuffer, generateUuidV7 } from "../ring-buffer";
import { getOptionalTabId, getStringProp } from "../runtime-guards";
import { SafeSuggestGuard, type SuggestFn } from "../safe-suggest-guard";
import type { BrowserFallbackBypass } from "../session-hydration";

const NEARLY_DONE_RATIO = 0.8;
export const HANDOFF_SHARED_DEADLINE_MS = 1_700;

/** Accurately detects the runtime browser kind for `HelloRequest.clientKind` (`P2-T12`). */
export function detectExtensionClientKind(
  userAgent?: string,
  browserTarget?: string,
  hasBraveApi?: boolean,
): HelloRequest["clientKind"] {
  const target = (browserTarget ?? import.meta.env.BROWSER ?? "").toLowerCase();
  if (target === "firefox") return "extension-firefox";
  const ua = (
    userAgent ?? (typeof navigator !== "undefined" ? navigator.userAgent : "")
  ).toLowerCase();
  if (ua.includes("firefox/")) return "extension-firefox";
  if (ua.includes("edg/")) return "extension-edge";
  if (ua.includes("vivaldi/")) return "extension-vivaldi";
  if (ua.includes("opr/") || ua.includes("opera")) return "extension-opera";
  const braveDetected = hasBraveApi ?? (typeof navigator !== "undefined" && "brave" in navigator);
  if (braveDetected || ua.includes("brave")) return "extension-brave";
  if (ua.includes("chrome/") || ua.includes("chromium/")) return "extension-chrome";
  return "extension-brave";
}

export function raceWithAbortSignal<T>(promise: Promise<T>, signal?: AbortSignal): Promise<T> {
  if (signal === undefined) return promise;
  if (signal.aborted) {
    return Promise.reject(new Error("VTX-IPC-001: Native Messaging operation aborted"));
  }
  return new Promise<T>((resolve, reject) => {
    const onAbort = (): void => {
      reject(new Error("VTX-IPC-001: Native Messaging operation aborted"));
    };
    signal.addEventListener("abort", onAbort, { once: true });
    promise.then(
      (value) => {
        signal.removeEventListener("abort", onAbort);
        resolve(value);
      },
      (err: unknown) => {
        signal.removeEventListener("abort", onAbort);
        reject(err instanceof Error ? err : new Error(String(err)));
      },
    );
  });
}

interface DownloadsApiLike {
  search(query: chrome.downloads.DownloadQuery): Promise<chrome.downloads.DownloadItem[]>;
  cancel(downloadId: number): Promise<void>;
  erase(query: chrome.downloads.DownloadQuery): Promise<number[]>;
}

export interface LiveHandoffBridgeLike {
  sendDownloadHandoff(
    handoff: DownloadHandoff,
    traceId: string,
    timeoutMs?: number,
    signal?: AbortSignal,
  ): Promise<DownloadHandoffAck>;
  sendLinkRefreshCandidate(
    candidate: LinkRefreshCandidate,
    traceId: string,
    timeoutMs?: number,
    signal?: AbortSignal,
  ): Promise<DownloadHandoffAck>;
  discardStagedQuietly?: (downloadId: string, traceId: string) => void;
}

interface LiveHandoffDeps {
  readonly engine: CaptureDecisionEngine;
  readonly bridge: LiveHandoffBridgeLike;
  readonly cookiesApi: CookiesApiWithStores;
  readonly downloadsApi: DownloadsApiLike;
  readonly ring: ExtensionRingBuffer;
  readonly userAgent: string;
  readonly isAltBypassActive: (tabId?: number, referrerUrl?: string) => boolean;
  readonly guardTimeoutMs?: number;
  readonly linkRefreshRegistry?: LinkRefreshRegistry;
  readonly onLinkRefreshChanged?: () => void;
  readonly browserFallbackBypass?: BrowserFallbackBypass;
}

interface MatchedChromiumCandidate {
  readonly rules: CaptureRules;
  readonly effectiveUrl: string;
  readonly validReferrer: string;
  readonly validFinalUrl: string;
  readonly storeId: string | undefined;
  readonly tabId: number | undefined;
  readonly matchedRefresh: PendingLinkRefreshEntry | null;
}

function matchChromiumCandidate(
  item: chrome.downloads.DownloadItem,
  deps: LiveHandoffDeps,
): MatchedChromiumCandidate | null {
  if (deps.browserFallbackBypass?.consumeIfBypassed(item.id, [item.url, item.finalUrl])) {
    return null;
  }
  const effectiveUrl = item.finalUrl.length > 0 ? item.finalUrl : item.url;
  const validReferrer = isAllowedTransferUrl(item.referrer) ? item.referrer : "";
  const validFinalUrl = isAllowedTransferUrl(item.finalUrl) ? item.finalUrl : effectiveUrl;
  const rules = deps.engine.currentRules();
  const storeId = getStringProp(item, "storeId");
  const tabId = getOptionalTabId(item);
  const altBypass = deps.isAltBypassActive(tabId, validReferrer);
  const refreshEligible =
    rules.enabled &&
    !altBypass &&
    !(item.incognito && !rules.captureInIncognito) &&
    isAllowedTransferUrl(effectiveUrl) &&
    !deps.engine.isExcludedTransfer(item.url, item.finalUrl, validReferrer);

  const matchedRefresh =
    refreshEligible && deps.linkRefreshRegistry !== undefined
      ? deps.linkRefreshRegistry.findMatchingEntry({
          url: item.url,
          finalUrl: item.finalUrl,
          referrer: validReferrer,
          filename: item.filename,
          mime: item.mime,
          incognito: item.incognito,
          ...(typeof item.fileSize === "number" ? { fileSize: item.fileSize } : {}),
          totalBytes: item.totalBytes,
        })
      : null;

  if (matchedRefresh === null) {
    const decision = deps.engine.evaluate({
      url: item.url,
      ...(item.finalUrl.length > 0 ? { finalUrl: item.finalUrl } : {}),
      ...(validReferrer.length > 0 ? { referrer: validReferrer } : {}),
      ...(item.filename.length > 0 ? { filename: item.filename } : {}),
      ...(item.mime.length > 0 ? { mime: item.mime } : {}),
      totalBytes: item.totalBytes,
      incognito: item.incognito,
      altKeyBypassActive: altBypass,
    });
    if (!decision.shouldCapture) return null;
  }

  return { rules, effectiveUrl, validReferrer, validFinalUrl, storeId, tabId, matchedRefresh };
}

async function finishChromiumTakeover(
  item: chrome.downloads.DownloadItem,
  ack: DownloadHandoffAck,
  matchedRefresh: PendingLinkRefreshEntry | null,
  deps: LiveHandoffDeps,
  traceId: string,
  guard: SafeSuggestGuard,
): Promise<void> {
  const logPrefix = matchedRefresh !== null ? "linkRefresh" : "handoff";
  if (guard.isSettled()) {
    if (ack.accepted && ack.downloadId.length > 0) {
      deps.bridge.discardStagedQuietly?.(ack.downloadId, traceId);
    }
    return;
  }
  if (!ack.accepted || ack.fallbackToBrowser) {
    deps.ring.push(
      "WARN",
      traceId,
      `${logPrefix}.fallback_to_browser`,
      `reason=${ack.fallbackReason || "declined"} url=${item.url}`,
    );
    guard.releaseToBrowser();
    return;
  }
  if (matchedRefresh === null) {
    const latest = (await deps.downloadsApi.search({ id: item.id }))[0];
    if (
      latest !== undefined &&
      (latest.state === "complete" ||
        (latest.totalBytes > 0 && latest.bytesReceived / latest.totalBytes >= NEARLY_DONE_RATIO))
    ) {
      if (ack.downloadId.length > 0) deps.bridge.discardStagedQuietly?.(ack.downloadId, traceId);
      deps.ring.push("INFO", traceId, "handoff.browser_finished_during_probe", item.url);
      guard.releaseToBrowser();
      return;
    }
  }
  if (guard.beginTakeover()) {
    try {
      await deps.downloadsApi.cancel(item.id);
    } catch (cancelErr) {
      if (ack.downloadId.length > 0) deps.bridge.discardStagedQuietly?.(ack.downloadId, traceId);
      throw cancelErr;
    }
    guard.commitTakeover();
    if (matchedRefresh !== null) {
      deps.linkRefreshRegistry?.cancel(matchedRefresh.downloadId);
      deps.onLinkRefreshChanged?.();
    }
    await deps.downloadsApi.erase({ id: item.id }).catch(() => undefined);
    deps.ring.push(
      "INFO",
      traceId,
      `${logPrefix}.accepted`,
      `downloadId=${matchedRefresh?.downloadId ?? ack.downloadId} url=${item.url}`,
    );
  }
}

async function runChromiumHandoffTakeover(
  item: chrome.downloads.DownloadItem,
  candidate: MatchedChromiumCandidate,
  deps: LiveHandoffDeps,
  traceId: string,
  guard: SafeSuggestGuard,
  sharedDeadlineMs: number,
  signal: AbortSignal,
): Promise<void> {
  if (
    candidate.matchedRefresh === null &&
    item.totalBytes > 0 &&
    item.bytesReceived / item.totalBytes >= NEARLY_DONE_RATIO
  ) {
    deps.ring.push("INFO", traceId, "handoff.nearly_done", item.url);
    guard.releaseToBrowser();
    return;
  }

  const topLevelSite = deriveTopLevelSite(candidate.validReferrer, candidate.effectiveUrl);
  const mergedCookies = await collectIsolatedMergedCookies(
    deps.cookiesApi,
    candidate.rules,
    candidate.effectiveUrl,
    topLevelSite,
    { incognito: item.incognito, explicitStoreId: candidate.storeId, tabId: candidate.tabId },
  );
  if (guard.isSettled() || signal.aborted) {
    guard.releaseToBrowser();
    return;
  }

  const knownSize =
    typeof item.fileSize === "number" && item.fileSize > 0 ? item.fileSize : item.totalBytes;
  const handoff: DownloadHandoff = {
    url: isAllowedTransferUrl(item.url) ? item.url : candidate.effectiveUrl,
    finalUrl: candidate.validFinalUrl,
    referrer: candidate.validReferrer,
    suggestedName: item.filename,
    mimeType: item.mime,
    ...(knownSize > 0 ? { sizeBytes: knownSize } : {}),
    userAgent: deps.userAgent,
    cookies: mergedCookies,
    headers: {},
    incognito: item.incognito,
    source: "determining-filename",
    autoStart: false,
    topLevelSite,
  };

  const ack =
    candidate.matchedRefresh !== null
      ? await deps.bridge.sendLinkRefreshCandidate(
          { downloadId: candidate.matchedRefresh.downloadId, candidate: handoff },
          traceId,
          sharedDeadlineMs,
          signal,
        )
      : await deps.bridge.sendDownloadHandoff(handoff, traceId, sharedDeadlineMs, signal);

  await finishChromiumTakeover(item, ack, candidate.matchedRefresh, deps, traceId, guard);
}

/** Intercepts `chrome.downloads.onDeterminingFilename(item, suggest)` WITHOUT `downloads.pause()`. */
export function handleDeterminingFilename(
  item: chrome.downloads.DownloadItem,
  suggest: SuggestFn,
  deps: LiveHandoffDeps,
): boolean {
  const candidate = matchChromiumCandidate(item, deps);
  if (candidate === null) {
    suggest();
    return false;
  }

  const traceId = generateUuidV7();
  const logPrefix = candidate.matchedRefresh !== null ? "linkRefresh" : "handoff";
  const guardTimeoutMs = deps.guardTimeoutMs ?? SAFE_SUGGEST_GUARD_TIMEOUT_MS;
  const sharedDeadlineMs = Math.min(HANDOFF_SHARED_DEADLINE_MS, Math.max(20, guardTimeoutMs - 50));
  const deadlineController = new AbortController();
  const deadlineTimer = setTimeout(() => {
    deadlineController.abort(
      new Error(`VTX-IPC-001: Shared handoff deadline (${sharedDeadlineMs}ms) elapsed`),
    );
  }, sharedDeadlineMs);

  const guard = new SafeSuggestGuard(suggest, guardTimeoutMs, () => {
    deadlineController.abort(new Error("SafeSuggestGuard timeout elapsed"));
    deps.ring.push(
      "WARN",
      traceId,
      `${logPrefix}.guard_timeout`,
      `SafeSuggestGuard elapsed -> browser continues seamlessly for ${item.url}`,
    );
  });

  void runChromiumHandoffTakeover(
    item,
    candidate,
    deps,
    traceId,
    guard,
    sharedDeadlineMs,
    deadlineController.signal,
  )
    .catch((err: unknown) => {
      const msg = err instanceof Error ? err.message : String(err);
      deps.ring.push("WARN", traceId, `${logPrefix}.error_fallback`, `${msg} url=${item.url}`);
      guard.releaseToBrowser();
    })
    .finally(() => {
      clearTimeout(deadlineTimer);
      if (!guard.isSettled()) guard.releaseToBrowser();
    });

  return true;
}
