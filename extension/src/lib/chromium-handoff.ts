/**
 * Chromium `chrome.downloads.onDeterminingFilename` Live-Stream Hold Coordinator (`P1-T28` / `C4-040` / `C4-043` / `C4-044` / `C4-050`).
 *
 * Extracted cleanly from `live-handoff.ts` to keep every MV3 file modular (`<= 450` LOC) while
 * preserving 100% backwards-compatible exports from `live-handoff.ts`.
 */

import {
  SAFE_SUGGEST_GUARD_TIMEOUT_MS,
  isAllowedTransferUrl,
  type DownloadHandoff,
  type DownloadHandoffAck,
  type HelloRequest,
  type LinkRefreshCandidate,
} from "@vortex/protocol";
import type { CaptureDecisionEngine } from "./capture-engine";
import {
  collectIsolatedMergedCookies,
  deriveTopLevelSite,
  type CookiesApiWithStores,
} from "./cookies";
import type { LinkRefreshRegistry } from "./link-refresh-state";
import { ExtensionRingBuffer, generateUuidV7 } from "./ring-buffer";
import { SafeSuggestGuard, type SuggestFn } from "./safe-suggest-guard";
import type { BrowserFallbackBypass } from "./session-hydration";

export const NEARLY_DONE_RATIO = 0.8;
export const HANDOFF_SHARED_DEADLINE_MS = 1_700;

/**
 * Accurately detects the runtime browser kind for `HelloRequest.clientKind` (`P2-T12`).
 */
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

export interface DownloadsApiLike {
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

export interface LiveHandoffDeps {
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

interface ExtendedDownloadItem extends chrome.downloads.DownloadItem {
  readonly storeId?: string;
  readonly tabId?: number;
}

/**
 * Intercepts `chrome.downloads.onDeterminingFilename(item, suggest)` WITHOUT `downloads.pause()`:
 * - Enforces one-shot `browserFallbackBypass` (`C4-040`).
 * - Gates `LinkRefreshRegistry` behind `rules.enabled`, `captureInIncognito`, and `excludedHosts` (`C4-050`).
 * - Shares a single `1,700ms` `AbortController` deadline across `hello` + `download.handoff` and
 *   discards late/aborted Core probes cleanly (`C4-044`).
 * - Uses store-isolated cookies (`C4-043`) and reversible `SafeSuggestGuard` takeover across `cancel()`.
 */
export function handleDeterminingFilename(
  item: chrome.downloads.DownloadItem,
  suggest: SuggestFn,
  deps: LiveHandoffDeps,
): boolean {
  const extItem = item as ExtendedDownloadItem;
  if (deps.browserFallbackBypass?.consumeIfBypassed(item.id, [item.url, item.finalUrl])) {
    suggest();
    return false;
  }

  const effectiveUrl = item.finalUrl.length > 0 ? item.finalUrl : item.url;
  const validReferrer = isAllowedTransferUrl(item.referrer) ? item.referrer : "";
  const validFinalUrl = isAllowedTransferUrl(item.finalUrl) ? item.finalUrl : effectiveUrl;
  const rules = deps.engine.currentRules();
  const altBypass = deps.isAltBypassActive(extItem.tabId, validReferrer);
  const incognitoBlocked = item.incognito && !rules.captureInIncognito;

  // `C4-050`: Evaluate enabled, incognito, scheme, and redirect-chain exclusions BEFORE LinkRefresh!
  const refreshEligible =
    rules.enabled &&
    !altBypass &&
    !incognitoBlocked &&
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

    if (!decision.shouldCapture) {
      suggest();
      return false;
    }
  }

  const traceId = generateUuidV7();
  const logPrefix = matchedRefresh !== null ? "linkRefresh" : "handoff";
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

  void (async (): Promise<void> => {
    try {
      if (
        matchedRefresh === null &&
        item.totalBytes > 0 &&
        item.bytesReceived / item.totalBytes >= NEARLY_DONE_RATIO
      ) {
        deps.ring.push("INFO", traceId, "handoff.nearly_done", item.url);
        guard.releaseToBrowser();
        return;
      }

      const topLevelSite = deriveTopLevelSite(validReferrer, effectiveUrl);
      const mergedCookies = await collectIsolatedMergedCookies(
        deps.cookiesApi,
        rules,
        effectiveUrl,
        topLevelSite,
        {
          incognito: item.incognito,
          explicitStoreId: extItem.storeId,
          tabId: extItem.tabId,
        },
      );
      if (guard.isSettled() || deadlineController.signal.aborted) {
        guard.releaseToBrowser();
        return;
      }

      const knownSize =
        typeof item.fileSize === "number" && item.fileSize > 0 ? item.fileSize : item.totalBytes;

      const handoff: DownloadHandoff = {
        url: isAllowedTransferUrl(item.url) ? item.url : effectiveUrl,
        finalUrl: validFinalUrl,
        referrer: validReferrer,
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
        matchedRefresh !== null
          ? await deps.bridge.sendLinkRefreshCandidate(
              { downloadId: matchedRefresh.downloadId, candidate: handoff },
              traceId,
              sharedDeadlineMs,
              deadlineController.signal,
            )
          : await deps.bridge.sendDownloadHandoff(
              handoff,
              traceId,
              sharedDeadlineMs,
              deadlineController.signal,
            );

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
            (latest.totalBytes > 0 &&
              latest.bytesReceived / latest.totalBytes >= NEARLY_DONE_RATIO))
        ) {
          if (ack.downloadId.length > 0) {
            deps.bridge.discardStagedQuietly?.(ack.downloadId, traceId);
          }
          deps.ring.push("INFO", traceId, "handoff.browser_finished_during_probe", item.url);
          guard.releaseToBrowser();
          return;
        }
      }

      if (guard.beginTakeover()) {
        try {
          await deps.downloadsApi.cancel(item.id);
        } catch (cancelErr) {
          if (ack.downloadId.length > 0) {
            deps.bridge.discardStagedQuietly?.(ack.downloadId, traceId);
          }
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
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      deps.ring.push("WARN", traceId, `${logPrefix}.error_fallback`, `${msg} url=${item.url}`);
      guard.releaseToBrowser();
    } finally {
      clearTimeout(deadlineTimer);
      if (!guard.isSettled()) guard.releaseToBrowser();
    }
  })();

  return true;
}
