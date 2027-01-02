/**
 * Firefox MV3 Blocking `webRequest.onHeadersReceived` Live-Stream Hold Capture (`P2-T12` / `C4-048` / `C4-049`).
 *
 * Implements `Protocol-Spec.md §4`:
 * - Tree-shaken completely out of `chrome-mv3` via `import.meta.env.BROWSER === "firefox"`.
 * - Preserves inline PDFs (`application/pdf`), `<video>`, and `<audio>` unless `Content-Disposition: attachment`.
 * - Parses quoted/escaped/RFC 5987 `Content-Disposition` in `O(n)` via `content-disposition.ts`.
 * - Gates cold-wake hydration, fallback bypass, store-isolated cookies (`storeId`), shared
 *   `1,700ms` `AbortSignal` + late `discardStagedQuietly`, and `C4-050` LinkRefresh exclusions.
 */

import {
  SAFE_SUGGEST_GUARD_TIMEOUT_MS,
  isAllowedTransferUrl,
  type CaptureRules,
  type DownloadHandoff,
} from "@vortex/protocol";
import type { CaptureDecisionEngine } from "./capture-engine";
import { parseContentDisposition, type ParsedContentDisposition } from "./content-disposition";
import {
  collectIsolatedMergedCookies,
  deriveTopLevelSite,
  type CookiesApiWithStores,
} from "./cookies";
import type { LinkRefreshRegistry, PendingLinkRefreshEntry } from "./link-refresh-state";
import {
  HANDOFF_SHARED_DEADLINE_MS,
  type LiveHandoffBridgeLike,
} from "./live-handoff/filename-hook";
import { ExtensionRingBuffer, generateUuidV7 } from "./ring-buffer";
import { getProp, isRecord, normalizeMime } from "./runtime-guards";
import type { BrowserFallbackBypass } from "./session-hydration";

export { parseContentDisposition, type ParsedContentDisposition };

export const FIREFOX_CAPTURE_URLS: readonly string[] = ["http://*/*", "https://*/*"];
export const FIREFOX_CAPTURE_TYPES: readonly string[] = ["main_frame", "sub_frame"];
export const FIREFOX_CAPTURE_EXTRA_INFO: readonly string[] = ["blocking", "responseHeaders"];

const MEDIA_MANIFEST_MIMES = new Set<string>([
  "application/vnd.apple.mpegurl",
  "application/x-mpegurl",
  "audio/mpegurl",
  "audio/x-mpegurl",
  "application/dash+xml",
]);

const NON_DOWNLOAD_DOCUMENT_MIMES = new Set<string>([
  "text/html",
  "application/xhtml+xml",
  "text/xml",
  "application/xml",
  "application/json",
  "text/plain",
  "text/css",
  "text/javascript",
  "application/javascript",
  "application/pdf",
]);

interface HttpHeaderLike {
  readonly name: string;
  readonly value?: string | undefined;
}

interface FirefoxBlockingResponse {
  readonly cancel?: boolean;
}

export interface FirefoxHeadersReceivedDetails {
  readonly requestId?: string;
  readonly url: string;
  readonly method: string;
  readonly statusCode: number;
  readonly tabId: number;
  readonly originUrl?: string;
  readonly documentUrl?: string;
  readonly incognito?: boolean;
  readonly cookieStoreId?: string;
  readonly responseHeaders?: readonly HttpHeaderLike[];
}

export interface FirefoxWebRequestApiLike {
  readonly onHeadersReceived: {
    addListener(
      callback: (
        details: FirefoxHeadersReceivedDetails,
      ) => FirefoxBlockingResponse | Promise<FirefoxBlockingResponse>,
      filter: { readonly urls: string[]; readonly types: string[] },
      extraInfoSpec: string[],
    ): void;
  };
}

export interface FirefoxCaptureDeps {
  readonly engine: CaptureDecisionEngine;
  readonly bridge: LiveHandoffBridgeLike;
  readonly cookiesApi: CookiesApiWithStores;
  readonly ring: ExtensionRingBuffer;
  readonly userAgent: string;
  readonly isAltBypassActive: (tabId?: number, referrerUrl?: string) => boolean;
  readonly guardTimeoutMs?: number;
  readonly linkRefreshRegistry?: LinkRefreshRegistry;
  readonly onLinkRefreshChanged?: () => void;
  readonly onStateChanged?: () => void;
  readonly getTabUrl?: (tabId: number) => string | undefined;
  readonly browserFallbackBypass?: BrowserFallbackBypass;
  readonly isHydrated?: () => boolean;
  readonly waitForHydration?: () => Promise<void>;
}

interface MatchedFirefoxCandidate {
  readonly rules: CaptureRules;
  readonly referrer: string;
  readonly contentType: string;
  readonly contentLength: number;
  readonly filename: string;
  readonly isIncognito: boolean;
  readonly matchedRefresh: PendingLinkRefreshEntry | null;
}

function parseContentLength(raw?: string): number {
  const trimmed = raw?.trim() ?? "";
  if (trimmed.length === 0 || !/^\d+$/.test(trimmed)) return -1;
  const parsed = Number.parseInt(trimmed, 10);
  return Number.isSafeInteger(parsed) && parsed >= 0 ? parsed : -1;
}

function isMediaManifestResponse(url: string, normalizedMime: string): boolean {
  if (MEDIA_MANIFEST_MIMES.has(normalizedMime)) return true;
  try {
    const pathname = new URL(url).pathname.toLowerCase();
    return pathname.endsWith(".m3u8") || pathname.endsWith(".mpd");
  } catch {
    return false;
  }
}

function isInlineRenderedMediaOrDocument(mime: string): boolean {
  return (
    NON_DOWNLOAD_DOCUMENT_MIMES.has(mime) || mime.startsWith("video/") || mime.startsWith("audio/")
  );
}

function resolveReferrerUrl(
  details: FirefoxHeadersReceivedDetails,
  getTabUrl?: (tabId: number) => string | undefined,
): string {
  const candidates = [
    details.originUrl,
    details.documentUrl,
    details.tabId >= 0 ? getTabUrl?.(details.tabId) : undefined,
  ];
  for (const candidate of candidates) {
    if (typeof candidate === "string" && isAllowedTransferUrl(candidate.trim())) {
      return candidate.trim();
    }
  }
  return "";
}

function extractFirefoxHeaders(headers: readonly HttpHeaderLike[] | undefined): {
  readonly contentType: string;
  readonly disposition: ParsedContentDisposition;
  readonly contentLength: number;
} {
  let rawContentType: string | undefined;
  let rawContentDisposition: string | undefined;
  let rawContentLength: string | undefined;
  if (headers !== undefined) {
    for (const header of headers) {
      const lower = header.name.toLowerCase();
      if (lower === "content-type" && rawContentType === undefined) rawContentType = header.value;
      else if (lower === "content-disposition" && rawContentDisposition === undefined) {
        rawContentDisposition = header.value;
      } else if (lower === "content-length" && rawContentLength === undefined) {
        rawContentLength = header.value;
      }
    }
  }
  return {
    contentType: normalizeMime(rawContentType),
    disposition: parseContentDisposition(rawContentDisposition),
    contentLength: parseContentLength(rawContentLength),
  };
}

function matchFirefoxCandidate(
  details: FirefoxHeadersReceivedDetails,
  deps: FirefoxCaptureDeps,
): MatchedFirefoxCandidate | null {
  if (details.statusCode !== 200 || details.method.toUpperCase() !== "GET") return null;
  if (!isAllowedTransferUrl(details.url)) return null;
  if (deps.browserFallbackBypass?.consumeIfBypassed(undefined, [details.url])) return null;

  const { contentType, disposition, contentLength } = extractFirefoxHeaders(
    details.responseHeaders,
  );
  if (isMediaManifestResponse(details.url, contentType)) return null;
  if (!disposition.isAttachment && isInlineRenderedMediaOrDocument(contentType)) return null;

  const rules = deps.engine.currentRules();
  const referrer = resolveReferrerUrl(details, deps.getTabUrl);
  const altBypass = deps.isAltBypassActive(details.tabId, referrer);
  const isIncognito = details.incognito === true || details.cookieStoreId === "firefox-private";
  const refreshEligible =
    rules.enabled &&
    !altBypass &&
    !(isIncognito && !rules.captureInIncognito) &&
    !deps.engine.isExcludedTransfer(details.url, details.url, referrer);

  const matchedRefresh =
    refreshEligible && deps.linkRefreshRegistry !== undefined
      ? deps.linkRefreshRegistry.findMatchingEntry({
          url: details.url,
          finalUrl: details.url,
          referrer,
          filename: disposition.filename,
          mime: contentType,
          incognito: isIncognito,
          ...(contentLength > 0
            ? { fileSize: contentLength, totalBytes: contentLength }
            : { totalBytes: contentLength }),
        })
      : null;

  if (matchedRefresh === null) {
    const decision = deps.engine.evaluate({
      url: details.url,
      finalUrl: details.url,
      ...(referrer.length > 0 ? { referrer } : {}),
      ...(disposition.filename.length > 0 ? { filename: disposition.filename } : {}),
      ...(contentType.length > 0 ? { mime: contentType } : {}),
      totalBytes: contentLength,
      incognito: isIncognito,
      method: details.method,
      altKeyBypassActive: altBypass,
    });
    if (!decision.shouldCapture) return null;
  }

  return {
    rules,
    referrer,
    contentType,
    contentLength,
    filename: disposition.filename,
    isIncognito,
    matchedRefresh,
  };
}

function buildFirefoxHandoffPayload(
  details: FirefoxHeadersReceivedDetails,
  candidate: MatchedFirefoxCandidate,
  userAgent: string,
  cookies: string,
  topLevelSite: string,
): DownloadHandoff {
  return {
    url: details.url,
    finalUrl: details.url,
    referrer: candidate.referrer,
    suggestedName: candidate.filename,
    mimeType: candidate.contentType,
    ...(candidate.contentLength > 0 ? { sizeBytes: candidate.contentLength } : {}),
    userAgent,
    cookies,
    headers: {},
    incognito: candidate.isIncognito,
    source: "determining-filename",
    autoStart: false,
    topLevelSite,
  };
}

async function performFirefoxHandoffRpc(
  details: FirefoxHeadersReceivedDetails,
  candidate: MatchedFirefoxCandidate,
  deps: FirefoxCaptureDeps,
  traceId: string,
  sharedDeadlineMs: number,
  signal: AbortSignal,
  isSettled: () => boolean,
  settle: (resp: FirefoxBlockingResponse) => boolean,
): Promise<void> {
  const logPrefix = candidate.matchedRefresh !== null ? "linkRefresh" : "handoff";
  const topLevelSite = deriveTopLevelSite(candidate.referrer, details.url);
  const mergedCookies = await collectIsolatedMergedCookies(
    deps.cookiesApi,
    candidate.rules,
    details.url,
    topLevelSite,
    {
      incognito: candidate.isIncognito,
      explicitStoreId: details.cookieStoreId,
      tabId: details.tabId,
    },
  );
  if (isSettled() || signal.aborted) {
    settle({});
    return;
  }
  const handoff = buildFirefoxHandoffPayload(
    details,
    candidate,
    deps.userAgent,
    mergedCookies,
    topLevelSite,
  );
  const ack =
    candidate.matchedRefresh !== null
      ? await deps.bridge.sendLinkRefreshCandidate(
          { downloadId: candidate.matchedRefresh.downloadId, candidate: handoff },
          traceId,
          sharedDeadlineMs,
          signal,
        )
      : await deps.bridge.sendDownloadHandoff(handoff, traceId, sharedDeadlineMs, signal);

  if (isSettled()) {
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
      `reason=${ack.fallbackReason || "declined"} url=${details.url}`,
    );
    settle({});
    return;
  }
  if (settle({ cancel: true })) {
    if (candidate.matchedRefresh !== null) {
      deps.linkRefreshRegistry?.cancel(candidate.matchedRefresh.downloadId);
      deps.onLinkRefreshChanged?.();
    }
    deps.ring.push(
      "INFO",
      traceId,
      `${logPrefix}.accepted`,
      `downloadId=${candidate.matchedRefresh?.downloadId ?? ack.downloadId} url=${details.url}`,
    );
  }
}

function executeFirefoxBlockingHandoff(
  details: FirefoxHeadersReceivedDetails,
  candidate: MatchedFirefoxCandidate,
  deps: FirefoxCaptureDeps,
): Promise<FirefoxBlockingResponse> {
  const traceId = generateUuidV7();
  const logPrefix = candidate.matchedRefresh !== null ? "linkRefresh" : "handoff";
  const timeoutMs = deps.guardTimeoutMs ?? SAFE_SUGGEST_GUARD_TIMEOUT_MS;
  const sharedDeadlineMs = Math.min(HANDOFF_SHARED_DEADLINE_MS, Math.max(20, timeoutMs - 50));

  return new Promise<FirefoxBlockingResponse>((resolve) => {
    let settled = false;
    const deadlineController = new AbortController();
    const settle = (response: FirefoxBlockingResponse): boolean => {
      if (settled) return false;
      settled = true;
      clearTimeout(timer);
      clearTimeout(deadlineTimer);
      resolve(response);
      return true;
    };
    const deadlineTimer = setTimeout(() => {
      deadlineController.abort(new Error(`Firefox shared deadline ${sharedDeadlineMs}ms elapsed`));
    }, sharedDeadlineMs);
    const timer = setTimeout(() => {
      deadlineController.abort(new Error(`Firefox guard timeout ${timeoutMs}ms elapsed`));
      if (settle({})) {
        deps.ring.push(
          "WARN",
          traceId,
          `${logPrefix}.guard_timeout`,
          `Firefox blocking hold ${timeoutMs}ms elapsed -> browser continues seamlessly for ${details.url}`,
        );
        deps.onStateChanged?.();
      }
    }, timeoutMs);

    void performFirefoxHandoffRpc(
      details,
      candidate,
      deps,
      traceId,
      sharedDeadlineMs,
      deadlineController.signal,
      () => settled,
      settle,
    )
      .catch((err: unknown) => {
        const msg = err instanceof Error ? err.message : String(err);
        deps.ring.push("WARN", traceId, `${logPrefix}.error_fallback`, `${msg} url=${details.url}`);
        settle({});
      })
      .finally(() => {
        clearTimeout(timer);
        clearTimeout(deadlineTimer);
        settle({});
        deps.onStateChanged?.();
      });
  });
}

function evaluateFirefoxHeadersReceived(
  details: FirefoxHeadersReceivedDetails,
  deps: FirefoxCaptureDeps,
): FirefoxBlockingResponse | Promise<FirefoxBlockingResponse> {
  const candidate = matchFirefoxCandidate(details, deps);
  if (candidate === null) return {};
  return executeFirefoxBlockingHandoff(details, candidate, deps);
}

/**
 * Evaluates a Firefox `webRequest.onHeadersReceived` response, awaiting cold-wake hydration when
 * needed (`C4-039`) and returning `{}` synchronously for all hydrated non-captured responses.
 */
export function handleFirefoxHeadersReceived(
  details: FirefoxHeadersReceivedDetails,
  deps: FirefoxCaptureDeps,
): FirefoxBlockingResponse | Promise<FirefoxBlockingResponse> {
  if (deps.isHydrated !== undefined && !deps.isHydrated() && deps.waitForHydration !== undefined) {
    return deps.waitForHydration().then(() => evaluateFirefoxHeadersReceived(details, deps));
  }
  return evaluateFirefoxHeadersReceived(details, deps);
}

function isFirefoxWebRequestApi(value: unknown): value is FirefoxWebRequestApiLike {
  const onHeaders = getProp(value, "onHeadersReceived");
  return isRecord(onHeaders) && typeof onHeaders["addListener"] === "function";
}

function resolveFirefoxWebRequestApi(): FirefoxWebRequestApiLike | undefined {
  const browserWebRequest = getProp(getProp(globalThis, "browser"), "webRequest");
  if (isFirefoxWebRequestApi(browserWebRequest)) return browserWebRequest;
  const chromeWebRequest: unknown = typeof chrome !== "undefined" ? chrome.webRequest : undefined;
  if (isFirefoxWebRequestApi(chromeWebRequest)) return chromeWebRequest;
  return undefined;
}

/** Registers the Firefox blocking `webRequest.onHeadersReceived` live-stream hold listener. */
export function registerFirefoxBlockingCapture(
  deps: FirefoxCaptureDeps,
  webRequestApi: FirefoxWebRequestApiLike | undefined = resolveFirefoxWebRequestApi(),
): boolean {
  if (webRequestApi?.onHeadersReceived === undefined) return false;
  webRequestApi.onHeadersReceived.addListener(
    (details) => handleFirefoxHeadersReceived(details, deps),
    { urls: [...FIREFOX_CAPTURE_URLS], types: [...FIREFOX_CAPTURE_TYPES] },
    [...FIREFOX_CAPTURE_EXTRA_INFO],
  );
  return true;
}
