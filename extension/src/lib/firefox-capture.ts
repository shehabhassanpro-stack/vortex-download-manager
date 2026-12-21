/**
 * Firefox MV3 Blocking `webRequest.onHeadersReceived` Live-Stream Hold Capture (`P2-T12`).
 *
 * Implements `Protocol-Spec.md §4`: holds eligible `200 OK` `GET` downloads inside a `2.0s`-bounded
 * `Promise<{ cancel?: boolean }>` (`try/finally` safety timeout — zero hanging requests, zero token
 * burn). Tree-shaken completely out of `chrome-mv3` when guarded by `import.meta.env.BROWSER === "firefox"`.
 */

import {
  SAFE_SUGGEST_GUARD_TIMEOUT_MS,
  isAllowedTransferUrl,
  type DownloadHandoff,
} from "@vortex/protocol";
import type { CaptureDecisionEngine } from "./capture-engine";
import { collectMergedCookies, deriveTopLevelSite, type CookiesApiLike } from "./cookies";
import type { LinkRefreshRegistry } from "./link-refresh-state";
import type { NativeBridgeClient } from "./live-handoff";
import { ExtensionRingBuffer, generateUuidV7 } from "./ring-buffer";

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
]);

export interface HttpHeaderLike {
  readonly name: string;
  readonly value?: string | undefined;
}

export interface FirefoxBlockingResponse {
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
  readonly referrer?: string;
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
  readonly bridge: Pick<NativeBridgeClient, "sendDownloadHandoff" | "sendLinkRefreshCandidate">;
  readonly cookiesApi: CookiesApiLike;
  readonly ring: ExtensionRingBuffer;
  readonly userAgent: string;
  readonly isAltBypassActive: () => boolean;
  readonly guardTimeoutMs?: number;
  readonly linkRefreshRegistry?: LinkRefreshRegistry;
  readonly onLinkRefreshChanged?: () => void;
  readonly onStateChanged?: () => void;
  readonly getTabUrl?: (tabId: number) => string | undefined;
}

export interface ParsedContentDisposition {
  readonly isAttachment: boolean;
  readonly filename: string;
}

function normalizeMime(raw?: string): string {
  return raw === undefined ? "" : (raw.split(";")[0] ?? "").trim().toLowerCase();
}

function sanitizeHeaderFilename(raw: string): string {
  const unquoted = raw
    .trim()
    .replace(/^"(.*)"$/, "$1")
    .trim();
  const segments = unquoted
    .replace(/\\/g, "/")
    .split("/")
    .filter((s) => s.length > 0);
  const base = segments[segments.length - 1] ?? "";
  let clean = "";
  for (let i = 0; i < base.length; i += 1) {
    const code = base.charCodeAt(i);
    if (code >= 0x20 && code !== 0x7f) clean += base[i] ?? "";
  }
  return clean.trim().slice(0, 255);
}

/** Linear-time (`O(n)`, zero ReDoS) RFC 6266 / RFC 5987 `Content-Disposition` parser. */
export function parseContentDisposition(raw?: string): ParsedContentDisposition {
  if (raw === undefined || raw.trim().length === 0) {
    return { isAttachment: false, filename: "" };
  }
  const parts = raw.split(";");
  const isAttachment = (parts[0] ?? "").trim().toLowerCase() === "attachment";
  let fallbackFilename = "";
  let utf8Filename = "";

  for (let i = 1; i < parts.length; i += 1) {
    const segment = (parts[i] ?? "").trim();
    const eqIdx = segment.indexOf("=");
    if (eqIdx <= 0) continue;
    const key = segment.slice(0, eqIdx).trim().toLowerCase();
    const val = segment.slice(eqIdx + 1).trim();
    if (key === "filename*") {
      const tickIdx = val.indexOf("''");
      const encoded = tickIdx >= 0 ? val.slice(tickIdx + 2) : val;
      try {
        utf8Filename = sanitizeHeaderFilename(decodeURIComponent(encoded));
      } catch {
        utf8Filename = sanitizeHeaderFilename(encoded);
      }
    } else if (key === "filename" && fallbackFilename.length === 0) {
      fallbackFilename = sanitizeHeaderFilename(val);
    }
  }
  return { isAttachment, filename: utf8Filename.length > 0 ? utf8Filename : fallbackFilename };
}

/** Parses a positive decimal `Content-Length` header value, returning `-1` when unknown. */
export function parseContentLength(raw?: string): number {
  const trimmed = raw?.trim() ?? "";
  if (trimmed.length === 0 || !/^\d+$/.test(trimmed)) return -1;
  const parsed = Number.parseInt(trimmed, 10);
  return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : -1;
}

/** Returns `true` for HLS (`.m3u8`) and DASH (`.mpd`) manifests handled by `media-detector.ts`. */
export function isMediaManifestResponse(url: string, normalizedMime: string): boolean {
  if (MEDIA_MANIFEST_MIMES.has(normalizedMime)) return true;
  try {
    const pathname = new URL(url).pathname.toLowerCase();
    return pathname.endsWith(".m3u8") || pathname.endsWith(".mpd");
  } catch {
    return false;
  }
}

function resolveReferrerUrl(
  details: FirefoxHeadersReceivedDetails,
  getTabUrl?: (tabId: number) => string | undefined,
): string {
  const candidates = [
    details.referrer,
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

/**
 * Evaluates a Firefox `webRequest.onHeadersReceived` response and holds eligible downloads with a
 * `2.0s`-bounded Promise. Returns `{}` synchronously for all non-captured responses.
 */
export function handleFirefoxHeadersReceived(
  details: FirefoxHeadersReceivedDetails,
  deps: FirefoxCaptureDeps,
): FirefoxBlockingResponse | Promise<FirefoxBlockingResponse> {
  if (details.statusCode !== 200 || details.method.toUpperCase() !== "GET") return {};
  if (!isAllowedTransferUrl(details.url)) return {};

  let rawContentType: string | undefined;
  let rawContentDisposition: string | undefined;
  let rawContentLength: string | undefined;
  if (details.responseHeaders !== undefined) {
    for (const header of details.responseHeaders) {
      const lower = header.name.toLowerCase();
      if (lower === "content-type" && rawContentType === undefined) rawContentType = header.value;
      else if (lower === "content-disposition" && rawContentDisposition === undefined) {
        rawContentDisposition = header.value;
      } else if (lower === "content-length" && rawContentLength === undefined) {
        rawContentLength = header.value;
      }
    }
  }

  const contentType = normalizeMime(rawContentType);
  const disposition = parseContentDisposition(rawContentDisposition);
  const contentLength = parseContentLength(rawContentLength);

  if (isMediaManifestResponse(details.url, contentType)) return {};
  if (!disposition.isAttachment && NON_DOWNLOAD_DOCUMENT_MIMES.has(contentType)) return {};

  const altBypass = deps.isAltBypassActive();
  const isIncognito = details.incognito === true || details.cookieStoreId === "firefox-private";
  const incognitoBlocked = isIncognito && !deps.engine.currentRules().captureInIncognito;
  const referrer = resolveReferrerUrl(details, deps.getTabUrl);

  const matchedRefresh =
    !altBypass && !incognitoBlocked && deps.linkRefreshRegistry !== undefined
      ? deps.linkRefreshRegistry.findMatchingEntry({
          url: details.url,
          finalUrl: details.url,
          referrer,
          filename: disposition.filename,
          mime: contentType,
          ...(contentLength > 0
            ? { fileSize: contentLength, totalBytes: contentLength }
            : { totalBytes: -1 }),
        })
      : null;

  if (matchedRefresh === null) {
    const decision = deps.engine.evaluate({
      url: details.url,
      finalUrl: details.url,
      ...(disposition.filename.length > 0 ? { filename: disposition.filename } : {}),
      ...(contentType.length > 0 ? { mime: contentType } : {}),
      totalBytes: contentLength,
      incognito: isIncognito,
      method: details.method,
      altKeyBypassActive: altBypass,
    });
    if (!decision.shouldCapture) return {};
  }

  const traceId = generateUuidV7();
  const logPrefix = matchedRefresh !== null ? "linkRefresh" : "handoff";
  const timeoutMs = deps.guardTimeoutMs ?? SAFE_SUGGEST_GUARD_TIMEOUT_MS;

  return new Promise<FirefoxBlockingResponse>((resolve) => {
    let settled = false;
    const settle = (response: FirefoxBlockingResponse): boolean => {
      if (settled) return false;
      settled = true;
      clearTimeout(timer);
      resolve(response);
      return true;
    };

    const timer = setTimeout(() => {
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

    void (async (): Promise<void> => {
      try {
        const topLevelSite = deriveTopLevelSite(referrer);
        const mergedCookies = await collectMergedCookies(
          deps.cookiesApi,
          details.url,
          topLevelSite,
          details.cookieStoreId,
        );
        const handoff: DownloadHandoff = {
          url: details.url,
          finalUrl: details.url,
          referrer,
          suggestedName: disposition.filename,
          mimeType: contentType,
          ...(contentLength > 0 ? { sizeBytes: contentLength } : {}),
          userAgent: deps.userAgent,
          cookies: mergedCookies,
          headers: {},
          incognito: isIncognito,
          source: "determining-filename",
          autoStart: false,
          topLevelSite,
        };

        const ack =
          matchedRefresh !== null
            ? await deps.bridge.sendLinkRefreshCandidate(
                { downloadId: matchedRefresh.downloadId, candidate: handoff },
                traceId,
              )
            : await deps.bridge.sendDownloadHandoff(handoff, traceId);

        if (settled) return;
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
          if (matchedRefresh !== null) {
            deps.linkRefreshRegistry?.cancel(matchedRefresh.downloadId);
            deps.onLinkRefreshChanged?.();
          }
          deps.ring.push(
            "INFO",
            traceId,
            `${logPrefix}.accepted`,
            `downloadId=${matchedRefresh?.downloadId ?? ack.downloadId} url=${details.url}`,
          );
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        deps.ring.push("WARN", traceId, `${logPrefix}.error_fallback`, `${msg} url=${details.url}`);
        settle({});
      } finally {
        clearTimeout(timer);
        settle({});
        deps.onStateChanged?.();
      }
    })();
  });
}

/** Resolves Gecko's Promise-aware `browser.webRequest` namespace first, falling back to `chrome`. */
export function resolveFirefoxWebRequestApi(): FirefoxWebRequestApiLike | undefined {
  const browserGlobal = (
    globalThis as { readonly browser?: { readonly webRequest?: FirefoxWebRequestApiLike } }
  ).browser;
  if (browserGlobal?.webRequest?.onHeadersReceived !== undefined) {
    return browserGlobal.webRequest;
  }
  if (typeof chrome !== "undefined" && chrome.webRequest?.onHeadersReceived !== undefined) {
    return chrome.webRequest as unknown as FirefoxWebRequestApiLike;
  }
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
