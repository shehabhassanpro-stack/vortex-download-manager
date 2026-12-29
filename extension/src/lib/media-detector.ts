/**
 * Passive MV3 Media Stream & YouTube/SPA Navigation Detector (`P2-T09`).
 *
 * Responsibilities:
 * - Passively observes `chrome.webRequest.onHeadersReceived` (strictly non-blocking!) for
 *   HLS (`.m3u8`), DASH (`.mpd`), and direct large `video/*` / `audio/*` streams (`>= 512 KiB`)
 *   while rejecting `.ts`/`.m4s`/`.cmf*`/`video/mp2t` segments and `googlevideo.com` chunks.
 * - Detects YouTube watch, Shorts, `youtu.be`, and playlist pages across full & SPA navigations.
 * - Re-exports bounded secret-free `TabMediaCatalog` (`chrome.storage.session`, zero cookies).
 */

import {
  MAX_SUGGESTED_NAME_BYTES,
  isAllowedTransferUrl,
  truncateUtf8Safe,
  type MediaKind,
} from "@vortex/protocol";

export {
  MAX_MEDIA_ITEMS_PER_TAB,
  MAX_TRACKED_TABS,
  SESSION_MEDIA_CATALOG_KEY,
  TabMediaCatalog,
  type SerializedTabMediaBucket,
  type TabMediaSessionState,
} from "./tab-media-catalog";

export const DEFAULT_DIRECT_MEDIA_MIN_BYTES = 512 * 1024; // 512 KiB

const HLS_MIME_TYPES = new Set([
  "application/vnd.apple.mpegurl",
  "application/x-mpegurl",
  "audio/mpegurl",
  "audio/x-mpegurl",
]);

const DASH_MIME_TYPES = new Set(["application/dash+xml"]);

const SEGMENT_MIME_TYPES = new Set([
  "video/mp2t",
  "video/iso.segment",
  "audio/iso.segment",
  "application/octet-stream",
]);

const NOISE_SEGMENT_EXTS = new Set([
  "ts",
  "m4s",
  "cmf",
  "cmfv",
  "cmfa",
  "fmp4",
  "init",
  "frag",
  "chunk",
  "seg",
  "vtt",
  "srt",
  "key",
]);

const VOLATILE_QUERY_PARAMS = new Set([
  "_",
  "cb",
  "rnd",
  "rand",
  "cachebust",
  "timestamp",
  "token",
  "sig",
  "hdnts",
  "expires",
  "x-amz-signature",
  "policy",
  "key-pair-id",
]);

const YOUTUBE_HOSTS = new Set([
  "youtube.com",
  "www.youtube.com",
  "m.youtube.com",
  "music.youtube.com",
  "youtube-nocookie.com",
  "www.youtube-nocookie.com",
]);

const SAFE_YT_ID_RE = /^[A-Za-z0-9_-]{1,128}$/;
const STRICT_CONTENT_RANGE_RE = /^bytes\s+\d+-\d+\/(\d+)$/i;
const STRICT_POS_INT_RE = /^\d+$/;

/**
 * Secret-free metadata for a single detected media stream or video page.
 * NEVER stores cookies, Authorization headers, or credentials (`TH-08` / `TH-28`).
 */
export interface DetectedMediaItem {
  readonly id: string;
  readonly tabId: number;
  readonly pageUrl: string;
  readonly mediaUrl: string;
  readonly title: string;
  readonly mimeType: string;
  readonly kind: MediaKind;
  readonly sizeBytes?: number;
  readonly isPlaylist: boolean;
  readonly detectedAtMs: number;
}

export interface WebRequestHeaderLike {
  readonly name: string;
  readonly value?: string | undefined;
}

export interface WebRequestHeadersInput {
  readonly tabId: number;
  readonly url: string;
  readonly method: string;
  readonly statusCode: number;
  readonly initiator?: string | undefined;
  readonly documentUrl?: string | undefined;
  readonly responseHeaders?: readonly WebRequestHeaderLike[] | undefined;
}

export interface TabContextHint {
  readonly pageUrl?: string;
  readonly title?: string;
}

function normalizeMime(raw?: string): string {
  if (raw === undefined) {
    return "";
  }
  return (raw.split(";")[0] ?? "").trim().toLowerCase();
}

function extractPathExtension(pathname: string): string {
  const lastSeg = pathname.split("/").pop() ?? "";
  const dot = lastSeg.lastIndexOf(".");
  if (dot <= 0 || dot === lastSeg.length - 1) {
    return "";
  }
  return lastSeg.slice(dot + 1).toLowerCase();
}

function getResponseHeader(
  headers: readonly WebRequestHeaderLike[] | undefined,
  headerName: string,
): string | undefined {
  if (headers === undefined) {
    return undefined;
  }
  const target = headerName.toLowerCase();
  for (const hdr of headers) {
    if (hdr.name.toLowerCase() === target && typeof hdr.value === "string") {
      return hdr.value.trim();
    }
  }
  return undefined;
}

function parseContentRangeTotal(rawHeader?: string): number | undefined {
  if (rawHeader === undefined) {
    return undefined;
  }
  const match = STRICT_CONTENT_RANGE_RE.exec(rawHeader.trim());
  if (match?.[1] === undefined) {
    return undefined;
  }
  const parsed = Number.parseInt(match[1], 10);
  return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : undefined;
}

function parsePositiveInt(raw?: string): number | undefined {
  if (raw === undefined) {
    return undefined;
  }
  const trimmed = raw.trim();
  if (!STRICT_POS_INT_RE.test(trimmed)) {
    return undefined;
  }
  const parsed = Number.parseInt(trimmed, 10);
  return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : undefined;
}

function stripNulAndCtl(input: string): string {
  let out = "";
  for (let i = 0; i < input.length; i += 1) {
    const code = input.charCodeAt(i);
    if (code >= 0x20 && code !== 0x7f) {
      out += input[i] ?? "";
    }
  }
  return out;
}

function cleanTabTitle(rawTitle: string | undefined, fallback: string): string {
  if (rawTitle === undefined) {
    return truncateUtf8Safe(stripNulAndCtl(fallback), MAX_SUGGESTED_NAME_BYTES);
  }
  const cleaned = stripNulAndCtl(rawTitle)
    .replace(/^\(\d+\)\s*/, "")
    .replace(/\s*-\s*YouTube(?:\s+Music)?\s*$/i, "")
    .trim();
  return truncateUtf8Safe(
    cleaned.length > 0 ? cleaned : stripNulAndCtl(fallback),
    MAX_SUGGESTED_NAME_BYTES,
  );
}

function deriveStreamTitle(parsedUrl: URL, tabTitle?: string): string {
  const rawSeg = parsedUrl.pathname.split("/").pop() ?? "";
  let seg = rawSeg.trim();
  try {
    seg = decodeURIComponent(rawSeg).trim();
  } catch {
    // Keep raw path segment when percent-encoding is malformed
  }
  const fallback = seg.length > 0 ? seg : parsedUrl.hostname;
  return cleanTabTitle(tabTitle, fallback);
}

function canonicalizeStreamDedupeKey(parsedUrl: URL): string {
  const cleanParams = new URLSearchParams();
  for (const [k, v] of parsedUrl.searchParams.entries()) {
    if (!VOLATILE_QUERY_PARAMS.has(k.toLowerCase())) {
      cleanParams.append(k, v);
    }
  }
  cleanParams.sort();
  const qs = cleanParams.toString();
  return `${parsedUrl.origin}${parsedUrl.pathname}${qs.length > 0 ? `?${qs}` : ""}`;
}

export function canonicalizePageUrl(rawUrl: string): string {
  try {
    const u = new URL(rawUrl);
    if (u.protocol !== "http:" && u.protocol !== "https:") {
      return "";
    }
    return `${u.origin}${u.pathname}${u.search}${u.hash}`;
  } catch {
    return "";
  }
}

/**
 * Returns `true` when the URL or MIME type represents noisy adaptive media segments or
 * `googlevideo.com` / `/videoplayback` chunks that must NOT clutter the tab media catalog.
 */
export function isNoiseMediaSegment(parsedUrl: URL, mimeType: string): boolean {
  const host = parsedUrl.hostname.toLowerCase();
  if (host === "googlevideo.com" || host.endsWith(".googlevideo.com")) {
    return true;
  }
  const lowerPath = parsedUrl.pathname.toLowerCase();
  if (lowerPath.includes("/videoplayback")) {
    return true;
  }
  const ext = extractPathExtension(lowerPath);
  if (NOISE_SEGMENT_EXTS.has(ext)) {
    return true;
  }
  if (mimeType.length > 0 && SEGMENT_MIME_TYPES.has(mimeType)) {
    return true;
  }
  const hasRangeParam = parsedUrl.searchParams.has("range");
  const hasSeqParam = parsedUrl.searchParams.has("sq") || parsedUrl.searchParams.has("rn");
  return (
    (hasRangeParam && hasSeqParam) ||
    parsedUrl.searchParams.has("bytestart") ||
    parsedUrl.searchParams.has("byteend")
  );
}

/**
 * Passively classifies an `onHeadersReceived` response as HLS (`.m3u8`), DASH (`.mpd`),
 * or direct large `video/*` / `audio/*` stream, returning `null` for non-media and segment noise.
 */
export function classifyWebRequestMedia(
  details: WebRequestHeadersInput,
  tabHint?: TabContextHint,
  minDirectBytes: number = DEFAULT_DIRECT_MEDIA_MIN_BYTES,
  nowMs: number = Date.now(),
): DetectedMediaItem | null {
  if (details.tabId < 0 || details.method.toUpperCase() !== "GET") {
    return null;
  }
  if (details.statusCode < 200 || details.statusCode >= 300 || details.statusCode === 204) {
    return null;
  }
  if (!isAllowedTransferUrl(details.url)) {
    return null;
  }

  let parsedUrl: URL;
  try {
    parsedUrl = new URL(details.url);
  } catch {
    return null;
  }

  const mimeType = normalizeMime(getResponseHeader(details.responseHeaders, "content-type"));
  const ext = extractPathExtension(parsedUrl.pathname);
  const contentLength = parsePositiveInt(
    getResponseHeader(details.responseHeaders, "content-length"),
  );
  const contentRangeTotal = parseContentRangeTotal(
    getResponseHeader(details.responseHeaders, "content-range"),
  );
  const effectiveSize = contentRangeTotal ?? contentLength;

  // `C4-051`: Check `.m3u8`/`.mpd` & explicit manifest MIMEs BEFORE `application/octet-stream` noise guard!
  let kind: MediaKind | null = null;
  if (ext === "m3u8" || HLS_MIME_TYPES.has(mimeType)) {
    kind = "hls";
  } else if (ext === "mpd" || DASH_MIME_TYPES.has(mimeType)) {
    kind = "dash";
  } else {
    if (isNoiseMediaSegment(parsedUrl, mimeType)) {
      return null;
    }
    if (
      (mimeType.startsWith("video/") || mimeType.startsWith("audio/")) &&
      (effectiveSize === undefined || effectiveSize >= minDirectBytes)
    ) {
      kind = "direct";
    }
  }

  if (kind === null) {
    return null;
  }

  const pageUrlCandidate = tabHint?.pageUrl ?? details.documentUrl ?? details.initiator ?? "";
  const pageUrl = isAllowedTransferUrl(pageUrlCandidate) ? pageUrlCandidate : details.url;
  const dedupeKey = canonicalizeStreamDedupeKey(parsedUrl);

  return {
    id: `${kind}:${dedupeKey}`,
    tabId: details.tabId,
    pageUrl,
    mediaUrl: details.url,
    title: deriveStreamTitle(parsedUrl, tabHint?.title),
    mimeType:
      mimeType.length > 0
        ? mimeType
        : kind === "hls"
          ? "application/vnd.apple.mpegurl"
          : kind === "dash"
            ? "application/dash+xml"
            : "video/mp4",
    kind,
    ...(effectiveSize !== undefined ? { sizeBytes: effectiveSize } : {}),
    isPlaylist: false,
    detectedAtMs: nowMs,
  };
}

/**
 * Detects YouTube watch (`/watch?v=`), Shorts (`/shorts/`), `youtu.be/<id>`, and playlist
 * (`/playlist?list=`) pages from tab navigation URLs (full loads and SPA transitions).
 */
export function detectPageMedia(
  tabId: number,
  rawUrl: string,
  rawTitle?: string,
  nowMs: number = Date.now(),
): DetectedMediaItem | null {
  if (tabId < 0 || !isAllowedTransferUrl(rawUrl)) {
    return null;
  }
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return null;
  }

  const host = parsed.hostname.toLowerCase();
  const rawList = (parsed.searchParams.get("list") ?? "").trim();
  const listSuffix = SAFE_YT_ID_RE.test(rawList) ? `&list=${rawList}` : "";

  if (host === "youtu.be") {
    const videoId = (parsed.pathname.split("/").filter((s) => s.length > 0)[0] ?? "").trim();
    if (!SAFE_YT_ID_RE.test(videoId)) {
      return null;
    }
    return {
      id: `yt:${videoId}`,
      tabId,
      pageUrl: rawUrl,
      mediaUrl: `https://www.youtube.com/watch?v=${videoId}${listSuffix}`,
      title: cleanTabTitle(rawTitle, `YouTube Video (${videoId})`),
      mimeType: "text/html",
      kind: "youtube",
      isPlaylist: false,
      detectedAtMs: nowMs,
    };
  }

  if (!YOUTUBE_HOSTS.has(host)) {
    return null;
  }

  const canonicalOrigin =
    host === "music.youtube.com" ? "https://music.youtube.com" : "https://www.youtube.com";
  const path = parsed.pathname.replace(/\/+$/, "");

  if (path === "/watch") {
    const videoId = (parsed.searchParams.get("v") ?? "").trim();
    if (!SAFE_YT_ID_RE.test(videoId)) {
      return null;
    }
    return {
      id: `yt:${videoId}`,
      tabId,
      pageUrl: rawUrl,
      mediaUrl: `${canonicalOrigin}/watch?v=${videoId}${listSuffix}`,
      title: cleanTabTitle(rawTitle, `YouTube Video (${videoId})`),
      mimeType: "text/html",
      kind: "youtube",
      isPlaylist: false,
      detectedAtMs: nowMs,
    };
  }

  if (path.startsWith("/shorts/")) {
    const videoId = (path.slice("/shorts/".length).split("/")[0] ?? "").trim();
    if (!SAFE_YT_ID_RE.test(videoId)) {
      return null;
    }
    return {
      id: `yt:${videoId}`,
      tabId,
      pageUrl: rawUrl,
      mediaUrl: `${canonicalOrigin}/shorts/${videoId}`,
      title: cleanTabTitle(rawTitle, `YouTube Short (${videoId})`),
      mimeType: "text/html",
      kind: "youtube",
      isPlaylist: false,
      detectedAtMs: nowMs,
    };
  }

  if (path.startsWith("/live/")) {
    const videoId = (path.slice("/live/".length).split("/")[0] ?? "").trim();
    if (!SAFE_YT_ID_RE.test(videoId)) {
      return null;
    }
    return {
      id: `yt:${videoId}`,
      tabId,
      pageUrl: rawUrl,
      mediaUrl: `${canonicalOrigin}/live/${videoId}`,
      title: cleanTabTitle(rawTitle, `YouTube Live (${videoId})`),
      mimeType: "text/html",
      kind: "youtube",
      isPlaylist: false,
      detectedAtMs: nowMs,
    };
  }

  if (path.startsWith("/embed/") || path.startsWith("/v/")) {
    const prefix = path.startsWith("/embed/") ? "/embed/" : "/v/";
    const videoId = (path.slice(prefix.length).split("/")[0] ?? "").trim();
    if (!SAFE_YT_ID_RE.test(videoId)) {
      return null;
    }
    return {
      id: `yt:${videoId}`,
      tabId,
      pageUrl: rawUrl,
      mediaUrl: `${canonicalOrigin}/watch?v=${videoId}${listSuffix}`,
      title: cleanTabTitle(rawTitle, `YouTube Video (${videoId})`),
      mimeType: "text/html",
      kind: "youtube",
      isPlaylist: false,
      detectedAtMs: nowMs,
    };
  }

  if (path === "/playlist") {
    const listId = rawList;
    if (!SAFE_YT_ID_RE.test(listId)) {
      return null;
    }
    return {
      id: `ytpl:${listId}`,
      tabId,
      pageUrl: rawUrl,
      mediaUrl: `${canonicalOrigin}/playlist?list=${listId}`,
      title: cleanTabTitle(rawTitle, `YouTube Playlist (${listId})`),
      mimeType: "text/html",
      kind: "playlist",
      isPlaylist: true,
      detectedAtMs: nowMs,
    };
  }

  return null;
}

/** Formats per-tab extension action badge count (`""` when 0, `"1"`..`"9"`, or `"9+"`). */
export function formatMediaBadgeText(count: number): string {
  if (count <= 0) {
    return "";
  }
  return count > 9 ? "9+" : String(count);
}
