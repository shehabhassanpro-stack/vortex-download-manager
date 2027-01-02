/**
 * Passive MV3 Media Stream & YouTube/SPA Navigation Detector (`P2-T09` / `C4-051` / `C4-056` / `C4-057`).
 *
 * Responsibilities:
 * - Passively observes `chrome.webRequest.onHeadersReceived` (strictly non-blocking!) for
 *   HLS (`.m3u8`), DASH (`.mpd`), and direct large `video/*` / `audio/*` streams (`>= 512 KiB`)
 *   while rejecting `.ts`/`.m4s`/`.cmf*`/`video/mp2t` segments and `googlevideo.com` chunks.
 * - Detects YouTube watch, Shorts, Live, embed, `youtu.be`, and playlist pages across SPA transitions.
 * - Re-exports bounded secret-free `TabMediaCatalog` (`chrome.storage.session`, zero cookies).
 */

import {
  MAX_SUGGESTED_NAME_BYTES,
  isAllowedTransferUrl,
  truncateUtf8Safe,
  type MediaKind,
} from "@vortex/protocol";
import { normalizeMime } from "./runtime-guards";

export { SESSION_MEDIA_CATALOG_KEY, TabMediaCatalog } from "./tab-media-catalog";

const DEFAULT_DIRECT_MEDIA_MIN_BYTES = 512 * 1024;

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

/** Secret-free metadata for a detected media stream or video page (NEVER stores cookies/creds). */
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

interface WebRequestHeaderLike {
  readonly name: string;
  readonly value?: string | undefined;
}

interface WebRequestHeadersInput {
  readonly tabId: number;
  readonly url: string;
  readonly method: string;
  readonly statusCode: number;
  readonly initiator?: string | undefined;
  readonly documentUrl?: string | undefined;
  readonly responseHeaders?: readonly WebRequestHeaderLike[] | undefined;
}

interface TabContextHint {
  readonly pageUrl?: string;
  readonly title?: string;
}

interface YouTubeRouteMatch {
  readonly id: string;
  readonly mediaUrl: string;
  readonly fallbackTitle: string;
  readonly kind: "youtube" | "playlist";
  readonly isPlaylist: boolean;
}

function extractPathExtension(pathname: string): string {
  const lastSeg = pathname.split("/").pop() ?? "";
  const dot = lastSeg.lastIndexOf(".");
  if (dot <= 0 || dot === lastSeg.length - 1) return "";
  return lastSeg.slice(dot + 1).toLowerCase();
}

function getResponseHeader(
  headers: readonly WebRequestHeaderLike[] | undefined,
  headerName: string,
): string | undefined {
  if (headers === undefined) return undefined;
  const target = headerName.toLowerCase();
  for (const hdr of headers) {
    if (hdr.name.toLowerCase() === target && typeof hdr.value === "string") return hdr.value.trim();
  }
  return undefined;
}

function parseContentRangeTotal(rawHeader?: string): number | undefined {
  if (rawHeader === undefined) return undefined;
  const match = STRICT_CONTENT_RANGE_RE.exec(rawHeader.trim());
  if (match?.[1] === undefined) return undefined;
  const parsed = Number.parseInt(match[1], 10);
  return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : undefined;
}

function parsePositiveInt(raw?: string): number | undefined {
  if (raw === undefined) return undefined;
  const trimmed = raw.trim();
  if (!STRICT_POS_INT_RE.test(trimmed)) return undefined;
  const parsed = Number.parseInt(trimmed, 10);
  return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : undefined;
}

function stripNulAndCtl(input: string): string {
  let out = "";
  for (let i = 0; i < input.length; i += 1) {
    const code = input.charCodeAt(i);
    if (code >= 0x20 && code !== 0x7f) out += input[i] ?? "";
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
  return cleanTabTitle(tabTitle, seg.length > 0 ? seg : parsedUrl.hostname);
}

function canonicalizeStreamDedupeKey(parsedUrl: URL): string {
  const cleanParams = new URLSearchParams();
  for (const [k, v] of parsedUrl.searchParams.entries()) {
    if (!VOLATILE_QUERY_PARAMS.has(k.toLowerCase())) cleanParams.append(k, v);
  }
  cleanParams.sort();
  const qs = cleanParams.toString();
  return `${parsedUrl.origin}${parsedUrl.pathname}${qs.length > 0 ? `?${qs}` : ""}`;
}

export function canonicalizePageUrl(rawUrl: string): string {
  try {
    const u = new URL(rawUrl);
    if (u.protocol !== "http:" && u.protocol !== "https:") return "";
    return `${u.origin}${u.pathname}${u.search}${u.hash}`;
  } catch {
    return "";
  }
}

/** Returns `true` for noisy adaptive segments or `googlevideo.com` / `/videoplayback` chunks. */
export function isNoiseMediaSegment(parsedUrl: URL, mimeType: string): boolean {
  const host = parsedUrl.hostname.toLowerCase();
  if (host === "googlevideo.com" || host.endsWith(".googlevideo.com")) return true;
  const lowerPath = parsedUrl.pathname.toLowerCase();
  if (lowerPath.includes("/videoplayback")) return true;
  if (NOISE_SEGMENT_EXTS.has(extractPathExtension(lowerPath))) return true;
  if (mimeType.length > 0 && SEGMENT_MIME_TYPES.has(mimeType)) return true;
  const hasRangeParam = parsedUrl.searchParams.has("range");
  const hasSeqParam = parsedUrl.searchParams.has("sq") || parsedUrl.searchParams.has("rn");
  return (
    (hasRangeParam && hasSeqParam) ||
    parsedUrl.searchParams.has("bytestart") ||
    parsedUrl.searchParams.has("byteend")
  );
}

/** Passively classifies an `onHeadersReceived` response as HLS, DASH, or direct large stream. */
export function classifyWebRequestMedia(
  details: WebRequestHeadersInput,
  tabHint?: TabContextHint,
  minDirectBytes: number = DEFAULT_DIRECT_MEDIA_MIN_BYTES,
  nowMs: number = Date.now(),
): DetectedMediaItem | null {
  if (details.tabId < 0 || details.method.toUpperCase() !== "GET") return null;
  if (details.statusCode < 200 || details.statusCode >= 300 || details.statusCode === 204) {
    return null;
  }
  if (!isAllowedTransferUrl(details.url)) return null;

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

  let kind: MediaKind | null = null;
  if (ext === "m3u8" || HLS_MIME_TYPES.has(mimeType)) {
    kind = "hls";
  } else if (ext === "mpd" || DASH_MIME_TYPES.has(mimeType)) {
    kind = "dash";
  } else if (
    !isNoiseMediaSegment(parsedUrl, mimeType) &&
    (mimeType.startsWith("video/") || mimeType.startsWith("audio/")) &&
    (effectiveSize === undefined || effectiveSize >= minDirectBytes)
  ) {
    kind = "direct";
  }
  if (kind === null) return null;

  const pageUrlCandidate = tabHint?.pageUrl ?? details.documentUrl ?? details.initiator ?? "";
  const pageUrl = isAllowedTransferUrl(pageUrlCandidate) ? pageUrlCandidate : details.url;
  return {
    id: `${kind}:${canonicalizeStreamDedupeKey(parsedUrl)}`,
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

function matchPathPrefixId(path: string, prefix: string): string | null {
  if (!path.startsWith(prefix)) return null;
  const videoId = (path.slice(prefix.length).split("/")[0] ?? "").trim();
  return SAFE_YT_ID_RE.test(videoId) ? videoId : null;
}

function matchYouTubeRoute(parsed: URL): YouTubeRouteMatch | null {
  const host = parsed.hostname.toLowerCase();
  const rawList = (parsed.searchParams.get("list") ?? "").trim();
  const listSuffix = SAFE_YT_ID_RE.test(rawList) ? `&list=${rawList}` : "";

  if (host === "youtu.be") {
    const videoId = (parsed.pathname.split("/").filter((s) => s.length > 0)[0] ?? "").trim();
    if (!SAFE_YT_ID_RE.test(videoId)) return null;
    return {
      id: `yt:${videoId}`,
      mediaUrl: `https://www.youtube.com/watch?v=${videoId}${listSuffix}`,
      fallbackTitle: `YouTube Video (${videoId})`,
      kind: "youtube",
      isPlaylist: false,
    };
  }
  if (!YOUTUBE_HOSTS.has(host)) return null;

  const origin =
    host === "music.youtube.com" ? "https://music.youtube.com" : "https://www.youtube.com";
  const path = parsed.pathname.replace(/\/+$/, "");

  if (path === "/watch") {
    const id = (parsed.searchParams.get("v") ?? "").trim();
    return SAFE_YT_ID_RE.test(id)
      ? {
          id: `yt:${id}`,
          mediaUrl: `${origin}/watch?v=${id}${listSuffix}`,
          fallbackTitle: `YouTube Video (${id})`,
          kind: "youtube",
          isPlaylist: false,
        }
      : null;
  }
  const shortId = matchPathPrefixId(path, "/shorts/");
  if (shortId !== null) {
    return {
      id: `yt:${shortId}`,
      mediaUrl: `${origin}/shorts/${shortId}`,
      fallbackTitle: `YouTube Short (${shortId})`,
      kind: "youtube",
      isPlaylist: false,
    };
  }
  const liveId = matchPathPrefixId(path, "/live/");
  if (liveId !== null) {
    return {
      id: `yt:${liveId}`,
      mediaUrl: `${origin}/live/${liveId}`,
      fallbackTitle: `YouTube Live (${liveId})`,
      kind: "youtube",
      isPlaylist: false,
    };
  }
  const embedId = matchPathPrefixId(path, "/embed/") ?? matchPathPrefixId(path, "/v/");
  if (embedId !== null) {
    return {
      id: `yt:${embedId}`,
      mediaUrl: `${origin}/watch?v=${embedId}${listSuffix}`,
      fallbackTitle: `YouTube Video (${embedId})`,
      kind: "youtube",
      isPlaylist: false,
    };
  }
  if (path === "/playlist" && SAFE_YT_ID_RE.test(rawList)) {
    return {
      id: `ytpl:${rawList}`,
      mediaUrl: `${origin}/playlist?list=${rawList}`,
      fallbackTitle: `YouTube Playlist (${rawList})`,
      kind: "playlist",
      isPlaylist: true,
    };
  }
  return null;
}

/** Detects YouTube watch, Shorts, Live, embed, `youtu.be`, and playlist pages across SPA loads. */
export function detectPageMedia(
  tabId: number,
  rawUrl: string,
  rawTitle?: string,
  nowMs: number = Date.now(),
): DetectedMediaItem | null {
  if (tabId < 0 || !isAllowedTransferUrl(rawUrl)) return null;
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return null;
  }
  const matched = matchYouTubeRoute(parsed);
  if (matched === null) return null;
  return {
    id: matched.id,
    tabId,
    pageUrl: rawUrl,
    mediaUrl: matched.mediaUrl,
    title: cleanTabTitle(rawTitle, matched.fallbackTitle),
    mimeType: "text/html",
    kind: matched.kind,
    isPlaylist: matched.isPlaylist,
    detectedAtMs: nowMs,
  };
}

/** Formats per-tab extension action badge count (`""` when 0, `"1"`..`"9"`, or `"9+"`). */
export function formatMediaBadgeText(count: number): string {
  if (count <= 0) return "";
  return count > 9 ? "9+" : String(count);
}
