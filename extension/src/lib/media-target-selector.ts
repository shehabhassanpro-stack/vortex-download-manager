/**
 * Media target selection and strict `TH-19` / `TH-33` request sanitization for the
 * MV3 background message router (`P2-T09` / `P2-T10` / `C4-056` / `C4-057`).
 */

import {
  MAX_MEDIA_FORMAT_ID_BYTES,
  MAX_SUBTITLE_LANGS,
  hasAsciiControlChar,
  isAllowedTransferUrl,
  utf8ByteLength,
  type CaptureRules,
  type MediaKind,
} from "@vortex/protocol";
import { isUrlEligibleForCaptureRules } from "./format-utils";
import {
  canonicalizePageUrl,
  detectPageMedia,
  isNoiseMediaSegment,
  type DetectedMediaItem,
  type TabMediaCatalog,
} from "./media-detector";

const SAFE_SUBTITLE_LANG_RE = /^[A-Za-z0-9_-]{2,32}$/;
const WHITESPACE_RE = /\s/;

export interface ResolvedMediaTarget {
  readonly pageUrl: string;
  readonly mediaUrl: string;
  readonly isPlaylist: boolean;
  readonly mediaKind?: MediaKind;
  readonly title?: string;
}

interface MediaMessageFields {
  readonly tabId?: number;
  readonly itemId?: string;
  readonly mediaUrl?: string;
  readonly pageUrl?: string;
  readonly mediaKind?: MediaKind;
  readonly title?: string;
  readonly isPlaylist?: boolean;
}

function mediaKindPriority(kind: MediaKind): number {
  switch (kind) {
    case "youtube":
      return 5;
    case "playlist":
      return 4;
    case "hls":
      return 3;
    case "dash":
      return 2;
    case "direct":
      return 1;
  }
}

function isLikelyMasterManifestUrl(rawUrl: string): boolean {
  return /(?:^|[/._-])(?:master|manifest|index|playlist)(?:\.|$)/i.test(rawUrl);
}

function compareCatalogMediaItems(a: DetectedMediaItem, b: DetectedMediaItem): number {
  const prioDiff = mediaKindPriority(b.kind) - mediaKindPriority(a.kind);
  if (prioDiff !== 0) return prioDiff;
  if (a.kind === "hls" || a.kind === "dash") {
    const masterDiff =
      Number(isLikelyMasterManifestUrl(b.mediaUrl)) - Number(isLikelyMasterManifestUrl(a.mediaUrl));
    if (masterDiff !== 0) return masterDiff;
    return b.detectedAtMs - a.detectedAtMs;
  }
  const sizeDiff = (b.sizeBytes ?? 0) - (a.sizeBytes ?? 0);
  return sizeDiff !== 0 ? sizeDiff : b.detectedAtMs - a.detectedAtMs;
}

function buildDirectVideoTarget(
  pageUrl: string,
  pageTitle: string | undefined,
  fallbackVideoSrc: string,
): ResolvedMediaTarget | null {
  try {
    const parsed = new URL(fallbackVideoSrc);
    if (isNoiseMediaSegment(parsed, "")) return null;
    const lowerPath = parsed.pathname.toLowerCase();
    const mediaKind: MediaKind = lowerPath.endsWith(".m3u8")
      ? "hls"
      : lowerPath.endsWith(".mpd")
        ? "dash"
        : "direct";
    return {
      pageUrl,
      mediaUrl: fallbackVideoSrc,
      isPlaylist: false,
      mediaKind,
      ...(pageTitle !== undefined ? { title: pageTitle } : {}),
    };
  } catch {
    return null;
  }
}

/**
 * Selects the highest-priority inspectable media target for a tab:
 * 1. Current YouTube watch/Shorts/Live/`youtu.be`/playlist URL
 * 2. Highest-priority detected HLS > DASH > largest direct stream in `catalog`
 * 3. Direct non-noise `http(s)` `<video src>` if present
 * 4. Valid `http(s)` page URL (for Vimeo/X/etc. yt-dlp inspection)
 */
export function selectBestTabMediaTarget(
  tabId: number,
  pageUrl: string,
  pageTitle: string | undefined,
  catalog: TabMediaCatalog,
  fallbackVideoSrc?: string,
): ResolvedMediaTarget | null {
  if (!isAllowedTransferUrl(pageUrl)) return null;

  const pageDetected = detectPageMedia(tabId, pageUrl, pageTitle);
  if (pageDetected !== null) {
    return {
      pageUrl,
      mediaUrl: pageDetected.mediaUrl,
      isPlaylist: pageDetected.isPlaylist,
      mediaKind: pageDetected.kind,
      title: pageDetected.title,
    };
  }

  const canonicalPage = canonicalizePageUrl(pageUrl);
  const items = catalog.getTabItems(tabId).filter((it) => {
    const itPage = canonicalizePageUrl(it.pageUrl);
    return itPage.length === 0 || itPage === canonicalPage;
  });

  if (typeof fallbackVideoSrc === "string" && isAllowedTransferUrl(fallbackVideoSrc)) {
    const exactMatch = items.find((it) => it.mediaUrl === fallbackVideoSrc);
    if (exactMatch !== undefined) {
      return {
        pageUrl,
        mediaUrl: exactMatch.mediaUrl,
        isPlaylist: exactMatch.isPlaylist,
        mediaKind: exactMatch.kind,
        title: pageTitle ?? exactMatch.title,
      };
    }
  }

  const best = [...items].sort(compareCatalogMediaItems)[0];
  if (best !== undefined && isAllowedTransferUrl(best.mediaUrl)) {
    return {
      pageUrl,
      mediaUrl: best.mediaUrl,
      isPlaylist: best.isPlaylist,
      mediaKind: best.kind,
      title: pageTitle ?? best.title,
    };
  }

  if (typeof fallbackVideoSrc === "string" && isAllowedTransferUrl(fallbackVideoSrc)) {
    const direct = buildDirectVideoTarget(pageUrl, pageTitle, fallbackVideoSrc);
    if (direct !== null) return direct;
  }

  return {
    pageUrl,
    mediaUrl: pageUrl,
    isPlaylist: false,
    ...(pageTitle !== undefined ? { title: pageTitle } : {}),
  };
}

export function resolveSameOriginPageUrl(tabUrl: string, reportedPageUrl?: string): string {
  if (typeof reportedPageUrl !== "string" || !isAllowedTransferUrl(reportedPageUrl)) {
    return tabUrl;
  }
  try {
    return new URL(tabUrl).origin === new URL(reportedPageUrl).origin ? reportedPageUrl : tabUrl;
  } catch {
    return tabUrl;
  }
}

export function extractLowerHostname(rawUrl: string): string | null {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null;
    const host = parsed.hostname.trim().toLowerCase();
    return host.length > 0 ? host : null;
  } catch {
    return null;
  }
}

export function isTabEligibleForRules(rules: CaptureRules, pageUrl: string): boolean {
  return isUrlEligibleForCaptureRules(rules, pageUrl);
}

export function sanitizeFormatId(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (
    trimmed.length === 0 ||
    trimmed.startsWith("-") ||
    WHITESPACE_RE.test(trimmed) ||
    hasAsciiControlChar(trimmed) ||
    utf8ByteLength(trimmed) > MAX_MEDIA_FORMAT_ID_BYTES
  ) {
    return null;
  }
  return trimmed;
}

export function sanitizeSubtitleLangs(raw: unknown): readonly string[] {
  if (!Array.isArray(raw)) return [];
  const clean: string[] = [];
  const seenLower = new Set<string>();
  for (const item of raw) {
    if (typeof item === "string" && SAFE_SUBTITLE_LANG_RE.test(item)) {
      const lower = item.toLowerCase();
      if (!seenLower.has(lower)) {
        seenLower.add(lower);
        clean.push(item);
      }
      if (clean.length >= MAX_SUBTITLE_LANGS) break;
    }
  }
  return clean;
}

export function resolveTargetMediaItem(
  catalog: TabMediaCatalog,
  msg: MediaMessageFields,
): ResolvedMediaTarget | null {
  if (typeof msg.tabId === "number" && msg.tabId >= 0 && typeof msg.itemId === "string") {
    const found = catalog.findItem(msg.tabId, msg.itemId);
    if (found !== undefined) {
      return {
        pageUrl: found.pageUrl,
        mediaUrl: found.mediaUrl,
        isPlaylist: found.isPlaylist,
        mediaKind: found.kind,
        title: typeof msg.title === "string" && msg.title.length > 0 ? msg.title : found.title,
      };
    }
  }
  const mediaUrl = typeof msg.mediaUrl === "string" ? msg.mediaUrl.trim() : "";
  if (!isAllowedTransferUrl(mediaUrl)) return null;
  const pageUrl =
    typeof msg.pageUrl === "string" && isAllowedTransferUrl(msg.pageUrl) ? msg.pageUrl : mediaUrl;
  return {
    pageUrl,
    mediaUrl,
    isPlaylist: msg.isPlaylist === true,
    ...(msg.mediaKind !== undefined ? { mediaKind: msg.mediaKind } : {}),
    ...(typeof msg.title === "string" && msg.title.length > 0 ? { title: msg.title } : {}),
  };
}
