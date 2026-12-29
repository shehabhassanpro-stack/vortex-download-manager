/**
 * Media target selection and strict `TH-19` / `TH-33` request sanitization for the
 * MV3 background message router (`P2-T09` / `P2-T10`).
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
import { ReversedLabelRadixTrie } from "./capture-engine";
import {
  canonicalizePageUrl,
  detectPageMedia,
  isNoiseMediaSegment,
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

export interface TabSenderContext {
  readonly tabId: number;
  readonly pageUrl: string;
  readonly tabTitle?: string;
}

export interface TabSenderLike {
  readonly url?: string | undefined;
  readonly tab?:
    | {
        readonly id?: number | undefined;
        readonly url?: string | undefined;
        readonly title?: string | undefined;
      }
    | undefined;
}

export interface MediaMessageFields {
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

/**
 * Selects the highest-priority inspectable media target for a tab:
 * 1. Current YouTube watch/Shorts/`youtu.be`/playlist URL
 * 2. Highest-priority detected HLS (`.m3u8`) > DASH (`.mpd`) > largest direct stream in `catalog`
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
  if (!isAllowedTransferUrl(pageUrl)) {
    return null;
  }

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

  if (items.length > 0) {
    const sorted = [...items].sort((a, b) => {
      const prioDiff = mediaKindPriority(b.kind) - mediaKindPriority(a.kind);
      if (prioDiff !== 0) {
        return prioDiff;
      }
      if (a.kind === "hls" || a.kind === "dash") {
        const masterDiff =
          Number(isLikelyMasterManifestUrl(b.mediaUrl)) -
          Number(isLikelyMasterManifestUrl(a.mediaUrl));
        if (masterDiff !== 0) {
          return masterDiff;
        }
        // `C4-051`: Prefer newest manifest over stale pre-roll ad streams
        return b.detectedAtMs - a.detectedAtMs;
      }
      const sizeDiff = (b.sizeBytes ?? 0) - (a.sizeBytes ?? 0);
      if (sizeDiff !== 0) {
        return sizeDiff;
      }
      return b.detectedAtMs - a.detectedAtMs;
    });

    const best = sorted[0];
    if (best !== undefined && isAllowedTransferUrl(best.mediaUrl)) {
      return {
        pageUrl,
        mediaUrl: best.mediaUrl,
        isPlaylist: best.isPlaylist,
        mediaKind: best.kind,
        title: pageTitle ?? best.title,
      };
    }
  }

  if (typeof fallbackVideoSrc === "string" && isAllowedTransferUrl(fallbackVideoSrc)) {
    try {
      const parsed = new URL(fallbackVideoSrc);
      if (!isNoiseMediaSegment(parsed, "")) {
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
      }
    } catch {
      // Fall through to page URL
    }
  }

  return {
    pageUrl,
    mediaUrl: pageUrl,
    isPlaylist: false,
    ...(pageTitle !== undefined ? { title: pageTitle } : {}),
  };
}

export function extractContentScriptTabContext(sender: TabSenderLike): TabSenderContext | null {
  const tabId = sender.tab?.id;
  if (tabId === undefined || tabId < 0) {
    return null;
  }
  const rawUrl =
    typeof sender.tab?.url === "string" && isAllowedTransferUrl(sender.tab.url)
      ? sender.tab.url
      : typeof sender.url === "string" && isAllowedTransferUrl(sender.url)
        ? sender.url
        : "";
  if (rawUrl.length === 0) {
    return null;
  }
  return {
    tabId,
    pageUrl: rawUrl,
    ...(typeof sender.tab?.title === "string" && sender.tab.title.length > 0
      ? { tabTitle: sender.tab.title }
      : {}),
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
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return null;
    }
    const host = parsed.hostname.trim().toLowerCase();
    return host.length > 0 ? host : null;
  } catch {
    return null;
  }
}

export function isTabEligibleForRules(rules: CaptureRules, pageUrl: string): boolean {
  if (!rules.enabled) {
    return false;
  }
  const host = extractLowerHostname(pageUrl);
  if (host === null) {
    return false;
  }
  return !new ReversedLabelRadixTrie(rules.excludedHosts).isExcluded(host);
}

export function sanitizeFormatId(raw: unknown): string | null {
  if (typeof raw !== "string") {
    return null;
  }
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
  if (!Array.isArray(raw)) {
    return [];
  }
  const clean: string[] = [];
  const seenLower = new Set<string>();
  for (const item of raw) {
    if (typeof item === "string" && SAFE_SUBTITLE_LANG_RE.test(item)) {
      const lower = item.toLowerCase();
      if (!seenLower.has(lower)) {
        seenLower.add(lower);
        clean.push(item);
      }
      if (clean.length >= MAX_SUBTITLE_LANGS) {
        break;
      }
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
  if (!isAllowedTransferUrl(mediaUrl)) {
    return null;
  }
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
