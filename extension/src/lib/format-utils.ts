/**
 * Unified Formatting, MIME & Cached Rule-Eligibility Utilities (`C4-049` / `C4-056`).
 *
 * Single source of truth shared across Popup, Floating Video Pill, Background Router,
 * Capture Engine, Firefox Capture, Media Detector, and Link-Refresh Registry:
 * - Re-exports canonical `normalizeMime` (eliminating `4` duplicate implementations).
 * - Unifies `formatOptionSize`, `formatVideoDuration`, `mediaKindLabel`, and `formatFriendlyError`.
 * - Caches compiled `ReversedLabelRadixTrie` per `rules.excludedHosts` array reference via `WeakMap`
 *   so repeated Popup / Pill / Router eligibility checks never re-build the radix trie.
 */

import { isAllowedTransferUrl, type CaptureRules, type MediaKind } from "@vortex/protocol";
import { ReversedLabelRadixTrie } from "./capture-engine";
import { formatErrorWithMessages, type ExtensionMessages } from "./i18n";
import { normalizeMime } from "./runtime-guards";

export { normalizeMime };

const compiledTrieCache = new WeakMap<readonly string[], ReversedLabelRadixTrie>();

/** Returns a cached `ReversedLabelRadixTrie` for `excludedHosts`, compiling once per array ref. */
export function getCachedExcludedHostTrie(
  excludedHosts: readonly string[],
): ReversedLabelRadixTrie {
  let trie = compiledTrieCache.get(excludedHosts);
  if (trie === undefined) {
    trie = new ReversedLabelRadixTrie(excludedHosts);
    compiledTrieCache.set(excludedHosts, trie);
  }
  return trie;
}

/** Checks whether `host` is excluded by `rules.excludedHosts` using the cached radix trie. */
export function isHostExcludedByRules(host: string, rules: CaptureRules): boolean {
  return getCachedExcludedHostTrie(rules.excludedHosts).isExcluded(host);
}

/**
 * Unified page/tab eligibility check shared by Video Pill (`isPageEligibleForPill`) and
 * Background Media Target Selector (`isTabEligibleForRules`).
 */
export function isUrlEligibleForCaptureRules(rules: CaptureRules, rawUrl: string): boolean {
  if (!rules.enabled || !isAllowedTransferUrl(rawUrl)) {
    return false;
  }
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return false;
    }
    const host = parsed.hostname.trim().toLowerCase();
    return host.length > 0 && !isHostExcludedByRules(host, rules);
  } catch {
    return false;
  }
}

/** Formats byte sizes using honest IEC binary units (`KiB` / `MiB` / `GiB`) without 1024 rollover (`C4-053`). */
export function formatOptionSize(bytes?: number): string {
  if (bytes === undefined || !Number.isFinite(bytes) || bytes <= 0) {
    return "";
  }
  const kib = bytes / 1024;
  if (kib < 1024) {
    const rounded = Math.max(1, Math.round(kib));
    return rounded >= 1024 ? "~1 MiB" : `~${rounded} KiB`;
  }
  const mib = kib / 1024;
  if (mib < 1024) {
    const rounded = Math.max(1, Math.round(mib));
    return rounded >= 1024 ? "~1.0 GiB" : `~${rounded} MiB`;
  }
  return `~${(mib / 1024).toFixed(1)} GiB`;
}

/** Formats media duration in seconds (`< 1s`, `m:ss`, or `h:mm:ss`). */
export function formatVideoDuration(secs?: number): string {
  if (secs === undefined || !Number.isFinite(secs) || secs <= 0) {
    return "";
  }
  if (secs < 1) {
    return "< 1s";
  }
  const h = Math.floor(secs / 3600);
  const m = Math.floor((secs % 3600) / 60);
  const s = Math.floor(secs % 60);
  const pad = (n: number): string => String(n).padStart(2, "0");
  return h > 0 ? `${h}:${pad(m)}:${pad(s)}` : `${m}:${pad(s)}`;
}

/** Resolves localized display label for a `MediaKind` across Popup and Video Pill. */
export function mediaKindLabel(kind: MediaKind, msg: ExtensionMessages): string {
  switch (kind) {
    case "hls":
      return msg.mediaKindHls;
    case "dash":
      return msg.mediaKindDash;
    case "youtube":
      return msg.mediaKindYoutube;
    case "playlist":
      return msg.mediaKindPlaylist;
    case "direct":
      return msg.mediaKindDirect;
  }
}

/** Formats raw bridge/RPC errors into calm localized user text (shared by Popup, Options & Pill). */
export function formatFriendlyError(rawError: string | undefined, msg: ExtensionMessages): string {
  return formatErrorWithMessages(rawError, msg);
}
