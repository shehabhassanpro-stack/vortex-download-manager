/**
 * Zero-Dependency Aho-Corasick Multi-Pattern Matcher & Single-Pass Batch Link Scanner (`P2-T11` / `C4-047`).
 *
 * Implements:
 * - Compact bounded typed-array Aho-Corasick DFA (`<= 256` patterns / `<= 4,096` states).
 * - Single-pass matching of `http://` / `https://` prefixes AND `CaptureRules.extensions`.
 * - Strict `TH-03` `http:`/`https:` scheme allowlist (blocking `file:`, `javascript:`, `data:`,
 *   `blob:`, `mailto:`, and UNC `\\` paths while preserving RFC 3986 protocol-relative `//` links),
 *   UTF-8-safe `<= 512`-byte filename truncation with NUL/CTL stripping, `ReversedLabelRadixTrie`
 *   host exclusion, deduplication before `MAX_BATCH_LINKS = 500` capping (`TH-14`).
 */

import {
  MAX_SUGGESTED_NAME_BYTES,
  MAX_URL_BYTES,
  isAllowedTransferUrl,
  truncateUtf8Safe,
  utf8ByteLength,
} from "@vortex/protocol";
import {
  AhoCorasickMatcher,
  MAX_AHO_PATTERNS,
  MAX_AHO_STATES,
  type AhoCorasickMatch,
} from "./aho-corasick";
import { DEFAULT_CAPTURE_RULES, ReversedLabelRadixTrie } from "./capture-engine";

export { AhoCorasickMatcher, MAX_AHO_PATTERNS, MAX_AHO_STATES, type AhoCorasickMatch };

export const MAX_BATCH_LINKS = 500;
export const MAX_BATCH_ENVELOPE_BYTES = 900 * 1024; // 900 KiB (< 1 MiB Native Messaging ceiling)
export const MAX_PLAIN_TEXT_SCAN_CHARS = 512 * 1024;

export type BatchScanScope = "page" | "selection";

export interface ScannedBatchLink {
  readonly url: string;
  readonly suggestedName: string;
}

interface BatchNodeLike {
  readonly nodeType: number;
  readonly parentElement: BatchElementLike | null;
}

interface BatchElementLike extends BatchNodeLike {
  readonly tagName: string;
  getAttribute(qualifiedName: string): string | null;
  closest?(selector: string): BatchElementLike | null;
  querySelectorAll(selectors: string): ArrayLike<BatchElementLike>;
}

interface BatchRangeLike {
  readonly commonAncestorContainer: BatchNodeLike;
  intersectsNode?(node: BatchNodeLike): boolean;
}

interface BatchSelectionLike {
  readonly rangeCount: number;
  getRangeAt(index: number): BatchRangeLike;
  containsNode?(node: BatchNodeLike, allowPartialContainment?: boolean): boolean;
  toString(): string;
}

interface BatchWindowLike {
  getSelection(): BatchSelectionLike | null;
}

interface BatchDocumentLike {
  readonly baseURI: string;
  readonly location?: { readonly href: string } | null;
  readonly defaultView?: BatchWindowLike | null;
  querySelectorAll(selectors: string): ArrayLike<BatchElementLike>;
}

export interface ScanLinksOptions {
  readonly excludedHosts?: readonly string[];
  readonly maxLinks?: number;
  readonly win?: BatchWindowLike | null;
}

const HTTP_PREFIX_PAT_ID = 0;
const HTTPS_PREFIX_PAT_ID = 1;
const LINK_SELECTOR = "a[href], area[href], video[src], audio[src], source[src]";

export function sanitizeBatchFilename(raw: string): string {
  let clean = "";
  for (let i = 0; i < raw.length; i += 1) {
    const code = raw.charCodeAt(i);
    if (code >= 0x20 && code !== 0x7f) {
      clean += raw[i] ?? "";
    }
  }
  return truncateUtf8Safe(clean.trim(), MAX_SUGGESTED_NAME_BYTES);
}

/**
 * Compiles one unified Aho-Corasick automaton containing `http://` (id `0`), `https://` (id `1`),
 * and all normalized dot-prefixed downloadable extensions (ids `2..n`) from `CaptureRules`.
 */
export function createBatchLinkMatcher(extensions: readonly string[]): AhoCorasickMatcher {
  const patterns: string[] = ["http://", "https://"];
  for (const rawExt of extensions) {
    const cleaned = rawExt.trim().toLowerCase().replace(/^\.+/, "");
    if (cleaned.length > 0 && cleaned.length <= 16) {
      patterns.push(`.${cleaned}`);
    }
  }
  return new AhoCorasickMatcher(patterns);
}

function matchesSuffixExtension(
  matcher: AhoCorasickMatcher,
  text: string,
  minDotPos: number,
): boolean {
  if (matcher.patternCount <= 2 || text.length === 0) {
    return false;
  }
  let matched = false;
  matcher.scan(text, (patId, start, end) => {
    if (patId >= 2 && end === text.length && start >= minDotPos) {
      matched = true;
      return false;
    }
  });
  return matched;
}

function matchesPathnameExtension(matcher: AhoCorasickMatcher, pathname: string): boolean {
  const lastSlash = pathname.lastIndexOf("/");
  // Require at least 1 filename character before `.ext` (rejects bare `/.zip` dotfiles)
  return matchesSuffixExtension(matcher, pathname, lastSlash + 2);
}

function isWordBoundaryBeforeUrl(text: string, idx: number): boolean {
  if (idx <= 0) {
    return true;
  }
  const c = text.charCodeAt(idx - 1);
  const isAlphaNum =
    (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95 || c === 45;
  return !isAlphaNum;
}

function isUrlStopChar(code: number): boolean {
  return (
    code <= 32 ||
    code === 34 || // "
    code === 39 || // '
    code === 60 || // <
    code === 62 || // >
    code === 91 || // [
    code === 93 || // ]
    code === 96 || // `
    code === 123 || // {
    code === 125 // }
  );
}

function isTrailingPunctuation(code: number): boolean {
  return (
    code === 44 || // ,
    code === 46 || // .
    code === 58 || // :
    code === 59 || // ;
    code === 33 || // !
    code === 63 // ?
  );
}

/**
 * Extracts unique plain-text `http(s)://...` downloadable URLs in ONE linear Aho-Corasick pass (`O(n + matches)`).
 */
export function extractPlainTextDownloadUrls(
  text: string,
  matcher: AhoCorasickMatcher,
  maxUrls: number = MAX_BATCH_LINKS,
): readonly string[] {
  if (text.length === 0 || matcher.patternCount <= 2 || maxUrls <= 0) {
    return [];
  }
  const boundedText =
    text.length > MAX_PLAIN_TEXT_SCAN_CHARS ? text.slice(0, MAX_PLAIN_TEXT_SCAN_CHARS) : text;

  const seen = new Set<string>();
  const found: string[] = [];
  let activeUrlStart = -1;
  let activeUrlEnd = -1;
  let activePathStart = -1;
  let activePathEnd = -1;
  let activeMatched = false;

  matcher.scan(boundedText, (patId, start, end) => {
    if (patId === HTTP_PREFIX_PAT_ID || patId === HTTPS_PREFIX_PAT_ID) {
      if (start < activeUrlEnd || !isWordBoundaryBeforeUrl(boundedText, start)) {
        return;
      }
      let cursor = end;
      let openParens = 0;
      let closeParens = 0;
      while (cursor < boundedText.length) {
        const ch = boundedText.charCodeAt(cursor);
        if (isUrlStopChar(ch)) {
          break;
        }
        if (ch === 40) {
          openParens += 1;
        } else if (ch === 41) {
          if (closeParens >= openParens) {
            break;
          }
          closeParens += 1;
        }
        cursor += 1;
      }
      while (cursor > end && isTrailingPunctuation(boundedText.charCodeAt(cursor - 1))) {
        cursor -= 1;
      }
      const candidateSlice = boundedText.slice(start, cursor);
      if (cursor <= end || utf8ByteLength(candidateSlice) > MAX_URL_BYTES) {
        return;
      }

      let pathStart = -1;
      let pathEnd = cursor;
      for (let k = end; k < cursor; k += 1) {
        const ch = boundedText.charCodeAt(k);
        if (pathStart === -1 && ch === 47) {
          pathStart = k;
        } else if (ch === 63 || ch === 35) {
          pathEnd = k;
          break;
        }
      }

      activeUrlStart = start;
      activeUrlEnd = cursor;
      activePathStart = pathStart;
      activePathEnd = pathEnd;
      activeMatched = false;
      return;
    }

    if (
      activeUrlStart !== -1 &&
      !activeMatched &&
      activePathStart !== -1 &&
      start > activePathStart &&
      end === activePathEnd &&
      boundedText.charCodeAt(start - 1) !== 47
    ) {
      activeMatched = true;
      const url = boundedText.slice(activeUrlStart, activeUrlEnd);
      if (!seen.has(url)) {
        seen.add(url);
        found.push(url);
        if (found.length >= maxUrls) {
          return false;
        }
      }
    }
  });

  return found;
}

/**
 * Checks whether a raw attribute URL declares a forbidden scheme or UNC `\\` prefix BEFORE
 * `new URL()` resolution (`TH-03`), while permitting RFC 3986 protocol-relative `//host/path`
 * URLs resolved safely against an `http:`/`https:` `baseUri` (`C4-047`).
 */
function hasForbiddenRawPrefix(raw: string): boolean {
  if (raw.startsWith("\\\\")) {
    return true;
  }
  if (raw.startsWith("//")) {
    // Allow protocol-relative `//host/path` (reject triple-slash `///` or `//\`)
    return raw.length < 3 || raw[2] === "/" || raw[2] === "\\";
  }
  for (let i = 0; i < raw.length; i += 1) {
    const c = raw.charCodeAt(i);
    if (c === 47 || c === 63 || c === 35) {
      return false; // Relative path (`/`, `?`, `#`) before any `:`
    }
    if (c === 58) {
      const scheme = raw.slice(0, i).toLowerCase();
      return scheme !== "http" && scheme !== "https";
    }
  }
  return false;
}

export function deriveFilenameFromUrl(urlStr: string): string {
  try {
    const parsed = new URL(urlStr);
    const segments = parsed.pathname.split("/").filter((s) => s.length > 0);
    const last = segments[segments.length - 1] ?? "";
    if (last.length === 0) {
      return "";
    }
    try {
      return sanitizeBatchFilename(decodeURIComponent(last));
    } catch {
      return sanitizeBatchFilename(last);
    }
  } catch {
    return "";
  }
}

function rangeIntersectsElement(
  range: BatchRangeLike,
  selection: BatchSelectionLike,
  el: BatchElementLike,
): boolean {
  if (typeof range.intersectsNode === "function") {
    try {
      return range.intersectsNode(el);
    } catch {
      return false;
    }
  }
  if (typeof selection.containsNode === "function") {
    try {
      return selection.containsNode(el, true);
    } catch {
      return false;
    }
  }
  return false;
}

/**
 * Extracts downloadable `http(s):` links from the whole document (`"page"`) or current selection
 * (`"selection"`), resolving relative and protocol-relative `//` URLs against `doc.baseURI`,
 * deduplicating & filtering excluded hosts BEFORE enforcing `MAX_BATCH_LINKS = 500` (`TH-14` / `C4-047`).
 */
export function scanLinksInScope(
  doc: BatchDocumentLike,
  scope: BatchScanScope,
  allowedExtensions?: readonly string[],
  options?: ScanLinksOptions,
): readonly ScannedBatchLink[] {
  const extensions = allowedExtensions ?? DEFAULT_CAPTURE_RULES.extensions;
  const matcher = createBatchLinkMatcher(extensions);
  if (matcher.patternCount <= 2) {
    return [];
  }

  const limit = Math.max(0, Math.min(options?.maxLinks ?? MAX_BATCH_LINKS, MAX_BATCH_LINKS));
  if (limit === 0) {
    return [];
  }

  const excludedTrie = new ReversedLabelRadixTrie(options?.excludedHosts ?? []);
  const baseUri = doc.baseURI || doc.location?.href || "";
  const seen = new Set<string>();
  const results: ScannedBatchLink[] = [];

  const tryAccept = (rawUrl: string, explicitDownloadName = ""): void => {
    if (results.length >= limit) {
      return;
    }
    const trimmed = rawUrl.trim();
    if (
      trimmed.length === 0 ||
      utf8ByteLength(trimmed) > MAX_URL_BYTES ||
      hasForbiddenRawPrefix(trimmed)
    ) {
      return;
    }
    if (trimmed.startsWith("//") && !isAllowedTransferUrl(baseUri)) {
      return;
    }

    let parsed: URL;
    try {
      parsed = baseUri.length > 0 ? new URL(trimmed, baseUri) : new URL(trimmed);
    } catch {
      return;
    }

    if (
      (parsed.protocol !== "http:" && parsed.protocol !== "https:") ||
      utf8ByteLength(parsed.href) > MAX_URL_BYTES ||
      !isAllowedTransferUrl(parsed.href) ||
      excludedTrie.isExcluded(parsed.hostname)
    ) {
      return;
    }

    const dlName = sanitizeBatchFilename(explicitDownloadName);
    const matched =
      matchesPathnameExtension(matcher, parsed.pathname) ||
      (dlName.length > 0 && matchesSuffixExtension(matcher, dlName, 1));
    if (!matched || seen.has(parsed.href)) {
      return;
    }

    seen.add(parsed.href);
    results.push({
      url: parsed.href,
      suggestedName: dlName.length > 0 ? dlName : deriveFilenameFromUrl(parsed.href),
    });
  };

  const visitElement = (el: BatchElementLike): void => {
    const tag = el.tagName.toLowerCase();
    if (tag === "a" || tag === "area") {
      const href = el.getAttribute("href");
      if (href !== null) {
        tryAccept(href, el.getAttribute("download") ?? "");
      }
    } else if (tag === "video" || tag === "audio" || tag === "source") {
      const src = el.getAttribute("src");
      if (src !== null) {
        tryAccept(src);
      }
    }
  };

  if (scope === "page") {
    const elements = doc.querySelectorAll(LINK_SELECTOR);
    for (let i = 0; i < elements.length; i += 1) {
      const el = elements[i];
      if (el !== undefined) {
        visitElement(el);
      }
      if (results.length >= limit) {
        break;
      }
    }
    return results;
  }

  const globalWin = globalThis as unknown as Partial<BatchWindowLike>;
  const fallbackWin =
    typeof globalWin.getSelection === "function" ? (globalWin as BatchWindowLike) : null;
  const winRef = options?.win ?? doc.defaultView ?? fallbackWin;
  const selection = winRef?.getSelection?.() ?? null;
  if (selection === null || selection === undefined) {
    return results;
  }

  const rangeCount = selection.rangeCount ?? 0;
  for (let i = 0; i < rangeCount && results.length < limit; i += 1) {
    const range = selection.getRangeAt(i);
    const ancestor = range.commonAncestorContainer;
    const rootEl: BatchElementLike | null =
      ancestor.nodeType === 1 ? (ancestor as BatchElementLike) : ancestor.parentElement;
    if (rootEl === null) {
      continue;
    }
    const closestLink = typeof rootEl.closest === "function" ? rootEl.closest(LINK_SELECTOR) : null;
    if (closestLink !== null) {
      visitElement(closestLink);
    }
    if (results.length >= limit) {
      break;
    }
    const candidates = rootEl.querySelectorAll(LINK_SELECTOR);
    for (let j = 0; j < candidates.length; j += 1) {
      const el = candidates[j];
      if (el !== undefined && rangeIntersectsElement(range, selection, el)) {
        visitElement(el);
        if (results.length >= limit) {
          break;
        }
      }
    }
  }

  if (results.length < limit) {
    const selectedText = selection.toString();
    if (selectedText.length > 0) {
      const plainUrls = extractPlainTextDownloadUrls(selectedText, matcher, limit * 2);
      for (const plainUrl of plainUrls) {
        tryAccept(plainUrl);
        if (results.length >= limit) {
          break;
        }
      }
    }
  }

  return results;
}
