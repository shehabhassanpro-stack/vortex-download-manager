/**
 * Capture Decision Engine (`P1-T27` / `C4-045` / `Vortex-Architecture-Design.md` §14.4).
 *
 * Implements:
 * - `ReversedLabelRadixTrie` for exact, wildcard (`*.internal.corp`), and IPv6 (`[::1]`) host
 *   exclusions in `O(labels)` time across the full redirect chain (`url`, `finalUrl`, `referrer`).
 * - `Set<string>` lookup for dot-normalized file extensions and MIME types.
 * - `1 MiB` minimum size threshold (including known `0`-byte files while preserving `-1` unknown).
 * - Tab-scoped `Alt` key bypass (`8,000ms` window).
 * - Strict exclusion of `blob:`, `data:`, non-`GET` methods, and Incognito windows (unless opted in).
 */

import type { CaptureRules } from "@vortex/protocol";

interface TrieNode {
  exactExcluded: boolean;
  wildcardExcluded: boolean;
  readonly children: Map<string, TrieNode>;
}

function createNode(): TrieNode {
  return {
    exactExcluded: false,
    wildcardExcluded: false,
    children: new Map<string, TrieNode>(),
  };
}

function extractRawHost(input: string): string {
  const trimmed = input.trim().toLowerCase();
  if (trimmed.length === 0) {
    return "";
  }
  if (trimmed.includes("://")) {
    try {
      return new URL(trimmed).hostname.toLowerCase();
    } catch {
      return "";
    }
  }
  return trimmed;
}

function normalizeHostLabels(rawHost: string): readonly string[] {
  const extracted = extractRawHost(rawHost).replace(/\.+$/, "");
  if (extracted.length === 0) {
    return [];
  }

  // Handle bracketed IPv6 (`[::1]` or `[::1]:8080`) cleanly
  if (extracted.startsWith("[")) {
    const closeIdx = extracted.indexOf("]");
    if (closeIdx <= 1) {
      return [];
    }
    const ipv6Literal = extracted.slice(0, closeIdx + 1);
    return [ipv6Literal];
  }

  // Handle unbracketed IPv6 (`::1`, `fe80::1`) containing >= 2 colons
  const firstColon = extracted.indexOf(":");
  if (firstColon !== -1 && extracted.indexOf(":", firstColon + 1) !== -1) {
    return [`[${extracted}]`];
  }

  const withoutPort = firstColon !== -1 ? extracted.slice(0, firstColon) : extracted;
  return withoutPort
    .replace(/\.+$/, "")
    .split(".")
    .filter((label) => label.length > 0)
    .reverse();
}

/**
 * Reversed-Label Radix/Label Trie matching exact hosts (`localhost`, `127.0.0.1`, `[::1]`, `internal.corp`)
 * and wildcard domain suffixes (`*.internal.corp`) without regex backtracking (`TH-14`).
 */
export class ReversedLabelRadixTrie {
  private readonly root: TrieNode = createNode();

  public constructor(patterns: readonly string[] = []) {
    for (const pattern of patterns) {
      this.insert(pattern);
    }
  }

  public insert(rawPattern: string): void {
    const cleaned = rawPattern.trim().toLowerCase();
    if (cleaned.length === 0) {
      return;
    }

    const isWildcard = cleaned.startsWith("*.");
    const hostPart = isWildcard ? cleaned.slice(2) : cleaned;
    const reversedLabels = normalizeHostLabels(hostPart);
    if (reversedLabels.length === 0) {
      return;
    }

    let cursor = this.root;
    for (const label of reversedLabels) {
      let next = cursor.children.get(label);
      if (next === undefined) {
        next = createNode();
        cursor.children.set(label, next);
      }
      cursor = next;
    }

    if (isWildcard) {
      cursor.wildcardExcluded = true;
      cursor.exactExcluded = true;
    } else {
      cursor.exactExcluded = true;
    }
  }

  public isExcluded(hostname: string): boolean {
    const reversedLabels = normalizeHostLabels(hostname);
    if (reversedLabels.length === 0) {
      return false;
    }

    let cursor: TrieNode | undefined = this.root;
    for (let i = 0; i < reversedLabels.length; i += 1) {
      const label = reversedLabels[i];
      if (label === undefined) {
        break;
      }
      cursor = cursor.children.get(label);
      if (cursor === undefined) {
        return false;
      }
      if (cursor.wildcardExcluded) {
        return true;
      }
      if (i === reversedLabels.length - 1 && cursor.exactExcluded) {
        return true;
      }
    }
    return false;
  }
}

export interface DownloadCandidateInput {
  readonly url: string;
  readonly finalUrl?: string;
  readonly referrer?: string;
  readonly filename?: string;
  readonly mime?: string;
  readonly totalBytes: number;
  readonly incognito: boolean;
  readonly method?: string;
  readonly altKeyBypassActive: boolean;
}

export interface CaptureDecision {
  readonly shouldCapture: boolean;
  readonly reason:
    | "matched"
    | "disabled"
    | "alt_bypass"
    | "incognito_blocked"
    | "forbidden_scheme"
    | "post_method"
    | "unsupported_method"
    | "excluded_host"
    | "below_min_size"
    | "unmatched_type";
}

export const DEFAULT_CAPTURE_RULES: CaptureRules = {
  enabled: true,
  minFileSizeBytes: 1_048_576,
  extensions: [
    "zip",
    "rar",
    "7z",
    "iso",
    "img",
    "tar",
    "gz",
    "xz",
    "zst",
    "exe",
    "msi",
    "msix",
    "apk",
    "dmg",
    "pkg",
    "deb",
    "rpm",
    "mp4",
    "mkv",
    "webm",
    "avi",
    "mov",
    "mp3",
    "m4a",
    "flac",
    "wav",
    "opus",
    "pdf",
    "epub",
    "bin",
  ],
  mimeTypes: [
    "application/zip",
    "application/x-7z-compressed",
    "application/vnd.rar",
    "application/x-iso9660-image",
    "application/x-msdownload",
    "application/x-msi",
    "application/octet-stream",
    "application/pdf",
    "video/mp4",
    "video/x-matroska",
    "audio/mpeg",
    "audio/flac",
  ],
  excludedHosts: ["localhost", "127.0.0.1", "[::1]"],
  captureInIncognito: false,
};

function extractExtensionFromName(rawSource: string): string {
  const normalizedSlashes = rawSource.trim().replace(/\\/g, "/");
  const segments = normalizedSlashes.split("/").filter((s) => s.length > 0);
  const base = (segments[segments.length - 1] ?? "").replace(/[. ]+$/, "");
  const dotIdx = base.lastIndexOf(".");
  // Reject dotfiles (`.hidden`) and empty extensions
  if (dotIdx <= 0 || dotIdx === base.length - 1) {
    return "";
  }
  return base.slice(dotIdx + 1).toLowerCase();
}

function extractExtension(urlStr: string, explicitFilename?: string): string {
  if (explicitFilename !== undefined && explicitFilename.trim().length > 0) {
    const fromName = extractExtensionFromName(explicitFilename);
    if (fromName.length > 0) {
      return fromName;
    }
  }
  try {
    const parsed = new URL(urlStr);
    return extractExtensionFromName(parsed.pathname);
  } catch {
    return "";
  }
}

function normalizeMime(rawMime?: string): string {
  if (rawMime === undefined) {
    return "";
  }
  return (rawMime.split(";")[0] ?? "").trim().toLowerCase();
}

function normalizeExtensionList(extensions: readonly string[]): Set<string> {
  const out = new Set<string>();
  for (const raw of extensions) {
    const cleaned = raw.trim().toLowerCase().replace(/^\.+/, "");
    if (cleaned.length > 0) {
      out.add(cleaned);
    }
  }
  return out;
}

/**
 * Compiled Capture Decision Engine evaluated synchronously inside `onDeterminingFilename`
 * and Firefox `webRequest.onHeadersReceived`.
 */
export class CaptureDecisionEngine {
  private rules: CaptureRules;
  private hostTrie: ReversedLabelRadixTrie;
  private extensionSet: Set<string>;
  private mimeSet: Set<string>;

  public constructor(rules: CaptureRules = DEFAULT_CAPTURE_RULES) {
    this.rules = rules;
    this.hostTrie = new ReversedLabelRadixTrie(rules.excludedHosts);
    this.extensionSet = normalizeExtensionList(rules.extensions);
    this.mimeSet = new Set(rules.mimeTypes.map((m) => normalizeMime(m)));
  }

  public updateRules(nextRules: CaptureRules): void {
    this.rules = nextRules;
    this.hostTrie = new ReversedLabelRadixTrie(nextRules.excludedHosts);
    this.extensionSet = normalizeExtensionList(nextRules.extensions);
    this.mimeSet = new Set(nextRules.mimeTypes.map((m) => normalizeMime(m)));
  }

  public currentRules(): CaptureRules {
    return this.rules;
  }

  public isHostExcluded(hostOrUrl: string): boolean {
    return this.hostTrie.isExcluded(hostOrUrl);
  }

  /**
   * Evaluates host exclusions across the full transfer chain (`url`, `finalUrl`, and `referrer`)
   * so CDN redirects (e.g. `github.com` -> `objects.githubusercontent.com`) cannot bypass exclusions (`C4-045`).
   */
  public isExcludedTransfer(url: string, finalUrl?: string, referrer?: string): boolean {
    const candidates = [url, finalUrl, referrer];
    for (const candidate of candidates) {
      if (candidate === undefined || candidate.trim().length === 0) {
        continue;
      }
      try {
        const parsed = new URL(candidate);
        if (
          (parsed.protocol === "http:" || parsed.protocol === "https:") &&
          this.hostTrie.isExcluded(parsed.hostname)
        ) {
          return true;
        }
      } catch {
        // Ignore unparseable auxiliary URLs
      }
    }
    return false;
  }

  public isUrlExcluded(url: string, pageUrl?: string): boolean {
    return this.isExcludedTransfer(url, undefined, pageUrl);
  }

  public evaluate(candidate: DownloadCandidateInput): CaptureDecision {
    if (!this.rules.enabled) {
      return { shouldCapture: false, reason: "disabled" };
    }
    if (candidate.altKeyBypassActive) {
      return { shouldCapture: false, reason: "alt_bypass" };
    }
    if (candidate.incognito && !this.rules.captureInIncognito) {
      return { shouldCapture: false, reason: "incognito_blocked" };
    }
    if (candidate.method !== undefined) {
      const upperMethod = candidate.method.trim().toUpperCase();
      if (upperMethod === "POST") {
        return { shouldCapture: false, reason: "post_method" };
      }
      if (upperMethod !== "GET") {
        return { shouldCapture: false, reason: "unsupported_method" };
      }
    }

    const effectiveUrl =
      candidate.finalUrl !== undefined && candidate.finalUrl.length > 0
        ? candidate.finalUrl
        : candidate.url;

    let parsedUrl: URL;
    try {
      parsedUrl = new URL(effectiveUrl);
    } catch {
      return { shouldCapture: false, reason: "forbidden_scheme" };
    }

    if (parsedUrl.protocol !== "http:" && parsedUrl.protocol !== "https:") {
      // Explicitly ignores `blob:`, `data:`, `file:`, `chrome-extension:`, `javascript:` (`P1-T27`)
      return { shouldCapture: false, reason: "forbidden_scheme" };
    }

    if (this.isExcludedTransfer(candidate.url, candidate.finalUrl, candidate.referrer)) {
      return { shouldCapture: false, reason: "excluded_host" };
    }

    // Known byte length (`>= 0`, including `0`-byte files; `-1` = unknown) below `minFileSizeBytes`
    if (candidate.totalBytes >= 0 && candidate.totalBytes < this.rules.minFileSizeBytes) {
      return { shouldCapture: false, reason: "below_min_size" };
    }

    const ext = extractExtension(effectiveUrl, candidate.filename);
    const mime = normalizeMime(candidate.mime);
    if (!this.extensionSet.has(ext) && !this.mimeSet.has(mime)) {
      return { shouldCapture: false, reason: "unmatched_type" };
    }

    return { shouldCapture: true, reason: "matched" };
  }
}
