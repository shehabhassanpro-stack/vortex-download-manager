/**
 * Input Validation & Hostname Normalization Utilities for `SettingsModal` (`C4-025`).
 */

const IPV4_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const HOST_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const IPV6_BRACKET_RE = /^\[[0-9a-f:]+\]$/i;

/**
 * Extracts and validates a normalized exclusion host pattern (allowing optional `*.` wildcard,
 * IPv4, bracketed IPv6, or RFC 1123 hostname; stripping URL schemes, paths, queries, and ports).
 * Returns `null` when the input is malformed or empty.
 */
export function normalizeAndValidateHost(raw: string): string | null {
  let candidate = raw.trim().toLowerCase();
  if (candidate.length === 0 || /\s/.test(candidate)) return null;

  let wildcard = false;
  if (candidate.startsWith("*.")) {
    wildcard = true;
    candidate = candidate.slice(2);
  } else if (candidate.includes("://")) {
    try {
      const parsed = new URL(candidate);
      candidate = parsed.hostname.toLowerCase();
    } catch {
      return null;
    }
  } else {
    // Strip path/query/fragment if pasted without scheme (e.g., "ads.test/path?q=1")
    const slashIdx = candidate.search(/[/?#]/);
    if (slashIdx !== -1) {
      candidate = candidate.slice(0, slashIdx);
    }
  }

  // Strip optional :port on non-IPv6 inputs
  if (!candidate.startsWith("[")) {
    const colonIdx = candidate.lastIndexOf(":");
    if (colonIdx !== -1 && /^\d+$/.test(candidate.slice(colonIdx + 1))) {
      candidate = candidate.slice(0, colonIdx);
    }
  }

  candidate = candidate.replace(/\.+$/, "");
  if (candidate.length === 0 || candidate.length > 253) return null;

  if (IPV6_BRACKET_RE.test(candidate)) {
    return wildcard ? null : candidate;
  }
  if (IPV4_RE.test(candidate)) {
    const octets = candidate.split(".").map(Number);
    if (octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
    return wildcard ? null : candidate;
  }

  const labels = candidate.split(".");
  if (labels.some((label) => !HOST_LABEL_RE.test(label))) return null;
  if (wildcard && labels.length < 2) return null;

  return wildcard ? `*.${candidate}` : candidate;
}

/** Clamps an integer numeric input safely within `[min, max]`, returning `fallback` on `NaN`. */
export function clampInt(raw: string, min: number, max: number, fallback: number): number {
  const parsed = Number.parseInt(raw, 10);
  if (!Number.isFinite(parsed)) return fallback;
  return Math.min(max, Math.max(min, parsed));
}
