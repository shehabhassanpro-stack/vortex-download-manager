/**
 * Linear-Time (`O(n)`, Zero-ReDoS) RFC 6266 / RFC 5987 `Content-Disposition` Parser (`C4-045`).
 *
 * Correctly handles:
 * - Quoted strings containing embedded semicolons (`filename="Report; \"Final\".pdf"`)
 * - Backslash unescaping (`\"`, `\\`) strictly BEFORE path-separator basename isolation
 * - RFC 5987 `filename*` with optional surrounding quotes and `UTF-8` / `ISO-8859-1` decoding
 * - UTF-8-safe `255`-byte truncation without splitting surrogate pairs or retaining control bytes.
 */

import { truncateUtf8Safe } from "@vortex/protocol";

export type DispositionType = "attachment" | "inline" | "other";

export interface ParsedContentDisposition {
  readonly dispositionType: DispositionType;
  readonly isAttachment: boolean;
  readonly filename: string;
}

const MAX_DISPOSITION_FILENAME_BYTES = 255;

function unquoteAndUnescape(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.length < 2 || !trimmed.startsWith('"') || !trimmed.endsWith('"')) {
    return trimmed;
  }
  let out = "";
  const innerEnd = trimmed.length - 1;
  for (let i = 1; i < innerEnd; i += 1) {
    const ch = trimmed[i] ?? "";
    const next = i + 1 < innerEnd ? trimmed[i + 1] : undefined;
    // Unescape ONLY `\"` and `\\` before basename isolation, preserving lone Windows `\path` separators
    if (ch === "\\" && (next === '"' || next === "\\")) {
      i += 1;
      out += next;
    } else {
      out += ch;
    }
  }
  return out;
}

function sanitizeHeaderFilename(raw: string): string {
  // Isolate basename strictly AFTER backslash/quote unescaping so `..\\..\\evil\\a.7z` cannot traverse
  const segments = raw
    .replace(/\\/g, "/")
    .split("/")
    .filter((s) => s.length > 0);
  const base = segments[segments.length - 1] ?? "";
  let clean = "";
  for (let i = 0; i < base.length; i += 1) {
    const code = base.charCodeAt(i);
    // Strip ASCII control bytes (incl. NUL, CR, LF, DEL) and double quotes illegal on Windows NTFS
    if (code >= 0x20 && code !== 0x7f && code !== 0x22) {
      clean += base[i] ?? "";
    }
  }
  return truncateUtf8Safe(clean.trim(), MAX_DISPOSITION_FILENAME_BYTES);
}

function decodeRfc5987Value(rawVal: string): string {
  const unquoted = unquoteAndUnescape(rawVal);
  const firstTick = unquoted.indexOf("'");
  const secondTick = firstTick >= 0 ? unquoted.indexOf("'", firstTick + 1) : -1;
  const charset =
    firstTick >= 0 && secondTick > firstTick
      ? unquoted.slice(0, firstTick).trim().toLowerCase()
      : "utf-8";
  const encoded = secondTick >= 0 ? unquoted.slice(secondTick + 1) : unquoted;

  const bytes: number[] = [];
  for (let i = 0; i < encoded.length; i += 1) {
    const ch = encoded[i] ?? "";
    if (ch === "%" && i + 2 < encoded.length) {
      const hex = encoded.slice(i + 1, i + 3);
      if (/^[0-9a-fA-F]{2}$/.test(hex)) {
        bytes.push(Number.parseInt(hex, 16));
        i += 2;
        continue;
      }
    }
    const code = encoded.charCodeAt(i);
    if (code <= 0xff) {
      bytes.push(code);
    } else {
      for (const b of new TextEncoder().encode(ch)) {
        bytes.push(b);
      }
    }
  }

  const label = charset === "iso-8859-1" || charset === "latin1" ? "iso-8859-1" : "utf-8";
  try {
    return new TextDecoder(label, { fatal: false }).decode(new Uint8Array(bytes));
  } catch {
    return new TextDecoder("utf-8", { fatal: false }).decode(new Uint8Array(bytes));
  }
}

/**
 * Splits a `Content-Disposition` header on `;` strictly outside double-quoted strings in `O(n)` time.
 */
function splitOutsideQuotes(input: string): readonly string[] {
  const segments: string[] = [];
  let start = 0;
  let inQuotes = false;
  let escaped = false;

  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (inQuotes && ch === "\\") {
      escaped = true;
      continue;
    }
    if (ch === '"') {
      inQuotes = !inQuotes;
      continue;
    }
    if (ch === ";" && !inQuotes) {
      segments.push(input.slice(start, i));
      start = i + 1;
    }
  }
  segments.push(input.slice(start));
  return segments;
}

/** Linear-time (`O(n)`, zero-ReDoS) RFC 6266 / RFC 5987 `Content-Disposition` parser. */
export function parseContentDisposition(raw?: string): ParsedContentDisposition {
  if (raw === undefined || raw.trim().length === 0) {
    return { dispositionType: "other", isAttachment: false, filename: "" };
  }
  const parts = splitOutsideQuotes(raw);
  const rawType = (parts[0] ?? "").trim().toLowerCase();
  const dispositionType: DispositionType =
    rawType === "attachment" ? "attachment" : rawType === "inline" ? "inline" : "other";
  const isAttachment = dispositionType === "attachment";

  let fallbackFilename = "";
  let extFilename = "";

  for (let i = 1; i < parts.length; i += 1) {
    const segment = (parts[i] ?? "").trim();
    const eqIdx = segment.indexOf("=");
    if (eqIdx <= 0) {
      continue;
    }
    const key = segment.slice(0, eqIdx).trim().toLowerCase();
    const val = segment.slice(eqIdx + 1).trim();
    if (key === "filename*") {
      extFilename = sanitizeHeaderFilename(decodeRfc5987Value(val));
    } else if (key === "filename" && fallbackFilename.length === 0) {
      fallbackFilename = sanitizeHeaderFilename(unquoteAndUnescape(val));
    }
  }

  return {
    dispositionType,
    isAttachment,
    filename: extFilename.length > 0 ? extFilename : fallbackFilename,
  };
}
