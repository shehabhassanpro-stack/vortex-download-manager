/**
 * Compile-time `tauri-specta` <-> `@vortex/protocol` contract assertions (`C4-010`)
 * and hardened wire-boundary `ApiError` / telemetry normalizers (`C4-012`).
 */

import {
  ERROR_CODE_CATEGORY_MAP,
  MAX_API_ERROR_ACTIONS,
  MAX_API_ERROR_DETAIL_BYTES,
  MAX_API_ERROR_PARAM_KEY_BYTES,
  MAX_API_ERROR_PARAM_VAL_BYTES,
  MAX_API_ERROR_PARAMS,
  MAX_SAFE_JS_UINT,
  isErrorCategory,
  isErrorCode,
  isRecoverabilityKind,
  isSuggestedAction,
  truncateUtf8Safe,
  type ApiError as ProtocolApiError,
  type ErrorCategory as ProtocolErrorCategory,
  type ErrorCode as ProtocolErrorCode,
  type Recoverability as ProtocolRecoverability,
  type RecoverabilityKind,
  type SuggestedAction as ProtocolSuggestedAction,
} from "@vortex/protocol";
import type * as G from "./generated.js";

/** Exact compile-time bidirectional type equality check (`BP04 §2.2.5`). */
export type AssertExact<A, B> =
  (<T>() => T extends A ? 1 : 2) extends <T>() => T extends B ? 1 : 2 ? true : never;

type WireRecoverability<R> = R extends {
  readonly kind: "Transient";
  readonly retryAfterMs?: number;
}
  ? { kind: "Transient"; retryAfterMs?: number | null }
  : { -readonly [K in keyof R]: R[K] };

type WireApiError = {
  -readonly [K in keyof ProtocolApiError]: K extends "recoverability"
    ? WireRecoverability<ProtocolRecoverability>
    : K extends "messageParams"
      ? { [key in string]: string }
      : K extends "suggestedActions"
        ? ProtocolSuggestedAction[]
        : ProtocolApiError[K];
};

// Hard compile-time contract gate: ANY drift between `generated.ts` and `@vortex/protocol` fails `tsc --noEmit`.
const _assertErrorCode: AssertExact<ProtocolErrorCode, G.ErrorCode> = true;
const _assertErrorCategory: AssertExact<ProtocolErrorCategory, G.ErrorCategory> = true;
const _assertRecoverability: AssertExact<
  WireRecoverability<ProtocolRecoverability>,
  G.Recoverability
> = true;
const _assertSuggestedAction: AssertExact<ProtocolSuggestedAction, G.SuggestedAction> = true;
const _assertApiError: AssertExact<WireApiError, G.ApiError> = true;
const _assertPriority: AssertExact<G.Priority, "low" | "normal" | "high" | "critical"> = true;
void [
  _assertErrorCode,
  _assertErrorCategory,
  _assertRecoverability,
  _assertSuggestedAction,
  _assertApiError,
  _assertPriority,
];

/** Canonical UI download summary with finite numeric speed and normalized `ApiError`. */
export type DownloadSummaryDto = Omit<G.DownloadSummaryDto, "error" | "speed_bps"> & {
  readonly speed_bps: number;
  readonly error: ProtocolApiError | null;
};

/** Canonical UI progress snapshot with finite non-negative EWMA speeds. */
export type ProgressSnapshotDto = Omit<
  G.ProgressSnapshotDto,
  "speed_fast_bps" | "speed_slow_bps"
> & {
  readonly speed_fast_bps: number;
  readonly speed_slow_bps: number;
};

const NIL_TRACE_ID = "00000000-0000-0000-0000-000000000000";
const FALLBACK_IPC_TRACE_ID = "0192f3a4-0000-7000-8000-000000000001";
const FORBIDDEN_PARAM_KEYS = new Set<string>(["__proto__", "constructor", "prototype"]);

const SECRET_QUERY_RE =
  /([?&](?:token|sig|signature|key|api_?key|auth|password|passwd|secret|access_token|refresh_token|x-amz-signature|x-amz-credential|x-amz-security-token)=)[^&\s#]+/gi;
const SECRET_KV_RE =
  /\b(token|sig|signature|password|passwd|secret|api_?key|access_token|x-amz-signature)(\s*[:=]\s*)([^\s&;,]+)/gi;
const AUTH_SCHEME_RE = /\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{4,}/gi;
const URL_USERINFO_RE = /\b(https?|ftps?):\/\/([^/@\s]+)@/gi;
const WIN_PROFILE_RE = /[A-Za-z]:[\\/]Users[\\/][^\\/\s"'<>|]+/gi;
const POSIX_HOME_RE = /\/(?:Users|home)\/[^/\s"'<>|]+/g;

function nextClientTraceId(): string {
  const id = globalThis.crypto?.randomUUID?.();
  return typeof id === "string" && id.length === 36 ? id : FALLBACK_IPC_TRACE_ID;
}

/** Scrubs tokens, credentials, and OS home paths from client-side error strings (`C4-012`). */
export function redactClientText(raw: string): string {
  const cleaned = raw
    .replace(/\0/g, "")
    .replace(URL_USERINFO_RE, "$1://[REDACTED]@")
    .replace(SECRET_QUERY_RE, "$1[REDACTED]")
    .replace(SECRET_KV_RE, "$1$2[REDACTED]")
    .replace(AUTH_SCHEME_RE, "$1 [REDACTED]")
    .replace(WIN_PROFILE_RE, "<USERPROFILE>")
    .replace(POSIX_HOME_RE, "<USERPROFILE>");
  return truncateUtf8Safe(cleaned, MAX_API_ERROR_DETAIL_BYTES);
}

/** Clamps non-finite, null, or negative transfer speeds to `0`. */
export function safeFiniteSpeed(bps: number | null | undefined): number {
  return typeof bps === "number" && Number.isFinite(bps) && bps >= 0 ? bps : 0;
}

/** Fail-closed typed IPC error used when a production build runs without Tauri WebView2 IPC. */
export function createIpcUnavailableError(operation: string): ProtocolApiError {
  return {
    code: "VTX-IPC-001",
    category: "Ipc",
    recoverability: { kind: "Transient" },
    userMessageKey: "errors.VTX-IPC-001",
    messageParams: {},
    suggestedActions: ["Retry", "CopyDiagnostics"],
    technicalDetail: redactClientText(`Tauri IPC runtime unavailable for ${operation}`),
    traceId: nextClientTraceId(),
  };
}

function normalizeMessageParams(rawParams: unknown): Readonly<Record<string, string>> {
  if (typeof rawParams !== "object" || rawParams === null || Array.isArray(rawParams)) return {};
  const out: Record<string, string> = {};
  let count = 0;
  for (const [k, v] of Object.entries(rawParams as Record<string, unknown>)) {
    if (count >= MAX_API_ERROR_PARAMS) break;
    if (FORBIDDEN_PARAM_KEYS.has(k) || k.length === 0 || typeof v !== "string") continue;
    const safeKey = truncateUtf8Safe(k.replace(/\0/g, ""), MAX_API_ERROR_PARAM_KEY_BYTES);
    if (safeKey.length === 0) continue;
    out[safeKey] = truncateUtf8Safe(redactClientText(v), MAX_API_ERROR_PARAM_VAL_BYTES);
    count += 1;
  }
  return out;
}

function normalizeRecoverability(rec: Record<string, unknown>): ProtocolRecoverability {
  const raw = rec["recoverability"];
  const obj =
    typeof raw === "object" && raw !== null && !Array.isArray(raw)
      ? (raw as Record<string, unknown>)
      : null;
  const rawKind = typeof raw === "string" ? raw : obj?.["kind"];
  const kind: RecoverabilityKind = isRecoverabilityKind(rawKind) ? rawKind : "Permanent";
  if (kind !== "Transient") return { kind };
  const retryRaw =
    obj?.["retryAfterMs"] ??
    obj?.["retry_after_ms"] ??
    rec["retryAfterMs"] ??
    rec["retry_after_ms"];
  const validRetry =
    typeof retryRaw === "number" &&
    Number.isFinite(retryRaw) &&
    retryRaw >= 0 &&
    retryRaw <= MAX_SAFE_JS_UINT;
  return validRetry ? { kind: "Transient", retryAfterMs: retryRaw } : { kind: "Transient" };
}

function pickStr(rec: Record<string, unknown>, camel: string, snake: string, fb: string): string {
  const a = rec[camel];
  if (typeof a === "string" && a.length > 0) return a;
  const b = rec[snake];
  return typeof b === "string" && b.length > 0 ? b : fb;
}

function fallbackBugError(userMessageKey: string, technicalDetail: string): ProtocolApiError {
  return {
    code: "VTX-BUG-001",
    category: "Internal",
    recoverability: { kind: "IsolatedBug" },
    userMessageKey,
    messageParams: {},
    suggestedActions: ["CopyDiagnostics"],
    technicalDetail,
    traceId: NIL_TRACE_ID,
  };
}

/**
 * Defensive wire-boundary normalizer guaranteeing `ApiError` ALWAYS carries validated canonical
 * `camelCase` fields, non-empty `suggestedActions`, finite `retryAfterMs`, and redacted details.
 */
export function normalizeApiError(raw: unknown): ProtocolApiError {
  if (raw instanceof Error) {
    return fallbackBugError("errors.VTX-BUG-001", redactClientText(raw.message || raw.name));
  }
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    const detail = typeof raw === "string" ? redactClientText(raw) : "Unknown error payload";
    return fallbackBugError("errors.fallback", detail);
  }
  const rec = raw as Record<string, unknown>;
  const code: ProtocolErrorCode = isErrorCode(rec["code"]) ? rec["code"] : "VTX-BUG-001";
  const expectedCat = ERROR_CODE_CATEGORY_MAP[code];
  const category: ProtocolErrorCategory =
    isErrorCategory(rec["category"]) && rec["category"] === expectedCat
      ? rec["category"]
      : expectedCat;
  const rawActions = rec["suggestedActions"] ?? rec["suggested_actions"];
  const actions = Array.isArray(rawActions)
    ? rawActions.filter(isSuggestedAction).slice(0, MAX_API_ERROR_ACTIONS)
    : [];
  const rawDetail =
    typeof rec["technicalDetail"] === "string"
      ? rec["technicalDetail"]
      : typeof rec["technical_detail"] === "string"
        ? rec["technical_detail"]
        : "";
  return {
    code,
    category,
    recoverability: normalizeRecoverability(rec),
    userMessageKey: pickStr(rec, "userMessageKey", "user_message_key", `errors.${code}`),
    messageParams: normalizeMessageParams(rec["messageParams"] ?? rec["message_params"]),
    suggestedActions: actions.length > 0 ? actions : ["CopyDiagnostics"],
    technicalDetail: redactClientText(rawDetail),
    traceId: pickStr(rec, "traceId", "trace_id", NIL_TRACE_ID),
  };
}

/** Normalizes a `DownloadSummaryDto` received across Tauri IPC (`speed_bps` + `error`). */
export function normalizeSummary(
  dto: G.DownloadSummaryDto | DownloadSummaryDto,
): DownloadSummaryDto {
  return {
    ...dto,
    speed_bps: safeFiniteSpeed(dto.speed_bps),
    error: dto.error === null || dto.error === undefined ? null : normalizeApiError(dto.error),
  };
}

/** Normalizes a `ProgressSnapshotDto` received across `tauri-specta` typed progress batches. */
export function normalizeProgressSnapshot(dto: G.ProgressSnapshotDto): ProgressSnapshotDto {
  return {
    ...dto,
    speed_fast_bps: safeFiniteSpeed(dto.speed_fast_bps),
    speed_slow_bps: safeFiniteSpeed(dto.speed_slow_bps),
  };
}
