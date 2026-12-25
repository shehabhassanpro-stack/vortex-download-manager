/**
 * Canonical protocol bounds and single-source error/media taxonomy (`C4-034`, `C4-035`).
 *
 * Mirrors `crates/vortex-error/src/{codes,api_error,safe_int}.rs` and
 * `crates/vortex-ipc/src/validation.rs` 1:1 with zero circular dependencies.
 */

export const PROTOCOL_VERSION = 1 as const;
export const MIN_SUPPORTED_PROTOCOL_VERSION = 1 as const;
export const MAX_NATIVE_HOST_TO_EXT_BYTES = 1024 * 1024; // 1 MiB
export const MAX_PIPE_FRAME_BYTES = 4 * 1024 * 1024; // 4 MiB
export const SAFE_SUGGEST_GUARD_TIMEOUT_MS = 2000;
export const PROBE_BUDGET_MS = 1400;
export const MAX_URL_BYTES = 8192;
export const MAX_SUGGESTED_NAME_BYTES = 512;
export const MAX_HEADER_COUNT = 64;
export const MAX_HEADER_NAME_BYTES = 256;
export const MAX_HEADER_VALUE_BYTES = 8192;
export const MAX_COOKIES_BYTES = 64 * 1024;
export const MAX_ENVELOPE_ID_BYTES = 64;
export const MAX_MEDIA_FORMAT_ID_BYTES = 128;
export const MAX_SUBTITLE_LANGS = 16;
export const MAX_SUBTITLE_LANG_BYTES = 32;
export const MAX_BATCH_LINKS = 500;
export const MAX_BATCH_ENVELOPE_BYTES = 900 * 1024; // 900 KiB (< 1 MiB Native Messaging cap)
export const MAX_SAFE_JS_UINT = 9_007_199_254_740_991; // 2^53 - 1 (`SafeJsUint::MAX`)
export const MAX_API_ERROR_PARAMS = 16;
export const MAX_API_ERROR_PARAM_KEY_BYTES = 64;
export const MAX_API_ERROR_PARAM_VAL_BYTES = 512;
export const MAX_API_ERROR_DETAIL_BYTES = 2048;
export const MAX_API_ERROR_ACTIONS = 8;

export const ERROR_CODES = Object.freeze([
  "VTX-NET-001",
  "VTX-NET-002",
  "VTX-NET-003",
  "VTX-NET-004",
  "VTX-NET-005",
  "VTX-RES-001",
  "VTX-RES-002",
  "VTX-RES-003",
  "VTX-RES-004",
  "VTX-RES-005",
  "VTX-RES-006",
  "VTX-AUTH-001",
  "VTX-AUTH-002",
  "VTX-DISK-001",
  "VTX-DISK-002",
  "VTX-DISK-003",
  "VTX-DISK-004",
  "VTX-DISK-005",
  "VTX-DISK-006",
  "VTX-INTG-001",
  "VTX-DB-001",
  "VTX-IPC-001",
  "VTX-IPC-002",
  "VTX-IPC-003",
  "VTX-IPC-004",
  "VTX-SEC-001",
  "VTX-SEC-002",
  "VTX-SEC-003",
  "VTX-BUG-001",
] as const);

export type ErrorCode = (typeof ERROR_CODES)[number];

export const ERROR_CATEGORIES = Object.freeze([
  "Network",
  "Resource",
  "Auth",
  "Disk",
  "Integrity",
  "Database",
  "Ipc",
  "Security",
  "Internal",
] as const);

export type ErrorCategory = (typeof ERROR_CATEGORIES)[number];

export const ERROR_CODE_CATEGORY_MAP: Readonly<Record<ErrorCode, ErrorCategory>> = Object.freeze({
  "VTX-NET-001": "Network",
  "VTX-NET-002": "Network",
  "VTX-NET-003": "Network",
  "VTX-NET-004": "Network",
  "VTX-NET-005": "Network",
  "VTX-RES-001": "Resource",
  "VTX-RES-002": "Resource",
  "VTX-RES-003": "Resource",
  "VTX-RES-004": "Resource",
  "VTX-RES-005": "Resource",
  "VTX-RES-006": "Resource",
  "VTX-AUTH-001": "Auth",
  "VTX-AUTH-002": "Auth",
  "VTX-DISK-001": "Disk",
  "VTX-DISK-002": "Disk",
  "VTX-DISK-003": "Disk",
  "VTX-DISK-004": "Disk",
  "VTX-DISK-005": "Disk",
  "VTX-DISK-006": "Disk",
  "VTX-INTG-001": "Integrity",
  "VTX-DB-001": "Database",
  "VTX-IPC-001": "Ipc",
  "VTX-IPC-002": "Ipc",
  "VTX-IPC-003": "Ipc",
  "VTX-IPC-004": "Ipc",
  "VTX-SEC-001": "Security",
  "VTX-SEC-002": "Security",
  "VTX-SEC-003": "Security",
  "VTX-BUG-001": "Internal",
});

export const RECOVERABILITY_KINDS = Object.freeze([
  "Transient",
  "UserActionRequired",
  "Permanent",
  "SelfHealed",
  "IsolatedBug",
] as const);

export type RecoverabilityKind = (typeof RECOVERABILITY_KINDS)[number];

/** Unified internally-tagged recoverability wire shape matching `crates/vortex-error` 1:1 (`C4-034`). */
export type Recoverability =
  | { readonly kind: "Transient"; readonly retryAfterMs?: number }
  | { readonly kind: "UserActionRequired" }
  | { readonly kind: "Permanent" }
  | { readonly kind: "SelfHealed" }
  | { readonly kind: "IsolatedBug" };

export const SUGGESTED_ACTIONS = Object.freeze([
  "Retry",
  "RefreshLink",
  "ChangeFolder",
  "FreeDiskSpace",
  "EnterCredentials",
  "ReconnectDrive",
  "RestartFromBeginning",
  "UpdateVortex",
  "ExportDiagnostics",
  "CopyDiagnostics",
  "CheckConnection",
  "InspectUrl",
  "RepairBrowserBridge",
  "OpenReferrerInBrowser",
  "SyncSystemClock",
  "OpenWindowsSecurity",
] as const);

export type SuggestedAction = (typeof SUGGESTED_ACTIONS)[number];

export const UI_LANGUAGES = Object.freeze(["en", "ar"] as const);
export type UiLanguage = (typeof UI_LANGUAGES)[number];

export const MEDIA_KINDS = Object.freeze(["hls", "dash", "youtube", "playlist", "direct"] as const);
export type MediaKind = (typeof MEDIA_KINDS)[number];

export const MEDIA_STREAM_CONTAINERS = Object.freeze([
  "mp4",
  "mkv",
  "mp3",
  "m4a",
  "webm",
  "opus",
  "ogg",
  "ts",
] as const);
export type MediaStreamContainer = (typeof MEDIA_STREAM_CONTAINERS)[number];

export const HANDOFF_SOURCES = Object.freeze([
  "determining-filename",
  "context-menu",
  "video-button",
  "cli",
] as const);
export type HandoffSource = (typeof HANDOFF_SOURCES)[number];

export const PROTOCOL_MESSAGE_TYPES = Object.freeze([
  "hello",
  "hello.ack",
  "ping",
  "pong",
  "download.handoff",
  "download.handoffAck",
  "download.batch",
  "media.detected",
  "media.inspect",
  "media.inspectResp",
  "media.download",
  "media.downloadAck",
  "linkRefresh.begin",
  "linkRefresh.candidate",
  "settings.changed",
  "diagnostics.dumpReq",
  "diagnostics.dumpResp",
  "health.checkReq",
  "health.checkResp",
  "bringToFront",
  "error",
] as const);

export const ERROR_CODE_SET: ReadonlySet<ErrorCode> = new Set<ErrorCode>(ERROR_CODES);
export const ERROR_CATEGORY_SET: ReadonlySet<ErrorCategory> = new Set<ErrorCategory>(
  ERROR_CATEGORIES,
);
export const RECOVERABILITY_KIND_SET: ReadonlySet<RecoverabilityKind> = new Set<RecoverabilityKind>(
  RECOVERABILITY_KINDS,
);
export const SUGGESTED_ACTION_SET: ReadonlySet<SuggestedAction> = new Set<SuggestedAction>(
  SUGGESTED_ACTIONS,
);
export const UI_LANGUAGE_SET: ReadonlySet<UiLanguage> = new Set<UiLanguage>(UI_LANGUAGES);
export const MEDIA_KIND_SET: ReadonlySet<MediaKind> = new Set<MediaKind>(MEDIA_KINDS);
export const MEDIA_STREAM_CONTAINER_SET: ReadonlySet<MediaStreamContainer> =
  new Set<MediaStreamContainer>(MEDIA_STREAM_CONTAINERS);
export const HANDOFF_SOURCE_SET: ReadonlySet<HandoffSource> = new Set<HandoffSource>(
  HANDOFF_SOURCES,
);
export const PROTOCOL_MESSAGE_TYPE_SET: ReadonlySet<(typeof PROTOCOL_MESSAGE_TYPES)[number]> =
  new Set<(typeof PROTOCOL_MESSAGE_TYPES)[number]>(PROTOCOL_MESSAGE_TYPES);

export function isErrorCode(value: unknown): value is ErrorCode {
  return typeof value === "string" && ERROR_CODE_SET.has(value as ErrorCode);
}

export function isErrorCategory(value: unknown): value is ErrorCategory {
  return typeof value === "string" && ERROR_CATEGORY_SET.has(value as ErrorCategory);
}

export function isRecoverabilityKind(value: unknown): value is RecoverabilityKind {
  return typeof value === "string" && RECOVERABILITY_KIND_SET.has(value as RecoverabilityKind);
}

export function isSuggestedAction(value: unknown): value is SuggestedAction {
  return typeof value === "string" && SUGGESTED_ACTION_SET.has(value as SuggestedAction);
}

export function isUiLanguage(value: unknown): value is UiLanguage {
  return typeof value === "string" && UI_LANGUAGE_SET.has(value as UiLanguage);
}

export function isMediaKind(value: unknown): value is MediaKind {
  return typeof value === "string" && MEDIA_KIND_SET.has(value as MediaKind);
}

export function isMediaStreamContainer(value: unknown): value is MediaStreamContainer {
  return typeof value === "string" && MEDIA_STREAM_CONTAINER_SET.has(value as MediaStreamContainer);
}

export function isHandoffSource(value: unknown): value is HandoffSource {
  return typeof value === "string" && HANDOFF_SOURCE_SET.has(value as HandoffSource);
}

export function isProtocolMessageType(
  value: unknown,
): value is (typeof PROTOCOL_MESSAGE_TYPES)[number] {
  return (
    typeof value === "string" &&
    PROTOCOL_MESSAGE_TYPE_SET.has(value as (typeof PROTOCOL_MESSAGE_TYPES)[number])
  );
}
