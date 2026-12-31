import { describe, expect, it } from "vitest";
import goldenHandoff from "../../../crates/vortex-ipc/tests/golden/v1_download_handoff.json";
import {
  ERROR_CATEGORY_SET,
  ERROR_CODE_SET,
  MAX_BATCH_ENVELOPE_BYTES,
  MAX_BATCH_LINKS,
  MAX_COOKIES_BYTES,
  MAX_ENVELOPE_ID_BYTES,
  MAX_HEADER_NAME_BYTES,
  MAX_MEDIA_FORMAT_ID_BYTES,
  MAX_SAFE_JS_UINT,
  MAX_SUBTITLE_LANG_BYTES,
  MAX_SUBTITLE_LANGS,
  MAX_SUGGESTED_NAME_BYTES,
  MAX_URL_BYTES,
  PROTOCOL_MESSAGE_TYPE_SET,
  PROTOCOL_MESSAGE_TYPES,
  PROTOCOL_VERSION,
  RECOVERABILITY_KIND_SET,
  SAFE_SUGGEST_GUARD_TIMEOUT_MS,
  SUGGESTED_ACTION_SET,
  isAllowedTransferUrl,
  isErrorCategory,
  isErrorCode,
  isRecoverabilityKind,
  isSafeJsInt,
  isSafeJsUint,
  isSuggestedAction,
  isValidApiError,
  isValidCaptureRules,
  isValidDownloadHandoff,
  isValidEnvelope,
  isValidRecoverability,
  truncateUtf8Safe,
  utf8ByteLength,
  type ApiError,
  type Envelope,
  type ProtocolMessageType,
  type Recoverability,
} from "./index.js";
import { MAX_HEADER_COUNT, MAX_HEADER_VALUE_BYTES } from "./taxonomy.js";

type AssertExact<A, B> =
  (<T>() => T extends A ? 1 : 2) extends <T>() => T extends B ? 1 : 2 ? true : never;
const _assertMessageTypesSync: AssertExact<
  ProtocolMessageType,
  (typeof PROTOCOL_MESSAGE_TYPES)[number]
> = true;
void _assertMessageTypesSync;

const VALID_TRACE_ID = "0192f3a4-0000-7000-8000-000000000001";
const VALID_MSG_ID = "0192f3a4-0000-7000-8000-000000000010";

function makeCanonicalError(overrides?: Partial<ApiError>): ApiError {
  return {
    code: "VTX-NET-004",
    category: "Network",
    recoverability: { kind: "Transient", retryAfterMs: 1500 },
    userMessageKey: "errors.VTX-NET-004",
    messageParams: { host: "cdn.example.com" },
    suggestedActions: ["Retry"],
    technicalDetail: "HTTP 429 Too Many Requests",
    traceId: VALID_TRACE_ID,
    ...overrides,
  };
}

describe("@vortex/protocol contract", () => {
  it("isAllowedTransferUrl enforces UTF-8 bytes, rejects CTL/userinfo/port0 and exports taxonomy sets", () => {
    // Valid schemes: http, https, ftp, ftps (including IPv6 & explicit non-zero ports)
    expect(isAllowedTransferUrl("https://cdn.example.com/archive.zip")).toBe(true);
    expect(isAllowedTransferUrl("http://localhost:8080/file.bin")).toBe(true);
    expect(isAllowedTransferUrl("ftp://mirror.example.org/pub/release.iso")).toBe(true);
    expect(isAllowedTransferUrl("ftps://ex.com/a.zip")).toBe(true);
    expect(isAllowedTransferUrl("ftps://ex.com:443/a.zip")).toBe(true);
    expect(isAllowedTransferUrl("https://[::1]:8443/file.bin")).toBe(true);

    // W1-R4-08 (C4-035): 3,500 Arabic chars (< 8,192 UTF-16 units, but 7,000+ / > 8,192 UTF-8 bytes!)
    const arabicOverByteCap = `https://ex.com/${"ا".repeat(4_100)}`; // 15 + 8,200 = 8,215 UTF-8 bytes
    expect(arabicOverByteCap.length).toBeLessThan(MAX_URL_BYTES);
    expect(utf8ByteLength(arabicOverByteCap)).toBeGreaterThan(MAX_URL_BYTES);
    expect(isAllowedTransferUrl(arabicOverByteCap)).toBe(false);

    // Exact 3,500 3-byte CJK chars (10,500+ UTF-8 bytes) and exact 8,192 vs 8,193 ASCII boundary
    const cjkOverByteCap = `https://ex.com/${"漢".repeat(3_500)}`;
    expect(cjkOverByteCap.length).toBeLessThan(MAX_URL_BYTES);
    expect(isAllowedTransferUrl(cjkOverByteCap)).toBe(false);

    const exactPrefix = "https://ex.com/";
    const exact8192 = exactPrefix + "a".repeat(MAX_URL_BYTES - exactPrefix.length);
    const over8193 = exactPrefix + "a".repeat(MAX_URL_BYTES - exactPrefix.length + 1);
    expect(utf8ByteLength(exact8192)).toBe(MAX_URL_BYTES);
    expect(isAllowedTransferUrl(exact8192)).toBe(true);
    expect(isAllowedTransferUrl(over8193)).toBe(false);

    // Control characters (before trim and embedded), CRLF, NUL, DEL
    expect(isAllowedTransferUrl("https://ex.com/a\r\nX:1")).toBe(false);
    expect(isAllowedTransferUrl("https://ex.com/a\0.pdf")).toBe(false);
    expect(isAllowedTransferUrl("\nhttps://ex.com/a.zip")).toBe(false);
    expect(isAllowedTransferUrl("\thttps://ex.com/a.zip")).toBe(false);
    expect(isAllowedTransferUrl("https://ex.com/a\x7f.zip")).toBe(false);

    // Forbidden schemes, UNC, protocol-relative, backslash authority confusion, hostless, userinfo, port 0
    expect(isAllowedTransferUrl("\\\\attacker\\share\\evil.exe")).toBe(false);
    expect(isAllowedTransferUrl("//cdn.example.com/file.bin")).toBe(false);
    expect(isAllowedTransferUrl("file:///C:/Windows/win.ini")).toBe(false);
    expect(isAllowedTransferUrl("javascript:alert(1)")).toBe(false);
    expect(isAllowedTransferUrl("data:text/plain;base64,QQ==")).toBe(false);
    expect(isAllowedTransferUrl("https://")).toBe(false);
    expect(isAllowedTransferUrl("http://")).toBe(false);
    expect(isAllowedTransferUrl("ftps://")).toBe(false);
    expect(isAllowedTransferUrl("https://\\\\attacker\\share\\a.exe")).toBe(false);
    expect(isAllowedTransferUrl("https://user:pw@ex.com/a")).toBe(false);
    expect(isAllowedTransferUrl("ftps://user:pw@ex.com/a")).toBe(false);
    expect(isAllowedTransferUrl("https://@ex.com/a")).toBe(false);
    expect(isAllowedTransferUrl("https://ex.com:0/a")).toBe(false);
    expect(isAllowedTransferUrl("ftps://ex.com:0/a")).toBe(false);

    // Runtime taxonomy sets & protocol limits parity with vortex-error / vortex-ipc
    expect(ERROR_CODE_SET.size).toBe(29);
    expect(ERROR_CATEGORY_SET.size).toBe(9);
    expect(RECOVERABILITY_KIND_SET.size).toBe(5);
    expect(SUGGESTED_ACTION_SET.size).toBe(16);
    expect(PROTOCOL_MESSAGE_TYPE_SET.size).toBe(21);

    expect(isErrorCode("VTX-DISK-001")).toBe(true);
    expect(isErrorCode("VTX-BOGUS-999")).toBe(false);
    expect(isErrorCategory("Security")).toBe(true);
    expect(isErrorCategory("Unknown")).toBe(false);
    expect(isRecoverabilityKind("Transient")).toBe(true);
    expect(isRecoverabilityKind("Retryable")).toBe(false);
    expect(isSuggestedAction("OpenWindowsSecurity")).toBe(true);
    expect(isSuggestedAction("DoNothing")).toBe(false);

    expect(MAX_HEADER_NAME_BYTES).toBe(256);
    expect(MAX_ENVELOPE_ID_BYTES).toBe(64);
    expect(MAX_MEDIA_FORMAT_ID_BYTES).toBe(128);
    expect(MAX_SUBTITLE_LANGS).toBe(16);
    expect(MAX_SUBTITLE_LANG_BYTES).toBe(32);
    expect(MAX_BATCH_LINKS).toBe(500);
    expect(MAX_BATCH_ENVELOPE_BYTES).toBe(900 * 1024);
    expect(MAX_SAFE_JS_UINT).toBe(Number.MAX_SAFE_INTEGER);
    expect(MAX_SUGGESTED_NAME_BYTES).toBe(512);
    expect(MAX_HEADER_COUNT).toBe(64);
    expect(MAX_HEADER_VALUE_BYTES).toBe(8192);
    expect(MAX_COOKIES_BYTES).toBe(64 * 1024);
  });

  it("truncates UTF-8 strings safely without splitting multi-byte chars or surrogate pairs", () => {
    const emoji = "🚀".repeat(20); // each 🚀 = 4 UTF-8 bytes, 2 UTF-16 code units
    const truncated = truncateUtf8Safe(emoji, 10);
    expect(utf8ByteLength(truncated)).toBe(8);
    expect(truncated).toBe("🚀🚀");

    const cjk = "漢".repeat(255); // 765 UTF-8 bytes
    const cjkTrimmed = truncateUtf8Safe(cjk, MAX_SUGGESTED_NAME_BYTES);
    expect(utf8ByteLength(cjkTrimmed)).toBeLessThanOrEqual(MAX_SUGGESTED_NAME_BYTES);
    expect(utf8ByteLength(cjkTrimmed)).toBe(510);

    expect(truncateUtf8Safe("hello", 0)).toBe("");
    expect(truncateUtf8Safe("hello", -5)).toBe("");
    expect(truncateUtf8Safe("hello", Number.NaN)).toBe("");
  });

  it("constructs and validates golden Channel A envelopes and unified tagged ApiError", () => {
    expect(isValidEnvelope(goldenHandoff)).toBe(true);
    expect(isValidDownloadHandoff(goldenHandoff.payload)).toBe(true);

    const env: Envelope<"download.handoff"> = {
      v: PROTOCOL_VERSION,
      id: VALID_MSG_ID,
      replyTo: "",
      traceId: VALID_TRACE_ID,
      timestampMs: 1764094000000,
      type: "download.handoff",
      payload: {
        url: "https://example.com/file.zip",
        finalUrl: "https://cdn.example.com/file.zip",
        referrer: "https://example.com/",
        topLevelSite: "https://example.com",
        suggestedName: "file.zip",
        mimeType: "application/zip",
        sizeBytes: 1048576,
        userAgent: "Mozilla/5.0",
        cookies: "",
        headers: { "Accept-Language": "ar,en;q=0.9" },
        incognito: false,
        source: "determining-filename",
        autoStart: false,
      },
    };
    expect(env.v).toBe(1);
    expect(SAFE_SUGGEST_GUARD_TIMEOUT_MS).toBe(2000);
    expect(isValidEnvelope(env)).toBe(true);

    const validRecoverabilities: readonly Recoverability[] = [
      { kind: "Transient", retryAfterMs: 1500 },
      { kind: "Transient" },
      { kind: "UserActionRequired" },
      { kind: "Permanent" },
      { kind: "SelfHealed" },
      { kind: "IsolatedBug" },
    ];
    for (const rec of validRecoverabilities) {
      expect(isValidRecoverability(rec)).toBe(true);
      const apiErr = makeCanonicalError({ recoverability: rec });
      expect(isValidApiError(apiErr)).toBe(true);
      const errEnv: Envelope<"error"> = {
        v: PROTOCOL_VERSION,
        id: VALID_MSG_ID,
        replyTo: "",
        traceId: VALID_TRACE_ID,
        timestampMs: 1764094000000,
        type: "error",
        payload: apiErr,
      };
      expect(isValidEnvelope(errEnv)).toBe(true);
    }

    const inspectEnv: Envelope<"media.inspect"> = {
      v: PROTOCOL_VERSION,
      id: "0192f3a4-0000-7000-8000-000000000020",
      replyTo: "",
      traceId: "0192f3a4-0000-7000-8000-000000000002",
      timestampMs: 1764094000000,
      type: "media.inspect",
      payload: {
        pageUrl: "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
        mediaUrl: "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
        referrer: "https://www.youtube.com/",
        userAgent: "Mozilla/5.0",
        cookies: "",
        topLevelSite: "https://youtube.com",
        isPlaylist: false,
        mediaKind: "youtube",
      },
    };
    const respEnv: Envelope<"media.inspectResp"> = {
      v: PROTOCOL_VERSION,
      id: "0192f3a4-0000-7000-8000-000000000021",
      replyTo: inspectEnv.id,
      traceId: inspectEnv.traceId,
      timestampMs: 1764094000050,
      type: "media.inspectResp",
      payload: {
        pageUrl: inspectEnv.payload.pageUrl,
        mediaUrl: inspectEnv.payload.mediaUrl,
        title: "Demo 4K",
        durationSecs: 240,
        isPlaylist: false,
        playlistCount: 0,
        options: [
          {
            formatId: "split-315+140",
            label: "2160p60 4K",
            container: "mp4",
            approxSizeBytes: 420_000_000,
            audioOnly: false,
            height: 2160,
            fps: 60,
          },
        ],
        subtitles: [{ language: "ar", label: "Arabic", isAutoGenerated: false }],
        resolvedKind: "youtube",
      },
    };
    const settingsEnv: Envelope<"settings.changed"> = {
      v: PROTOCOL_VERSION,
      id: "0192f3a4-0000-7000-8000-000000000022",
      replyTo: "",
      traceId: inspectEnv.traceId,
      timestampMs: 1764094000100,
      type: "settings.changed",
      payload: {
        captureRules: {
          enabled: true,
          minFileSizeBytes: 1_048_576,
          extensions: ["zip"],
          mimeTypes: ["application/zip"],
          excludedHosts: ["localhost"],
          captureInIncognito: false,
        },
        language: "en",
      },
    };

    expect(respEnv.payload.options[0]?.height).toBe(2160);
    expect(settingsEnv.payload.language).toBe("en");
    expect(isValidEnvelope(settingsEnv)).toBe(true);
  });

  it("rejects adversarial prototype-pollution, unsafe integers, legacy wire shapes, CRLF/NUL and oversized payloads", () => {
    // 1. Safe integer bounds
    expect(isSafeJsUint(0)).toBe(true);
    expect(isSafeJsUint(Number.MAX_SAFE_INTEGER)).toBe(true);
    expect(isSafeJsUint(Number.MAX_SAFE_INTEGER + 1)).toBe(false);
    expect(isSafeJsUint(-1)).toBe(false);
    expect(isSafeJsUint(Number.NaN)).toBe(false);
    expect(isSafeJsUint(Number.POSITIVE_INFINITY)).toBe(false);
    expect(isSafeJsUint(1.5)).toBe(false);
    expect(isSafeJsInt(-Number.MAX_SAFE_INTEGER)).toBe(true);
    expect(isSafeJsInt(-(Number.MAX_SAFE_INTEGER + 1))).toBe(false);

    // 2. Prototype-pollution own keys via JSON.parse
    const protoPollutedRecov: unknown = JSON.parse(
      '{"kind":"Permanent","__proto__":{"polluted":true}}',
    );
    expect(isValidRecoverability(protoPollutedRecov)).toBe(false);

    const protoPollutedParams: unknown = JSON.parse(
      `{"code":"VTX-NET-004","category":"Network","recoverability":{"kind":"Transient"},"userMessageKey":"errors.VTX-NET-004","messageParams":{"__proto__":"evil"},"suggestedActions":["Retry"],"technicalDetail":"ok","traceId":"${VALID_TRACE_ID}"}`,
    );
    expect(isValidApiError(protoPollutedParams)).toBe(false);

    const constructorPollutedParams: unknown = JSON.parse(
      `{"code":"VTX-NET-004","category":"Network","recoverability":{"kind":"Transient"},"userMessageKey":"errors.VTX-NET-004","messageParams":{"constructor":"evil"},"suggestedActions":["Retry"],"technicalDetail":"ok","traceId":"${VALID_TRACE_ID}"}`,
    );
    expect(isValidApiError(constructorPollutedParams)).toBe(false);

    const protoPollutedEnv: unknown = JSON.parse(
      `{"__proto__":{"isAdmin":true},"v":1,"id":"${VALID_MSG_ID}","replyTo":"","traceId":"${VALID_TRACE_ID}","timestampMs":100,"type":"ping","payload":{"sentAtMs":100}}`,
    );
    expect(isValidEnvelope(protoPollutedEnv)).toBe(false);

    // 3. Legacy Recoverability & ApiError wire shapes, nulls, unsafe integers, extra fields
    expect(isValidRecoverability("Permanent")).toBe(false);
    expect(isValidRecoverability({ kind: "Transient", retryAfterMs: null })).toBe(false);
    expect(isValidRecoverability({ kind: "Transient", retryAfterMs: undefined })).toBe(false);
    expect(
      isValidRecoverability({ kind: "Transient", retryAfterMs: Number.MAX_SAFE_INTEGER + 1 }),
    ).toBe(false);
    expect(isValidRecoverability({ kind: "Transient", retryAfterMs: -1 })).toBe(false);
    expect(isValidRecoverability({ kind: "Transient", retryAfterMs: Number.NaN })).toBe(false);
    expect(isValidRecoverability({ kind: "Transient", retry_after_ms: 1000 })).toBe(false);
    expect(isValidRecoverability({ kind: "Permanent", retryAfterMs: 1000 })).toBe(false);
    expect(isValidRecoverability({ kind: "Bogus" })).toBe(false);

    // Legacy top-level retryAfterMs or snake_case keys on ApiError
    expect(
      isValidApiError({
        ...makeCanonicalError({ recoverability: { kind: "Transient" } }),
        retryAfterMs: 1000,
      }),
    ).toBe(false);
    expect(
      isValidApiError({
        code: "VTX-RES-002",
        category: "Resource",
        recoverability: { kind: "UserActionRequired" },
        user_message_key: "errors.VTX-RES-002",
        message_params: {},
        suggested_actions: ["RefreshLink"],
        technical_detail: "old",
        trace_id: VALID_TRACE_ID,
      }),
    ).toBe(false);

    // Category mismatch, nil traceId, invalid ErrorCode/SuggestedAction, oversized detail
    expect(isValidApiError(makeCanonicalError({ code: "VTX-DISK-001", category: "Network" }))).toBe(
      false,
    );
    expect(
      isValidApiError(makeCanonicalError({ traceId: "00000000-0000-0000-0000-000000000000" })),
    ).toBe(false);
    expect(
      isValidApiError({
        ...makeCanonicalError(),
        suggestedActions: ["BogusAction"],
      }),
    ).toBe(false);
    expect(isValidApiError(makeCanonicalError({ technicalDetail: "x".repeat(2049) }))).toBe(false);

    // 4. Malformed DownloadHandoff & CaptureRules (null optionals, unsafe ints, CRLF/NUL, oversized)
    const badHandoffNullSize = { ...goldenHandoff.payload, sizeBytes: null };
    expect(isValidDownloadHandoff(badHandoffNullSize)).toBe(false);

    const badHandoffUnsafeSize = {
      ...goldenHandoff.payload,
      sizeBytes: Number.MAX_SAFE_INTEGER + 1,
    };
    expect(isValidDownloadHandoff(badHandoffUnsafeSize)).toBe(false);

    const badHandoffCrlf = {
      ...goldenHandoff.payload,
      headers: { "X-Test": "ok\r\nEvil: 1" },
    };
    expect(isValidDownloadHandoff(badHandoffCrlf)).toBe(false);

    const badHandoffNulName = {
      ...goldenHandoff.payload,
      suggestedName: "bad\0name.zip",
    };
    expect(isValidDownloadHandoff(badHandoffNulName)).toBe(false);

    const badHandoffCookies = {
      ...goldenHandoff.payload,
      cookies: "a=1\nb=2",
    };
    expect(isValidDownloadHandoff(badHandoffCookies)).toBe(false);

    expect(
      isValidCaptureRules({
        enabled: true,
        minFileSizeBytes: -1,
        extensions: [],
        mimeTypes: [],
        excludedHosts: [],
        captureInIncognito: false,
      }),
    ).toBe(false);

    // Null captureRules on hello.ack / settings.changed and null openUrl on bringToFront
    expect(
      isValidEnvelope({
        v: 1,
        id: VALID_MSG_ID,
        replyTo: "",
        traceId: VALID_TRACE_ID,
        timestampMs: 100,
        type: "hello.ack",
        payload: {
          negotiatedVersion: 1,
          coreVersion: "0.1.1",
          capabilities: ["handoff"],
          captureRules: null,
        },
      }),
    ).toBe(false);

    expect(
      isValidEnvelope({
        v: 1,
        id: VALID_MSG_ID,
        replyTo: "",
        traceId: VALID_TRACE_ID,
        timestampMs: 100,
        type: "bringToFront",
        payload: { openUrl: null },
      }),
    ).toBe(false);
  });
});
