import { SEGMENT_MAP_BINS } from "@vortex/design-tokens";
import { isValidApiError } from "@vortex/protocol";
import { describe, expect, it } from "vitest";
import { generateDemoSegmentMap } from "../segmentMap.js";
import { normalizeApiError } from "./client.js";
import { createIpcUnavailableError } from "./errors.js";

function summarizeSegmentBins(bins: Uint8Array): {
  readonly completed: number;
  readonly active: number;
  readonly remaining: number;
} {
  let completed = 0;
  let active = 0;
  let remaining = 0;
  for (const val of bins) {
    if (val === 1) {
      completed += 1;
    } else if (val >= 2 && val <= 33) {
      active += 1;
    } else {
      remaining += 1;
    }
  }
  return { completed, active, remaining };
}

describe("W4-R4-06: hardened normalizeApiError & segmentMap bounds guards", () => {
  it("preserves and redacts Error.message in technicalDetail without leaking tokens or user profile paths", () => {
    const err = new Error(
      "Undo expired for https://cdn.test/a.bin?token=SECRET_TOK_99&X-Amz-Signature=SIG_XYZ Bearer eyJhbGciOiJIUzI1NiJ9 at C:\\Users\\Shehab\\Downloads\\a.bin",
    );
    const normalized = normalizeApiError(err);

    expect(normalized.code).toBe("VTX-BUG-001");
    expect(normalized.category).toBe("Internal");
    expect(normalized.suggestedActions).toEqual(["CopyDiagnostics"]);
    expect(normalized.technicalDetail).toContain("Undo expired");
    expect(normalized.technicalDetail).not.toContain("SECRET_TOK_99");
    expect(normalized.technicalDetail).not.toContain("SIG_XYZ");
    expect(normalized.technicalDetail).not.toContain("eyJhbGciOiJIUzI1NiJ9");
    expect(normalized.technicalDetail).not.toContain("Shehab");
    expect(normalized.technicalDetail).toContain("[REDACTED]");
  });

  it("rejects NaN/negative/overflow retryAfterMs, array messageParams, mismatched categories, and unknown taxonomy enum values", () => {
    const malformed = {
      code: "actions",
      category: "BogusCategory",
      recoverability: { kind: "Transient", retryAfterMs: Number.NaN },
      messageParams: ["x", "y"],
      suggestedActions: ["BogusAction", 123, null],
      technicalDetail: "detail?sig=LEAK_SIG",
      traceId: "0192f3a4-0000-7000-8000-000000000099",
    };

    const norm = normalizeApiError(malformed);
    expect(norm.code).toBe("VTX-BUG-001");
    expect(norm.category).toBe("Internal");
    expect(norm.recoverability).toEqual({ kind: "Transient" });
    expect("retryAfterMs" in norm.recoverability).toBe(false);
    expect(norm.messageParams).toEqual({});
    expect(norm.suggestedActions).toEqual(["CopyDiagnostics"]);
    expect(norm.technicalDetail).not.toContain("LEAK_SIG");

    // Category mismatched with valid ErrorCode must realign to the code's canonical owning category.
    const mismatchedCat = normalizeApiError({
      code: "VTX-DISK-001",
      category: "Network",
      messageParams: Object.assign(Object.create(null) as Record<string, unknown>, {
        __proto__: "polluted",
        constructor: "bad",
        drive: "D:?token=HIDE_ME",
      }),
    });
    expect(mismatchedCat.code).toBe("VTX-DISK-001");
    expect(mismatchedCat.category).toBe("Disk");
    expect(Object.prototype.hasOwnProperty.call(mismatchedCat.messageParams, "__proto__")).toBe(
      false,
    );
    expect(mismatchedCat.messageParams["drive"]).not.toContain("HIDE_ME");

    // Negative and > MAX_SAFE_JS_UINT retryAfterMs must also be omitted.
    const negRetry = normalizeApiError({
      code: "VTX-NET-004",
      category: "Network",
      recoverability: { kind: "Transient", retryAfterMs: -5 },
    });
    expect(negRetry.recoverability).toEqual({ kind: "Transient" });

    const overflowRetry = normalizeApiError({
      code: "VTX-NET-004",
      category: "Network",
      recoverability: { kind: "Transient", retryAfterMs: Number.MAX_SAFE_INTEGER + 1000 },
    });
    expect(overflowRetry.recoverability).toEqual({ kind: "Transient" });

    const validRetry = normalizeApiError({
      code: "VTX-NET-004",
      category: "Network",
      recoverability: { kind: "Transient", retryAfterMs: 2500 },
      suggestedActions: ["Retry", "Bogus"],
    });
    expect(validRetry.recoverability).toEqual({ kind: "Transient", retryAfterMs: 2500 });
    expect(validRetry.suggestedActions).toEqual(["Retry"]);

    // Unknown recoverability kind must fall back to a canonical RecoverabilityKind.
    const badRecov = normalizeApiError({
      code: "VTX-RES-001",
      category: "Resource",
      recoverability: { kind: "CompletelyBogus" },
    });
    expect(badRecov.recoverability).toEqual({ kind: "Permanent" });

    // Fail-closed production IPC unavailable error must be a strictly valid protocol ApiError.
    const ipcErr = createIpcUnavailableError("cmdListDownloads");
    expect(ipcErr.code).toBe("VTX-IPC-001");
    expect(ipcErr.category).toBe("Ipc");
    expect(isValidApiError(ipcErr)).toBe(true);
  });

  it("guards NaN, Infinity, negative, zero, and fractional worker counts in generateDemoSegmentMap", () => {
    const cases: readonly [number, number][] = [
      [Number.NaN, 1],
      [Number.POSITIVE_INFINITY, 1],
      [Number.NEGATIVE_INFINITY, 1],
      [-5, 1],
      [0, 1],
      [1.1, 1],
      [3.9, 3],
      [99.7, 32],
    ];

    for (const [input, expectedActive] of cases) {
      const bins = generateDemoSegmentMap(input);
      expect(bins.length).toBe(SEGMENT_MAP_BINS);
      const summary = summarizeSegmentBins(bins);
      expect(summary.active).toBe(expectedActive);
      expect(summary.completed + summary.active + summary.remaining).toBe(SEGMENT_MAP_BINS);
      for (const val of bins) {
        expect(val).toBeGreaterThanOrEqual(0);
        expect(val).toBeLessThanOrEqual(33);
      }
    }
  });
});
