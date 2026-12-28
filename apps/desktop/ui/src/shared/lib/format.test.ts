import { describe, expect, it } from "vitest";
import { formatBytes, formatBytesDual, formatEta, formatSpeed } from "./format.js";

describe("UX-M09 honest formatters (C4-029 / W4-R4-16)", () => {
  it("formatBytes, formatBytesDual, formatSpeed and formatEta guard NaN/Infinity, use honest IEC/SI and prevent 1024 rollover", () => {
    // Non-finite, negative, nullish guards
    expect(formatBytes(Number.NaN)).toBe("—");
    expect(formatBytes(Number.POSITIVE_INFINITY)).toBe("—");
    expect(formatBytes(Number.NEGATIVE_INFINITY)).toBe("—");
    expect(formatBytes(-1)).toBe("—");
    expect(formatBytes(null)).toBe("—");
    expect(formatBytes(undefined)).toBe("—");

    expect(formatBytesDual(Number.NaN)).toBe("—");
    expect(formatBytesDual(Number.POSITIVE_INFINITY)).toBe("—");
    expect(formatBytesDual(-50)).toBe("—");

    // Zero and exact IEC binary units (never misleading KB/MB/GB for 1024-based values)
    expect(formatBytes(0)).toBe("0 B");
    expect(formatBytes(512)).toBe("512 B");
    expect(formatBytes(1024)).toBe("1.00 KiB");
    expect(formatBytes(5_242_880)).toBe("5.00 MiB");

    // Rounding rollover protection: 1 GiB - 1 B must promote to 1.00 GiB (never "1024 MiB")
    expect(formatBytes(1_073_741_823)).toBe("1.00 GiB");
    expect(formatBytes(1_048_575)).toBe("1.00 MiB");
    expect(formatBytes(1023.9)).toBe("1.00 KiB");

    // 99.999 KiB promotes cleanly to 100 KiB (no "100.00 KiB" discontinuity)
    expect(formatBytes(102_399)).toBe("100 KiB");

    // Values exceeding Number.MAX_SAFE_INTEGER remain finite and readable
    expect(formatBytes(Number.MAX_SAFE_INTEGER * 2)).toContain("PiB");

    // Dual IEC + SI formatting (`>= 100 MiB` shows IEC and SI; `< 100 MiB` delegates to honest IEC)
    expect(formatBytesDual(5_242_880)).toBe("5.00 MiB");
    expect(formatBytesDual(1_120_000_000)).toBe("1.04 GiB (1.12 GB)");
    // SI rounding rollover protection: 999,999,999 B must promote SI side to 1.00 GB (not "1000 MB")
    expect(formatBytesDual(999_999_999)).toBe("954 MiB (1.00 GB)");

    // Speed formatting with honest IEC/s and sub-byte floor
    expect(formatSpeed(0)).toBe("—");
    expect(formatSpeed(-10)).toBe("—");
    expect(formatSpeed(Number.NaN)).toBe("—");
    expect(formatSpeed(Number.POSITIVE_INFINITY)).toBe("—");
    expect(formatSpeed(0.4)).toBe("< 1 B/s");
    expect(formatSpeed(10 * 1024 * 1024)).toBe("10.00 MiB/s");

    // ETA formatting: sub-second, standard MM:SS / HH:MM:SS, multi-day, and overflow cap
    expect(formatEta(null)).toBe("—");
    expect(formatEta(undefined)).toBe("—");
    expect(formatEta(0)).toBe("—");
    expect(formatEta(-5)).toBe("—");
    expect(formatEta(Number.NaN)).toBe("—");
    expect(formatEta(Number.POSITIVE_INFINITY)).toBe("—");
    expect(formatEta(0.4)).toBe("< 1s");
    expect(formatEta(65)).toBe("01:05");
    expect(formatEta(3661)).toBe("01:01:01");
    expect(formatEta(90_061)).toBe("1d 01:01:01");
    expect(formatEta(1e25)).toBe("> 999d");
  });
});
