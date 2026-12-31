import { describe, expect, it } from "vitest";
import { SEGMENT_MAP_BINS } from "@vortex/design-tokens";
import { generateDemoSegmentMap } from "./segmentMap.js";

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

describe("512-bin Canvas segment map state", () => {
  it("produces exactly 512 bins with active worker heads in range 2..33", () => {
    const bins = generateDemoSegmentMap(12);
    expect(bins.length).toBe(SEGMENT_MAP_BINS);

    const summary = summarizeSegmentBins(bins);
    expect(summary.active).toBe(12);
    expect(summary.completed + summary.active + summary.remaining).toBe(512);
    for (const val of bins) {
      expect(val).toBeGreaterThanOrEqual(0);
      expect(val).toBeLessThanOrEqual(33);
    }
  });

  it("clamps NaN, non-finite, and fractional worker counts safely inside 512 bins", () => {
    for (const [raw, expectedActive] of [
      [Number.NaN, 1],
      [Number.POSITIVE_INFINITY, 1],
      [0, 1],
      [1.1, 1],
      [4.8, 4],
      [64, 32],
    ] as const) {
      const bins = generateDemoSegmentMap(raw);
      expect(bins.length).toBe(SEGMENT_MAP_BINS);
      const summary = summarizeSegmentBins(bins);
      expect(summary.active).toBe(expectedActive);
      expect(summary.completed + summary.active + summary.remaining).toBe(SEGMENT_MAP_BINS);
    }
  });
});
