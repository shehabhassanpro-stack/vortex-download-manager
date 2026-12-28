import { SEGMENT_MAP_BINS } from "@vortex/design-tokens";

/**
 * Synthesizes a deterministic 512-bin segment map matching the Core IPC format
 * (`Design-System.md` §4.2): `0` = remaining, `1` = completed, `2..33` = active worker head.
 *
 * Guards `NaN`, non-finite, negative, zero, and fractional worker counts safely within `1..32`
 * and strictly bounds all indices to `< SEGMENT_MAP_BINS` (`C4-012`).
 */
export function generateDemoSegmentMap(workerCount = 8): Uint8Array {
  const bins = new Uint8Array(SEGMENT_MAP_BINS);
  const safeWorkers = Number.isFinite(workerCount)
    ? Math.max(1, Math.min(32, Math.trunc(workerCount)))
    : 1;
  const slice = Math.floor(SEGMENT_MAP_BINS / safeWorkers);

  for (let w = 0; w < safeWorkers; w += 1) {
    const start = w * slice;
    const end = w === safeWorkers - 1 ? SEGMENT_MAP_BINS : (w + 1) * slice;
    const span = Math.max(1, end - start);
    const progress = 0.52 + ((w * 13) % 35) / 100;
    const head = Math.min(
      SEGMENT_MAP_BINS - 1,
      Math.min(end - 1, start + Math.floor(span * progress)),
    );

    for (let i = start; i < head; i += 1) {
      bins[i] = 1;
    }
    if (head >= 0 && head < SEGMENT_MAP_BINS) {
      bins[head] = 2 + w;
    }
  }

  return bins;
}

/** Counts completed, active, and remaining bins for summary display and tests. */
export function summarizeSegmentBins(bins: Uint8Array): {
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
