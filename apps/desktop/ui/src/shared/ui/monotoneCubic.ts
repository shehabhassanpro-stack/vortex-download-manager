/**
 * Fritsch–Carlson Monotone Piecewise Cubic Hermite (`PCHIP`) Solver & Peak-Hold Y-Axis Hysteresis
 * (`UI-02`, Blueprint §4.2).
 *
 * Guarantees `C1` smooth Bezier control points with ZERO negative overshoot on sharp `40 MiB/s -> 0`
 * drops and eliminates vertical chart jitter during steady `BBRv3 PROBE_CRUISE` transfers.
 */

export interface Point2D {
  readonly x: number;
  readonly y: number;
}

export interface CubicBezierSegment {
  readonly x0: number;
  readonly y0: number;
  readonly cp1x: number;
  readonly cp1y: number;
  readonly cp2x: number;
  readonly cp2y: number;
  readonly x1: number;
  readonly y1: number;
}

export interface YBounds {
  readonly min: number;
  readonly max: number;
}

export const MIN_PEAK_BPS = 1_048_576; // 1 MiB/s floor
export const DEFAULT_HOLD_TICKS = 30; // 3.0s at 10 Hz
export const DEFAULT_DECAY_THRESHOLD = 0.65;
export const DEFAULT_DECAY_FACTOR = 0.94;

function clampScalar(value: number, min: number, max: number): number {
  if (!Number.isFinite(value)) return min;
  if (value < min) return min;
  if (value > max) return max;
  return value;
}

/**
 * Computes Fritsch–Carlson monotone cubic Bezier segments for sorted `(x_k, y_k)` points.
 * Control points are strictly bounded inside `[min(y_k, y_{k+1}), max(y_k, y_{k+1})]` (and optional
 * `bounds`), guaranteeing zero overshoot/undershoot by the cubic Bezier convex-hull property.
 */
export function computeMonotoneCubicSegments(
  points: readonly Point2D[],
  bounds?: YBounds,
): CubicBezierSegment[] {
  const n = points.length;
  if (n < 2) return [];

  const intervals = n - 1;
  const dx = new Float64Array(intervals);
  const delta = new Float64Array(intervals);

  for (let k = 0; k < intervals; k += 1) {
    const p0 = points[k];
    const p1 = points[k + 1];
    if (p0 === undefined || p1 === undefined) continue;
    const h = p1.x - p0.x;
    dx[k] = h;
    delta[k] = h > 0 ? (p1.y - p0.y) / h : 0;
  }

  const m = new Float64Array(n);
  m[0] = delta[0] ?? 0;
  m[n - 1] = delta[intervals - 1] ?? 0;

  for (let k = 1; k < n - 1; k += 1) {
    const prev = delta[k - 1] ?? 0;
    const next = delta[k] ?? 0;
    m[k] = prev * next <= 0 ? 0 : (prev + next) * 0.5;
  }

  // Fritsch–Carlson monotonicity clamp (`alpha^2 + beta^2 <= 9`)
  for (let k = 0; k < intervals; k += 1) {
    const dk = delta[k] ?? 0;
    if (dk === 0) {
      m[k] = 0;
      m[k + 1] = 0;
      continue;
    }

    let alpha = (m[k] ?? 0) / dk;
    let beta = (m[k + 1] ?? 0) / dk;
    if (alpha < 0) {
      alpha = 0;
      m[k] = 0;
    }
    if (beta < 0) {
      beta = 0;
      m[k + 1] = 0;
    }

    const sq = alpha * alpha + beta * beta;
    if (sq > 9) {
      const tau = 3 / Math.sqrt(sq);
      m[k] = tau * alpha * dk;
      m[k + 1] = tau * beta * dk;
    }
  }

  const segments: CubicBezierSegment[] = [];
  for (let k = 0; k < intervals; k += 1) {
    const p0 = points[k];
    const p1 = points[k + 1];
    if (p0 === undefined || p1 === undefined) continue;

    const h = dx[k] ?? 0;
    const thirdH = h / 3;
    const segMin = Math.min(p0.y, p1.y);
    const segMax = Math.max(p0.y, p1.y);

    let cp1y = clampScalar(p0.y + (m[k] ?? 0) * thirdH, segMin, segMax);
    let cp2y = clampScalar(p1.y - (m[k + 1] ?? 0) * thirdH, segMin, segMax);

    if (bounds !== undefined) {
      cp1y = clampScalar(cp1y, bounds.min, bounds.max);
      cp2y = clampScalar(cp2y, bounds.min, bounds.max);
    }

    segments.push({
      x0: p0.x,
      y0: p0.y,
      cp1x: p0.x + thirdH,
      cp1y,
      cp2x: p1.x - thirdH,
      cp2y,
      x1: p1.x,
      y1: p1.y,
    });
  }

  return segments;
}

/** Evaluates the Y coordinate of a cubic Bezier segment at parameter `t in [0, 1]`. */
export function evaluateCubicBezierY(seg: CubicBezierSegment, t: number): number {
  const u = 1 - t;
  return (
    u * u * u * seg.y0 + 3 * u * u * t * seg.cp1y + 3 * u * t * t * seg.cp2y + t * t * t * seg.y1
  );
}

export interface PeakHoldYAxisOptions {
  readonly minPeakBps?: number;
  readonly holdTicks?: number;
  readonly decayThreshold?: number;
  readonly decayFactor?: number;
}

/** Hysteresis Y-axis tracker: instant upward expansion, `30`-tick peak hold, `0.94` smooth decay. */
export class PeakHoldYAxis {
  private readonly minPeakBps: number;
  private readonly holdTicks: number;
  private readonly decayThreshold: number;
  private readonly decayFactor: number;
  private peakHoldBps: number;
  private holdTicksRemaining = 0;

  constructor(options: PeakHoldYAxisOptions = {}) {
    this.minPeakBps = options.minPeakBps ?? MIN_PEAK_BPS;
    this.holdTicks = options.holdTicks ?? DEFAULT_HOLD_TICKS;
    this.decayThreshold = options.decayThreshold ?? DEFAULT_DECAY_THRESHOLD;
    this.decayFactor = options.decayFactor ?? DEFAULT_DECAY_FACTOR;
    this.peakHoldBps = this.minPeakBps;
  }

  get peakBps(): number {
    return this.peakHoldBps;
  }

  get remainingHoldTicks(): number {
    return this.holdTicksRemaining;
  }

  update(rawSeriesMax: number): number {
    const seriesMax = Number.isFinite(rawSeriesMax) && rawSeriesMax > 0 ? rawSeriesMax : 0;

    if (seriesMax >= this.peakHoldBps) {
      if (seriesMax > this.peakHoldBps) {
        this.peakHoldBps = seriesMax;
      }
      this.holdTicksRemaining = this.holdTicks;
      return this.peakHoldBps;
    }

    if (this.holdTicksRemaining > 0) {
      this.holdTicksRemaining -= 1;
      return this.peakHoldBps;
    }

    if (seriesMax < this.decayThreshold * this.peakHoldBps) {
      this.peakHoldBps = Math.max(this.minPeakBps, seriesMax, this.peakHoldBps * this.decayFactor);
    }

    return this.peakHoldBps;
  }

  reset(): void {
    this.peakHoldBps = this.minPeakBps;
    this.holdTicksRemaining = 0;
  }
}
