/**
 * Fixed-Capacity `O(1)` Zero-Allocation `Float32RingBuffer` (`UI-02`, Blueprint §4.1).
 *
 * Replaces per-tick JS array copies (`[...hist.slice(-59), bps]`) for `10 Hz` download speed
 * histories (`60 * 4 B = 240 B`) and global top-bar sparklines (`30 * 4 B = 120 B`).
 */

export class Float32RingBuffer {
  readonly capacity: number;
  private readonly buf: Float32Array;
  private head = 0;
  private len = 0;
  private ver = 0;

  constructor(capacity: number) {
    this.capacity = Math.max(1, Math.floor(capacity));
    this.buf = new Float32Array(this.capacity);
  }

  get length(): number {
    return this.len;
  }

  get version(): number {
    return this.ver;
  }

  /** Appends one sanitized non-negative speed sample in O(1) with zero heap allocations. */
  push(rawBps: number): void {
    const value = Number.isFinite(rawBps) && rawBps >= 0 ? rawBps : 0;
    this.buf[this.head] = value;
    this.head = (this.head + 1) % this.capacity;
    if (this.len < this.capacity) {
      this.len += 1;
    }
    this.ver += 1;
  }

  /** Reads chronologically (`0` = oldest retained sample, `length - 1` = latest sample). */
  at(logicalIndex: number): number {
    if (!Number.isInteger(logicalIndex) || logicalIndex < 0 || logicalIndex >= this.len) {
      return 0;
    }
    const physicalIndex = (this.head - this.len + logicalIndex + this.capacity) % this.capacity;
    return this.buf[physicalIndex] ?? 0;
  }

  /** Returns the maximum retained sample without allocating, or `0` when empty. */
  max(): number {
    let peak = 0;
    for (let i = 0; i < this.len; i += 1) {
      const value = this.at(i);
      if (value > peak) {
        peak = value;
      }
    }
    return peak;
  }

  /** Returns the most recently pushed sample, or `0` when empty. */
  latest(): number {
    return this.len === 0 ? 0 : this.at(this.len - 1);
  }

  /** Resets all retained slots to zero and bumps `version` monotonically. */
  clear(): void {
    this.head = 0;
    this.len = 0;
    this.buf.fill(0);
    this.ver += 1;
  }
}

export type SpeedSampleSource = readonly number[] | Float32RingBuffer;

export function sampleSourceLength(source: SpeedSampleSource): number {
  return source.length;
}

export function sampleSourceAt(source: SpeedSampleSource, index: number): number {
  const raw = source instanceof Float32RingBuffer ? source.at(index) : (source[index] ?? 0);
  return Number.isFinite(raw) && raw >= 0 ? raw : 0;
}
