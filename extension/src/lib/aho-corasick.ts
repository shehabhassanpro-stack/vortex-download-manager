/**
 * Zero-Dependency Compact Aho-Corasick Multi-Pattern DFA (`P2-T11` / `SADD §9`).
 *
 * Compiles ASCII case-insensitive patterns into contiguous `Int32Array` / `Uint8Array` tables
 * with full DFA transitions, failure links, and compressed dictionary-suffix links:
 * - Zero heap allocations inside the `scan()` hot loop (no `toLowerCase()` or temporary objects).
 * - Worst-case linear `O(n + matches)` complexity immune to regex backtracking (`TH-14`).
 */

export interface AhoCorasickMatch {
  readonly patternId: number;
  readonly pattern: string;
  readonly start: number;
  readonly end: number;
}

export class AhoCorasickMatcher {
  private readonly charMap: Uint8Array;
  private readonly stride: number;
  private readonly next: Int32Array;
  private readonly firstOut: Int32Array;
  private readonly dictLink: Int32Array;
  private readonly outHead: Int32Array;
  private readonly outPat: Int32Array;
  private readonly outNext: Int32Array;
  private readonly patternLens: Int32Array;
  private readonly patterns: readonly string[];
  public readonly stateCount: number;
  public readonly patternCount: number;

  public constructor(rawPatterns: readonly string[]) {
    const unique: string[] = [];
    const seen = new Set<string>();
    const charMap = new Uint8Array(128);
    let nextSym = 1; // Symbol 0 is reserved for chars outside the pattern alphabet
    let totalChars = 0;

    for (const raw of rawPatterns) {
      const norm = raw.trim().toLowerCase();
      if (norm.length === 0 || seen.has(norm)) {
        continue;
      }
      let asciiOnly = true;
      for (let i = 0; i < norm.length; i += 1) {
        if (norm.charCodeAt(i) >= 128) {
          asciiOnly = false;
          break;
        }
      }
      if (!asciiOnly) {
        continue;
      }
      seen.add(norm);
      unique.push(norm);
      totalChars += norm.length;

      for (let i = 0; i < norm.length; i += 1) {
        const code = norm.charCodeAt(i);
        if (charMap[code] === 0) {
          const sym = nextSym;
          nextSym += 1;
          charMap[code] = sym;
          // Fold ASCII a-z <-> A-Z in lookup table so `scan()` stays allocation-free
          if (code >= 97 && code <= 122) {
            charMap[code - 32] = sym;
          }
        }
      }
    }

    const stride = nextSym;
    const maxStates = totalChars + 1;
    const rawNext = new Int32Array(maxStates * stride).fill(-1);
    const rawOutHead = new Int32Array(maxStates).fill(-1);
    const outPat = new Int32Array(unique.length);
    const outNext = new Int32Array(unique.length).fill(-1);
    const patternLens = new Int32Array(unique.length);

    let stateCount = 1;
    for (let patId = 0; patId < unique.length; patId += 1) {
      const pat = unique[patId] ?? "";
      patternLens[patId] = pat.length;
      let cursor = 0;
      for (let i = 0; i < pat.length; i += 1) {
        const sym = charMap[pat.charCodeAt(i)] ?? 0;
        const edgeIdx = cursor * stride + sym;
        let child = rawNext[edgeIdx] ?? -1;
        if (child === -1) {
          child = stateCount;
          stateCount += 1;
          rawNext[edgeIdx] = child;
        }
        cursor = child;
      }
      outPat[patId] = patId;
      outNext[patId] = rawOutHead[cursor] ?? -1;
      rawOutHead[cursor] = patId;
    }

    const next = rawNext.slice(0, stateCount * stride);
    const outHead = rawOutHead.slice(0, stateCount);
    const fail = new Int32Array(stateCount);
    const dictLink = new Int32Array(stateCount);
    const firstOut = new Int32Array(stateCount);
    const queue = new Int32Array(stateCount);
    let qHead = 0;
    let qTail = 0;

    for (let sym = 0; sym < stride; sym += 1) {
      const child = next[sym] ?? -1;
      if (child !== -1) {
        fail[child] = 0;
        queue[qTail] = child;
        qTail += 1;
      } else {
        next[sym] = 0;
      }
    }

    while (qHead < qTail) {
      const u = queue[qHead] ?? 0;
      qHead += 1;
      const f = fail[u] ?? 0;
      const dLink = firstOut[f] ?? 0;
      dictLink[u] = dLink;
      firstOut[u] = (outHead[u] ?? -1) !== -1 ? u : dLink;

      const uBase = u * stride;
      const fBase = f * stride;
      for (let sym = 0; sym < stride; sym += 1) {
        const v = next[uBase + sym] ?? -1;
        if (v !== -1) {
          fail[v] = next[fBase + sym] ?? 0;
          queue[qTail] = v;
          qTail += 1;
        } else {
          next[uBase + sym] = next[fBase + sym] ?? 0;
        }
      }
    }

    this.charMap = charMap;
    this.stride = stride;
    this.next = next;
    this.firstOut = firstOut;
    this.dictLink = dictLink;
    this.outHead = outHead;
    this.outPat = outPat;
    this.outNext = outNext;
    this.patternLens = patternLens;
    this.patterns = unique;
    this.stateCount = stateCount;
    this.patternCount = unique.length;
  }

  public getPattern(patternId: number): string {
    return this.patterns[patternId] ?? "";
  }

  /**
   * Scans `text` in a single `O(n + matches)` linear pass with zero heap allocations.
   * Return `false` from `onMatch` to abort scanning early.
   */
  public scan(
    text: string,
    onMatch: (patternId: number, start: number, end: number) => unknown,
  ): void {
    if (this.patternCount === 0 || text.length === 0) {
      return;
    }
    const { charMap, stride, next, firstOut, dictLink, outHead, outPat, outNext, patternLens } =
      this;
    let state = 0;

    for (let i = 0; i < text.length; i += 1) {
      const code = text.charCodeAt(i);
      const sym = code < 128 ? (charMap[code] ?? 0) : 0;
      state = next[state * stride + sym] ?? 0;

      let outState = firstOut[state] ?? 0;
      while (outState !== 0) {
        let node = outHead[outState] ?? -1;
        while (node !== -1) {
          const patId = outPat[node] ?? 0;
          const len = patternLens[patId] ?? 0;
          if (onMatch(patId, i - len + 1, i + 1) === false) {
            return;
          }
          node = outNext[node] ?? -1;
        }
        outState = dictLink[outState] ?? 0;
      }
    }
  }

  public hasMatch(text: string): boolean {
    let found = false;
    this.scan(text, () => {
      found = true;
      return false;
    });
    return found;
  }

  public findAll(text: string): readonly AhoCorasickMatch[] {
    const matches: AhoCorasickMatch[] = [];
    this.scan(text, (patternId, start, end) => {
      matches.push({ patternId, pattern: this.patterns[patternId] ?? "", start, end });
    });
    return matches;
  }
}
