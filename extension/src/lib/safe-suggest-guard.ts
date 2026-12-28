/**
 * `SafeSuggestGuard` (`P1-T28` / `C4-044` / `Protocol-Spec.md` §4 — Zero-Lost-Download Guarantee).
 *
 * Holds Chromium's `onDeterminingFilename` `suggest()` callback WITHOUT EVER calling
 * `chrome.downloads.pause()`, so the browser's live TCP socket and single-use tokens remain
 * 100% open. Guarantees:
 * - `suggest()` fires at most once and ALWAYS executes strictly BEFORE `onTimeoutFallback`
 *   (so callback errors can never swallow `suggest()`).
 * - Takeover remains reversible while `chrome.downloads.cancel()` is in flight (`beginTakeover()` ->
 *   `commitTakeover()`), so a `cancel()` exception cleanly releases via `suggest()`.
 */

import { SAFE_SUGGEST_GUARD_TIMEOUT_MS } from "@vortex/protocol";

export type SuggestFn = (suggestion?: chrome.downloads.DownloadFilenameSuggestion) => void;

type GuardState = "pending" | "taking_over" | "taken_over" | "released";

export class SafeSuggestGuard {
  private state: GuardState = "pending";
  private timerId: ReturnType<typeof setTimeout> | undefined;
  private readonly suggestFn: SuggestFn;
  private readonly onTimeoutFallback: (() => void) | undefined;

  public constructor(
    suggestFn: SuggestFn,
    timeoutMs: number = SAFE_SUGGEST_GUARD_TIMEOUT_MS,
    onTimeoutFallback?: () => void,
  ) {
    this.suggestFn = suggestFn;
    this.onTimeoutFallback = onTimeoutFallback;
    this.timerId = setTimeout(() => {
      if (this.state === "pending") {
        // Release the browser's open socket FIRST so an error in `onTimeoutFallback` never hangs `suggest()`!
        this.releaseToBrowser();
        try {
          this.onTimeoutFallback?.();
        } catch {
          // Swallow telemetry/callback errors after `suggest()` has safely fired
        }
      }
    }, timeoutMs);
  }

  public isSettled(): boolean {
    return this.state === "taken_over" || this.state === "released";
  }

  /**
   * Releases `onDeterminingFilename` via `suggest()` so Brave/Chromium seamlessly finishes
   * downloading on its **original open TCP connection** (`0` extra HTTP requests!).
   */
  public releaseToBrowser(): boolean {
    if (this.state === "taken_over" || this.state === "released") {
      return false;
    }
    this.state = "released";
    this.clearTimer();
    try {
      this.suggestFn();
    } catch (err) {
      console.warn("[Vortex] suggest() threw after tab/download closed:", err);
    }
    return true;
  }

  /**
   * Enters the reversible takeover window prior to `await downloadsApi.cancel(id)`:
   * pauses the fallback timeout while keeping `releaseToBrowser()` armed if `cancel()` throws (`C4-044`).
   */
  public beginTakeover(): boolean {
    if (this.state !== "pending") {
      return false;
    }
    this.state = "taking_over";
    this.clearTimer();
    return true;
  }

  /**
   * Finalizes Vortex takeover after `downloadsApi.cancel(id)` succeeds.
   */
  public commitTakeover(): boolean {
    if (this.state !== "pending" && this.state !== "taking_over") {
      return false;
    }
    this.state = "taken_over";
    this.clearTimer();
    return true;
  }

  /**
   * Marks that Vortex Core accepted the transfer (`probe_and_stream` succeeded) and the extension
   * has taken ownership of the download.
   */
  public markTakenOverByVortex(): boolean {
    return this.commitTakeover();
  }

  private clearTimer(): void {
    if (this.timerId !== undefined) {
      clearTimeout(this.timerId);
      this.timerId = undefined;
    }
  }
}
