/**
 * Render-Synchronous Monotonic `350ms` `TH-20` Anti-Clickjacking Grace Lock (`BP01 §2.7`, `C4-022`).
 *
 * Updates the monotonic deadline synchronously during the render commit whenever `activeStagedId`
 * changes (including burst queue transitions `[Item1, Item2] -> [Item2]`), eliminating the
 * post-paint `useEffect` race window (`0ms` click/Enter gap).
 */

import { useEffect, useReducer, useRef } from "react";

export const DEFAULT_GRACE_LOCK_MS = 350;

export function useSynchronousGraceLock(
  activeStagedId: string | null,
  graceMs: number = DEFAULT_GRACE_LOCK_MS,
): boolean {
  const prevIdRef = useRef<string | null>(null);
  const unlockAtMonoRef = useRef<number>(0);
  const [, forceRender] = useReducer((n: number) => n + 1, 0);

  if (prevIdRef.current !== activeStagedId) {
    prevIdRef.current = activeStagedId;
    unlockAtMonoRef.current = activeStagedId !== null ? performance.now() + graceMs : 0;
  }

  useEffect(() => {
    if (activeStagedId === null) return undefined;
    const remaining = Math.max(0, unlockAtMonoRef.current - performance.now());
    const timer = window.setTimeout(forceRender, remaining + 4);
    return () => window.clearTimeout(timer);
  }, [activeStagedId, graceMs]);

  return activeStagedId !== null && performance.now() < unlockAtMonoRef.current;
}
