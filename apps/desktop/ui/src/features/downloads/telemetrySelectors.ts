/**
 * `10 Hz` Leaf Zustand Telemetry Selectors (`C4-020` / `W4-R4-10`).
 *
 * Isolates high-frequency `ProgressSnapshotDto` updates strictly to leaf components
 * (`<DownloadGridRow>`, `<TopBarTelemetryPill>`, `<LiveInspectorDrawer>`) so root `<App />`,
 * sidebar counts, and non-downloading rows execute `0` re-renders per 10 Hz burst.
 */

import { useShallow } from "zustand/react/shallow";
import { useDownloadsStore, type RowTelemetry } from "./store.js";

export type { RowTelemetry };

/** Subscribes a single row / inspector exclusively to its own `10 Hz` telemetry slice. */
export function useDownloadRowTelemetry(id: string | null): RowTelemetry | undefined {
  return useDownloadsStore((s) => (id !== null ? s.telemetryById[id] : undefined));
}

/** Subscribes `LiveInspectorDrawer` exclusively to the selected download's 60s speed series. */
export function useDownloadSpeedHistory(id: string | null): readonly number[] | undefined {
  return useDownloadsStore((s) => (id !== null ? s.speedHistoryById[id] : undefined));
}

/** Subscribes `<TopBarTelemetryPill>` exclusively to aggregate speed sparkline & active count. */
export function useGlobalSpeedTelemetry(): {
  readonly history: readonly number[];
  readonly activeBps: number;
  readonly activeCount: number;
} {
  return useDownloadsStore(
    useShallow((s) => ({
      history: s.globalSpeedHistory,
      activeBps: s.globalActiveBps,
      activeCount: s.globalActiveCount,
    })),
  );
}
