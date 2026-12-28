/**
 * Zustand Store for Vortex Desktop UI (`apps/desktop/ui/src/features/downloads/store.ts`).
 *
 * - Splits structural `items[]` / `allItems[]` from `10 Hz` `telemetryById` + `globalSpeedHistory`
 *   so high-frequency progress batches trigger `0` root `<App />` or idle-row re-renders (`C4-020`).
 * - Evicts completed/failed/cancelled/removed IDs immediately from telemetry maps (bounded RAM).
 * - Tags every `refresh()` with a monotonic `refreshSeq` counter dropping stale out-of-order
 *   responses and combines filter updates into single atomic `setFilters` transitions (`C4-019`).
 * - Manages multi-slot pausable `undoStack` (`max 5`) and normalized `lastActionError` toasts.
 */

import type { ApiError } from "@vortex/protocol";
import { create } from "zustand";
import {
  normalizeApiError,
  vortexApi,
  type AppConfigDto,
  type DownloadFilterDto,
  type DownloadSummaryDto,
  type ProgressSnapshotDto,
  type StagedDownloadDto,
} from "../../bindings/client.js";

const UNDO_TTL_MS = 6_000;
const MAX_UNDO_SLOTS = 5;
const TERMINAL_STATES = new Set(["completed", "failed", "cancelled"]);

export interface UndoState {
  readonly id: string;
  readonly fileName: string;
  readonly remainingMs: number;
  readonly startedAtMs: number;
}

export interface RowTelemetry {
  readonly state_slug: string;
  readonly downloaded_bytes: number;
  readonly total_size: number | null;
  readonly speed_fast_bps: number;
  readonly speed_slow_bps: number;
  readonly eta_secs: number | null;
  readonly active_workers: number;
  readonly protocol?: string;
  readonly concurrency_mode?: string;
  readonly bins: readonly number[];
}

export interface FilterPatch {
  readonly searchQuery?: string;
  readonly stateFilter?: string | null;
  readonly categoryFilter?: string | null;
  readonly queueFilter?: string | null;
}

interface DownloadsState {
  readonly items: readonly DownloadSummaryDto[];
  readonly allItems: readonly DownloadSummaryDto[];
  readonly selectedId: string | null;
  readonly activeStateFilter: string | null;
  readonly activeCategoryFilter: string | null;
  readonly activeQueueFilter: string | null;
  readonly searchQuery: string;
  readonly undoStack: readonly UndoState[];
  readonly lastActionError: ApiError | null;
  readonly degradedMode: boolean;
  readonly telemetryById: Readonly<Record<string, RowTelemetry>>;
  readonly speedHistoryById: Readonly<Record<string, readonly number[]>>;
  readonly globalSpeedHistory: readonly number[];
  readonly globalActiveBps: number;
  readonly globalActiveCount: number;
  readonly stagedQueue: readonly StagedDownloadDto[];
  readonly settings: AppConfigDto | null;
  readonly freeDiskBytes: number | null;
  readonly inspectorOpen: boolean;

  refresh: () => Promise<void>;
  refreshStagedQueue: () => Promise<readonly StagedDownloadDto[]>;
  loadSettings: () => Promise<void>;
  saveSettings: (next: AppConfigDto) => Promise<AppConfigDto>;
  refreshFreeDisk: (dir?: string) => Promise<void>;
  setFilters: (patch: FilterPatch) => Promise<void>;
  setSearchQuery: (q: string) => Promise<void>;
  setStateFilter: (stateSlug: string | null) => Promise<void>;
  setCategoryFilter: (catId: string | null) => Promise<void>;
  selectDownload: (id: string | null) => void;
  setInspectorOpen: (open: boolean) => void;
  applyProgressBatch: (batch: readonly ProgressSnapshotDto[]) => void;
  togglePauseResumeById: (id: string) => Promise<void>;
  pauseOrResumeSelected: () => Promise<void>;
  pauseAll: () => Promise<void>;
  cancelDownload: (id: string, deletePartialFiles?: boolean) => Promise<void>;
  removeWithUndo: (id: string) => Promise<void>;
  removePermanent: (ids: readonly string[]) => Promise<void>;
  undoRemoveById: (id: string) => Promise<void>;
  undoLastRemove: () => Promise<void>;
  pauseUndoTimers: () => void;
  resumeUndoTimers: () => void;
  dismissActionError: () => void;
  reportActionError: (err: unknown) => void;
  discardStaged: (stagedId: string) => Promise<void>;
  discardAllStaged: () => Promise<void>;
  blockHostAndDiscard: (stagedId: string, host: string) => Promise<void>;
  seedVirtualizationRows: (count: number) => void;
}

let refreshSeq = 0;
let pendingCoalescedRefresh = false;
let undoTimersPaused = false;
const undoTimers = new Map<string, ReturnType<typeof setTimeout>>();

function clearUndoTimer(id: string): void {
  const handle = undoTimers.get(id);
  if (handle !== undefined) {
    clearTimeout(handle);
    undoTimers.delete(id);
  }
}

function matchesFilter(
  row: DownloadSummaryDto,
  stateSlug: string | null,
  categoryId: string | null,
  queueId: string | null,
): boolean {
  if (stateSlug !== null && row.state_slug !== stateSlug) return false;
  if (categoryId !== null && row.category_id !== categoryId) return false;
  if (queueId !== null && row.queue_id !== queueId) return false;
  return true;
}

function evictTelemetryIds(
  telemetry: Readonly<Record<string, RowTelemetry>>,
  history: Readonly<Record<string, readonly number[]>>,
  ids: Iterable<string>,
): {
  readonly telemetryById: Readonly<Record<string, RowTelemetry>>;
  readonly speedHistoryById: Readonly<Record<string, readonly number[]>>;
} {
  let nextTel: Record<string, RowTelemetry> | null = null;
  let nextHist: Record<string, readonly number[]> | null = null;
  for (const id of ids) {
    if (id in telemetry) {
      nextTel ??= { ...telemetry };
      Reflect.deleteProperty(nextTel, id);
    }
    if (id in history) {
      nextHist ??= { ...history };
      Reflect.deleteProperty(nextHist, id);
    }
  }
  return {
    telemetryById: nextTel ?? telemetry,
    speedHistoryById: nextHist ?? history,
  };
}

export const useDownloadsStore = create<DownloadsState>((set, get) => {
  const scheduleUndoExpiry = (id: string, delayMs: number): void => {
    clearUndoTimer(id);
    if (undoTimersPaused) return;
    const handle = setTimeout(
      () => {
        undoTimers.delete(id);
        set((prev) => ({ undoStack: prev.undoStack.filter((u) => u.id !== id) }));
      },
      Math.max(0, delayMs),
    );
    undoTimers.set(id, handle);
  };

  const runAction = async (fn: () => Promise<void>): Promise<void> => {
    try {
      await fn();
    } catch (err) {
      set({ lastActionError: normalizeApiError(err) });
    }
  };

  return {
    items: [],
    allItems: [],
    selectedId: null,
    activeStateFilter: null,
    activeCategoryFilter: null,
    activeQueueFilter: null,
    searchQuery: "",
    undoStack: [],
    lastActionError: null,
    degradedMode: false,
    telemetryById: {},
    speedHistoryById: {},
    globalSpeedHistory: [0, 0, 0, 0, 0, 0, 0, 0],
    globalActiveBps: 0,
    globalActiveCount: 0,
    stagedQueue: [],
    settings: null,
    freeDiskBytes: null,
    inspectorOpen: false,

    async refresh(): Promise<void> {
      const seq = ++refreshSeq;
      try {
        const { activeStateFilter, activeCategoryFilter, activeQueueFilter, searchQuery } = get();
        const trimmedSearch = searchQuery.trim();
        const hasFilter =
          activeStateFilter !== null || activeCategoryFilter !== null || activeQueueFilter !== null;

        let filteredRows: DownloadSummaryDto[];
        let allRows: DownloadSummaryDto[];

        if (trimmedSearch.length > 0) {
          const [searched, all] = await Promise.all([
            vortexApi.searchDownloads(trimmedSearch),
            vortexApi.listDownloads(),
          ]);
          allRows = all;
          filteredRows = hasFilter
            ? searched.filter((r) =>
                matchesFilter(r, activeStateFilter, activeCategoryFilter, activeQueueFilter),
              )
            : searched;
        } else if (hasFilter) {
          const filter: DownloadFilterDto = {
            ...(activeStateFilter !== null ? { state_slug: activeStateFilter } : {}),
            ...(activeCategoryFilter !== null ? { category_id: activeCategoryFilter } : {}),
            ...(activeQueueFilter !== null ? { queue_id: activeQueueFilter } : {}),
          };
          [filteredRows, allRows] = await Promise.all([
            vortexApi.listDownloads(filter),
            vortexApi.listDownloads(),
          ]);
        } else {
          allRows = await vortexApi.listDownloads();
          filteredRows = allRows;
        }

        if (seq !== refreshSeq) return;

        let activeBps = 0;
        let activeCount = 0;
        for (const r of allRows) {
          if (r.state_slug === "downloading" || r.state_slug === "probing") {
            activeCount += 1;
            activeBps += r.speed_bps;
          }
        }

        set((prev) => ({
          items: filteredRows,
          allItems: allRows,
          selectedId:
            prev.selectedId !== null && filteredRows.some((r) => r.id === prev.selectedId)
              ? prev.selectedId
              : (filteredRows[0]?.id ?? null),
          globalActiveBps: activeBps,
          globalActiveCount: activeCount,
          degradedMode: false,
        }));
      } catch {
        if (seq === refreshSeq) {
          set({ degradedMode: true });
        }
      }
    },

    async refreshStagedQueue(): Promise<readonly StagedDownloadDto[]> {
      try {
        const queue = await vortexApi.listStagedDownloads();
        set({ stagedQueue: queue });
        return queue;
      } catch {
        return get().stagedQueue;
      }
    },

    async loadSettings(): Promise<void> {
      try {
        const cfg = await vortexApi.getSettings();
        set({ settings: cfg });
        await get().refreshFreeDisk(cfg.default_download_dir);
      } catch {
        // Offline boot
      }
    },

    async saveSettings(next: AppConfigDto): Promise<AppConfigDto> {
      const saved = await vortexApi.updateSettings(next);
      set({ settings: saved });
      await get().refreshFreeDisk(saved.default_download_dir);
      return saved;
    },

    async refreshFreeDisk(dir?: string): Promise<void> {
      const target = dir ?? get().settings?.default_download_dir;
      if (target === undefined || target.length === 0) return;
      try {
        const bytes = await vortexApi.getFreeDiskBytes(target);
        set({ freeDiskBytes: bytes });
      } catch {
        // Non-fatal
      }
    },

    async setFilters(patch: FilterPatch): Promise<void> {
      set((prev) => ({
        searchQuery: patch.searchQuery !== undefined ? patch.searchQuery : prev.searchQuery,
        activeStateFilter:
          patch.stateFilter !== undefined ? patch.stateFilter : prev.activeStateFilter,
        activeCategoryFilter:
          patch.categoryFilter !== undefined ? patch.categoryFilter : prev.activeCategoryFilter,
        activeQueueFilter:
          patch.queueFilter !== undefined ? patch.queueFilter : prev.activeQueueFilter,
      }));
      await get().refresh();
    },

    async setSearchQuery(q: string): Promise<void> {
      await get().setFilters({ searchQuery: q });
    },

    async setStateFilter(stateSlug: string | null): Promise<void> {
      await get().setFilters({ stateFilter: stateSlug });
    },

    async setCategoryFilter(catId: string | null): Promise<void> {
      await get().setFilters({ categoryFilter: catId });
    },

    selectDownload(id: string | null): void {
      set({ selectedId: id });
    },

    setInspectorOpen(open: boolean): void {
      set({ inspectorOpen: open });
    },

    applyProgressBatch(batch: readonly ProgressSnapshotDto[]): void {
      if (batch.length === 0) return;

      let needsStructuralRefresh = false;

      set((prev) => {
        const nextTelemetry: Record<string, RowTelemetry> = { ...prev.telemetryById };
        const nextHistory: Record<string, readonly number[]> = { ...prev.speedHistoryById };

        for (const snap of batch) {
          if (TERMINAL_STATES.has(snap.state_slug)) {
            Reflect.deleteProperty(nextTelemetry, snap.download_id);
            Reflect.deleteProperty(nextHistory, snap.download_id);
            needsStructuralRefresh = true;
            continue;
          }

          const existing = prev.telemetryById[snap.download_id];
          if (existing !== undefined && existing.state_slug !== snap.state_slug) {
            needsStructuralRefresh = true;
          }

          nextTelemetry[snap.download_id] = {
            state_slug: snap.state_slug,
            downloaded_bytes: snap.downloaded_bytes,
            total_size: snap.total_size,
            speed_fast_bps: snap.speed_fast_bps,
            speed_slow_bps: snap.speed_slow_bps,
            eta_secs: snap.eta_secs,
            active_workers: snap.active_workers,
            ...(snap.protocol !== null && snap.protocol !== undefined
              ? { protocol: snap.protocol }
              : {}),
            ...(snap.concurrency_mode !== null && snap.concurrency_mode !== undefined
              ? { concurrency_mode: snap.concurrency_mode }
              : {}),
            bins: snap.bins,
          };
          const hist = prev.speedHistoryById[snap.download_id] ?? [];
          nextHistory[snap.download_id] = [...hist.slice(-59), snap.speed_fast_bps];
        }

        let totalActiveBps = 0;
        let totalActiveCount = 0;
        for (const tel of Object.values(nextTelemetry)) {
          if (tel.state_slug === "downloading" || tel.state_slug === "probing") {
            totalActiveCount += 1;
            totalActiveBps += tel.speed_fast_bps;
          }
        }

        return {
          telemetryById: nextTelemetry,
          speedHistoryById: nextHistory,
          globalActiveBps: totalActiveBps,
          globalActiveCount: totalActiveCount,
          globalSpeedHistory: [
            ...prev.globalSpeedHistory.slice(-23),
            totalActiveCount > 0 ? totalActiveBps : 0,
          ],
        };
      });

      if (needsStructuralRefresh && !pendingCoalescedRefresh) {
        pendingCoalescedRefresh = true;
        queueMicrotask(() => {
          pendingCoalescedRefresh = false;
          void get().refresh();
        });
      }
    },

    async togglePauseResumeById(id: string): Promise<void> {
      await runAction(async () => {
        const target =
          get().items.find((i) => i.id === id) ?? get().allItems.find((i) => i.id === id);
        if (target === undefined) return;
        const liveState = get().telemetryById[id]?.state_slug ?? target.state_slug;
        set({ selectedId: id });
        if (liveState === "downloading" || liveState === "probing") {
          await vortexApi.pauseDownload(id);
        } else if (liveState !== "completed") {
          await vortexApi.resumeDownload(id);
        }
        await get().refresh();
      });
    },

    async pauseOrResumeSelected(): Promise<void> {
      const { selectedId } = get();
      if (selectedId === null) return;
      await get().togglePauseResumeById(selectedId);
    },

    async pauseAll(): Promise<void> {
      await runAction(async () => {
        await vortexApi.pauseAll();
        await get().refresh();
      });
    },

    async cancelDownload(id: string, deletePartialFiles = false): Promise<void> {
      await runAction(async () => {
        await vortexApi.cancelDownload(id, deletePartialFiles);
        set((prev) => evictTelemetryIds(prev.telemetryById, prev.speedHistoryById, [id]));
        await get().refresh();
      });
    },

    async removeWithUndo(id: string): Promise<void> {
      await runAction(async () => {
        const existing =
          get().items.find((i) => i.id === id) ?? get().allItems.find((i) => i.id === id);
        if (existing === undefined) return;

        await vortexApi.removeDownload(id, false);
        const now = Date.now();
        const entry: UndoState = {
          id,
          fileName: existing.file_name,
          remainingMs: UNDO_TTL_MS,
          startedAtMs: now,
        };

        set((prev) => {
          const evicted = evictTelemetryIds(prev.telemetryById, prev.speedHistoryById, [id]);
          const nextStack = [entry, ...prev.undoStack.filter((u) => u.id !== id)];
          for (const dropped of nextStack.slice(MAX_UNDO_SLOTS)) {
            clearUndoTimer(dropped.id);
          }
          return {
            items: prev.items.filter((i) => i.id !== id),
            allItems: prev.allItems.filter((i) => i.id !== id),
            ...evicted,
            undoStack: nextStack.slice(0, MAX_UNDO_SLOTS),
          };
        });
        scheduleUndoExpiry(id, UNDO_TTL_MS);
      });
    },

    async removePermanent(ids: readonly string[]): Promise<void> {
      if (ids.length === 0) return;
      await runAction(async () => {
        const idSet = new Set(ids);
        for (const id of idSet) {
          await vortexApi.removeDownload(id, true);
          clearUndoTimer(id);
        }
        set((prev) => {
          const evicted = evictTelemetryIds(prev.telemetryById, prev.speedHistoryById, idSet);
          const nextItems = prev.items.filter((i) => !idSet.has(i.id));
          return {
            items: nextItems,
            allItems: prev.allItems.filter((i) => !idSet.has(i.id)),
            selectedId:
              prev.selectedId !== null && !idSet.has(prev.selectedId)
                ? prev.selectedId
                : (nextItems[0]?.id ?? null),
            undoStack: prev.undoStack.filter((u) => !idSet.has(u.id)),
            ...evicted,
          };
        });
      });
    },

    async undoRemoveById(id: string): Promise<void> {
      await runAction(async () => {
        clearUndoTimer(id);
        await vortexApi.undoRemoveDownload(id);
        set((prev) => ({ undoStack: prev.undoStack.filter((u) => u.id !== id) }));
        await get().refresh();
      });
    },

    async undoLastRemove(): Promise<void> {
      const top = get().undoStack[0];
      if (top === undefined) return;
      await get().undoRemoveById(top.id);
    },

    pauseUndoTimers(): void {
      if (undoTimersPaused) return;
      undoTimersPaused = true;
      const now = Date.now();
      set((prev) => ({
        undoStack: prev.undoStack.map((u) => {
          clearUndoTimer(u.id);
          const elapsed = Math.max(0, now - u.startedAtMs);
          return { ...u, remainingMs: Math.max(500, u.remainingMs - elapsed) };
        }),
      }));
    },

    resumeUndoTimers(): void {
      if (!undoTimersPaused) return;
      undoTimersPaused = false;
      const now = Date.now();
      const updated = get().undoStack.map((u) => ({ ...u, startedAtMs: now }));
      set({ undoStack: updated });
      for (const u of updated) {
        scheduleUndoExpiry(u.id, u.remainingMs);
      }
    },

    dismissActionError(): void {
      set({ lastActionError: null });
    },

    reportActionError(err: unknown): void {
      set({ lastActionError: normalizeApiError(err) });
    },

    async discardStaged(stagedId: string): Promise<void> {
      await runAction(async () => {
        await vortexApi.discardStagedDownload(stagedId);
        set((prev) => ({
          stagedQueue: prev.stagedQueue.filter((s) => s.staged_id !== stagedId),
        }));
      });
    },

    async discardAllStaged(): Promise<void> {
      await runAction(async () => {
        await vortexApi.discardAllStagedDownloads();
        set({ stagedQueue: [] });
      });
    },

    async blockHostAndDiscard(stagedId: string, host: string): Promise<void> {
      await runAction(async () => {
        const updatedCfg = await vortexApi.blockCaptureHost(stagedId, host);
        set({ settings: updatedCfg });
        await get().refreshStagedQueue();
      });
    },

    seedVirtualizationRows(count: number): void {
      const generated: DownloadSummaryDto[] = Array.from({ length: count }, (_, idx) => ({
        id: `0192f3a4-0000-7000-8000-${String(idx).padStart(12, "0")}`,
        file_name: `dataset-shard-${String(idx + 1).padStart(5, "0")}.tar.zst`,
        save_dir: "D:/Downloads/Compressed",
        display_url: `https://mirror.example.org/shards/shard-${idx + 1}.tar.zst`,
        total_size: 104_857_600,
        downloaded_bytes: (idx % 100) * 1_048_576,
        state_slug: idx % 7 === 0 ? "downloading" : "completed",
        speed_bps: idx % 7 === 0 ? 18_874_368 : 0,
        eta_secs: idx % 7 === 0 ? 4 : null,
        active_workers: idx % 7 === 0 ? 8 : 0,
        supports_range: true,
        category_id: "compressed",
        queue_id: "main",
        priority: "normal",
        created_at_ms: 1_764_000_000_000 + idx,
        completed_at_ms: idx % 7 === 0 ? null : 1_764_000_050_000,
        error: null,
      }));
      set({ items: generated, allItems: generated, selectedId: generated[0]?.id ?? null });
    },
  };
});
