/**
 * Browser-Capture Staged Confirmation Queue Zustand Store (`features/capture/captureStore.ts` — `C4-026`).
 *
 * Decoupled from `features/downloads/store.ts` to maintain clean Feature-Sliced Design boundaries.
 */

import { create } from "zustand";
import { vortexApi, type StagedDownloadDto } from "../../bindings/client.js";
import { useDownloadsStore } from "../downloads/index.js";
import { useSettingsStore } from "../settings/index.js";

interface CaptureStoreState {
  readonly stagedQueue: readonly StagedDownloadDto[];
  refreshStagedQueue: () => Promise<readonly StagedDownloadDto[]>;
  discardStaged: (stagedId: string) => Promise<void>;
  discardAllStaged: () => Promise<void>;
  blockHostAndDiscard: (stagedId: string, host: string) => Promise<void>;
}

export const useCaptureStore = create<CaptureStoreState>((set, get) => ({
  stagedQueue: [],

  async refreshStagedQueue(): Promise<readonly StagedDownloadDto[]> {
    try {
      const queue = await vortexApi.listStagedDownloads();
      set({ stagedQueue: queue });
      return queue;
    } catch {
      return get().stagedQueue;
    }
  },

  async discardStaged(stagedId: string): Promise<void> {
    try {
      await vortexApi.discardStagedDownload(stagedId);
      set((prev) => ({
        stagedQueue: prev.stagedQueue.filter((s) => s.staged_id !== stagedId),
      }));
    } catch (err) {
      useDownloadsStore.getState().reportActionError(err);
    }
  },

  async discardAllStaged(): Promise<void> {
    try {
      await vortexApi.discardAllStagedDownloads();
      set({ stagedQueue: [] });
    } catch (err) {
      useDownloadsStore.getState().reportActionError(err);
    }
  },

  async blockHostAndDiscard(stagedId: string, host: string): Promise<void> {
    try {
      const updatedCfg = await vortexApi.blockCaptureHost(stagedId, host);
      useSettingsStore.getState().setSettings(updatedCfg);
      await get().refreshStagedQueue();
    } catch (err) {
      useDownloadsStore.getState().reportActionError(err);
    }
  },
}));
