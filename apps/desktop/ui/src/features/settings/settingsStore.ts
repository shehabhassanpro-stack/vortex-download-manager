/**
 * Settings & Target-Volume Free-Space Zustand Store (`features/settings/settingsStore.ts` — `C4-026`).
 *
 * Decoupled from `features/downloads/store.ts` to maintain clean Feature-Sliced Design boundaries.
 */

import { create } from "zustand";
import { vortexApi, type AppConfigDto } from "../../bindings/client.js";

interface SettingsStoreState {
  readonly settings: AppConfigDto | null;
  readonly freeDiskBytes: number | null;
  setSettings: (cfg: AppConfigDto | null) => void;
  loadSettings: () => Promise<void>;
  saveSettings: (next: AppConfigDto) => Promise<AppConfigDto>;
  refreshFreeDisk: (dir?: string) => Promise<void>;
}

export const useSettingsStore = create<SettingsStoreState>((set, get) => ({
  settings: null,
  freeDiskBytes: null,

  setSettings(cfg: AppConfigDto | null): void {
    set({ settings: cfg });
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
}));
