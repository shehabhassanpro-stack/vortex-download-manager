/**
 * Performance & Connections Settings Tab (`features/settings/PerformanceSettingsTab.tsx` — `C4-025`, `C4-026`).
 */

import { useTranslation } from "react-i18next";
import type { AppConfigDto } from "../../bindings/client.js";
import { clampInt } from "./settingsValidation.js";

const KIB = 1024;
const MIB = 1024 * 1024;

type UpdateDraft = (updater: (prev: AppConfigDto) => AppConfigDto) => void;

export function PerformanceSettingsTab({
  draft,
  updateDraft,
}: {
  readonly draft: AppConfigDto;
  readonly updateDraft: UpdateDraft;
}) {
  const { t } = useTranslation();
  const speedLimitKiB =
    draft.global_speed_limit_bps !== null ? Math.round(draft.global_speed_limit_bps / KIB) : "";
  const minFreeDiskMiB = Math.max(64, Math.round(draft.min_free_disk_bytes / MIB));

  return (
    <>
      <label className="vtx-field">
        <span className="vtx-field-label">
          {t("settings.maxConnections")}:{" "}
          <strong className="vtx-tabular">{draft.max_connections_per_download}</strong>
        </span>
        <input
          type="range"
          min={1}
          max={32}
          value={draft.max_connections_per_download}
          onChange={(e) =>
            updateDraft((prev) => ({
              ...prev,
              max_connections_per_download: clampInt(e.target.value, 1, 32, 8),
            }))
          }
        />
      </label>

      <label className="vtx-field">
        <span className="vtx-field-label">
          {t("settings.maxConcurrent")}:{" "}
          <strong className="vtx-tabular">{draft.max_concurrent_downloads}</strong>
        </span>
        <input
          type="range"
          min={1}
          max={16}
          value={draft.max_concurrent_downloads}
          onChange={(e) =>
            updateDraft((prev) => ({
              ...prev,
              max_concurrent_downloads: clampInt(e.target.value, 1, 16, 3),
            }))
          }
        />
      </label>

      <div className="vtx-settings-grid-2">
        <label className="vtx-field">
          <span className="vtx-field-label">{t("settings.globalSpeedLimit")}</span>
          <input
            type="number"
            min={0}
            className="vtx-input vtx-tabular"
            data-testid="setting-global-speed-limit"
            placeholder={t("settings.globalSpeedUnlimited")}
            value={speedLimitKiB}
            onChange={(e) => {
              const raw = e.target.value.trim();
              if (raw.length === 0) {
                updateDraft((prev) => ({ ...prev, global_speed_limit_bps: null }));
                return;
              }
              const kibVal = Number.parseInt(raw, 10);
              updateDraft((prev) => ({
                ...prev,
                global_speed_limit_bps: Number.isFinite(kibVal) && kibVal > 0 ? kibVal * KIB : null,
              }));
            }}
          />
        </label>

        <label className="vtx-field">
          <span className="vtx-field-label">{t("settings.minFreeDiskMiB")}</span>
          <input
            type="number"
            min={64}
            max={1_048_576}
            className="vtx-input vtx-tabular"
            data-testid="setting-min-free-disk"
            value={minFreeDiskMiB}
            onChange={(e) =>
              updateDraft((prev) => ({
                ...prev,
                min_free_disk_bytes: clampInt(e.target.value, 64, 1_048_576, 256) * MIB,
              }))
            }
          />
        </label>

        <label className="vtx-field">
          <span className="vtx-field-label">{t("settings.checkpointIntervalSecs")}</span>
          <input
            type="number"
            min={5}
            max={120}
            className="vtx-input vtx-tabular"
            data-testid="setting-checkpoint-secs"
            value={draft.checkpoint_interval_secs}
            onChange={(e) =>
              updateDraft((prev) => ({
                ...prev,
                checkpoint_interval_secs: clampInt(e.target.value, 5, 120, 20),
              }))
            }
          />
        </label>

        <label className="vtx-field">
          <span className="vtx-field-label">{t("settings.idleTimeoutSecs")}</span>
          <input
            type="number"
            min={5}
            max={300}
            className="vtx-input vtx-tabular"
            data-testid="setting-idle-timeout"
            value={draft.idle_timeout_secs}
            onChange={(e) =>
              updateDraft((prev) => ({
                ...prev,
                idle_timeout_secs: clampInt(e.target.value, 5, 300, 30),
              }))
            }
          />
        </label>

        <label className="vtx-field">
          <span className="vtx-field-label">{t("settings.maxRetries")}</span>
          <input
            type="number"
            min={0}
            max={50}
            className="vtx-input vtx-tabular"
            data-testid="setting-max-retries"
            value={draft.max_retries}
            onChange={(e) =>
              updateDraft((prev) => ({
                ...prev,
                max_retries: clampInt(e.target.value, 0, 50, 10),
              }))
            }
          />
        </label>
      </div>

      <label className="vtx-checkbox-label">
        <input
          type="checkbox"
          checked={draft.auto_scale_connections}
          onChange={(e) =>
            updateDraft((prev) => ({ ...prev, auto_scale_connections: e.target.checked }))
          }
        />
        <span>{t("settings.autoScaleConnections")}</span>
      </label>

      <label className="vtx-checkbox-label">
        <input
          type="checkbox"
          checked={draft.enable_http2}
          onChange={(e) => updateDraft((prev) => ({ ...prev, enable_http2: e.target.checked }))}
        />
        <span>{t("settings.enableHttp2")}</span>
      </label>

      <label className="vtx-checkbox-label">
        <input
          type="checkbox"
          data-testid="setting-pause-metered"
          checked={draft.pause_on_metered_network}
          onChange={(e) =>
            updateDraft((prev) => ({ ...prev, pause_on_metered_network: e.target.checked }))
          }
        />
        <span>{t("settings.pauseOnMetered")}</span>
      </label>

      <label className="vtx-checkbox-label">
        <input
          type="checkbox"
          checked={draft.prevent_sleep_while_active}
          onChange={(e) =>
            updateDraft((prev) => ({ ...prev, prevent_sleep_while_active: e.target.checked }))
          }
        />
        <span>{t("settings.preventSleep")}</span>
      </label>
    </>
  );
}
