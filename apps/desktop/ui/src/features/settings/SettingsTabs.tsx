/**
 * Modular Tab Panels (`General`, `Performance`, `Capture`) for `SettingsModal` (`C4-025`).
 */

import { useTranslation } from "react-i18next";
import { FolderOpen, Plus, X } from "lucide-react";
import type { AppConfigDto, ThemePreference } from "../../bindings/client.js";
import { clampInt } from "./settingsValidation.js";

const KIB = 1024;
const MIB = 1024 * 1024;

type UpdateDraft = (updater: (prev: AppConfigDto) => AppConfigDto) => void;

export function GeneralSettingsTab({
  draft,
  updateDraft,
  onPickDefaultDir,
  onPreviewTheme,
  onPreviewLanguage,
}: {
  readonly draft: AppConfigDto;
  readonly updateDraft: UpdateDraft;
  readonly onPickDefaultDir: () => void;
  readonly onPreviewTheme: (theme: ThemePreference) => void;
  readonly onPreviewLanguage: (lang: "ar" | "en") => void;
}) {
  const { t } = useTranslation();

  return (
    <>
      <div className="vtx-field">
        <label htmlFor="vtx-settings-dir" className="vtx-field-label">
          {t("settings.defaultDir")}
        </label>
        <div className="vtx-input-group">
          <input
            id="vtx-settings-dir"
            type="text"
            className="vtx-input vtx-ltr-isolate"
            dir="ltr"
            value={draft.default_download_dir}
            onChange={(e) =>
              updateDraft((prev) => ({ ...prev, default_download_dir: e.target.value }))
            }
          />
          <button type="button" className="vtx-btn" onClick={onPickDefaultDir}>
            <FolderOpen size={15} aria-hidden="true" />
            <span>{t("confirm.browse")}</span>
          </button>
        </div>
      </div>

      <div className="vtx-field">
        <span className="vtx-field-label">{t("settings.themeLabel")}</span>
        <div className="vtx-segmented" role="group" aria-label={t("settings.themeLabel")}>
          {(
            [
              ["system", t("settings.themeSystem")],
              ["dark", t("settings.themeDark")],
              ["light", t("settings.themeLight")],
            ] as const
          ).map(([choice, label]) => (
            <button
              key={choice}
              type="button"
              data-theme-choice={choice}
              aria-pressed={draft.theme === choice}
              className={`vtx-btn ${draft.theme === choice ? "vtx-btn-tab-active" : ""}`}
              onClick={() => {
                onPreviewTheme(choice);
                updateDraft((prev) => ({ ...prev, theme: choice }));
              }}
            >
              {label}
            </button>
          ))}
        </div>
      </div>

      <div className="vtx-field">
        <span className="vtx-field-label">{t("settings.langLabel")}</span>
        <div className="vtx-segmented" role="group" aria-label={t("settings.langLabel")}>
          <button
            type="button"
            aria-pressed={draft.language === "ar"}
            className={`vtx-btn ${draft.language === "ar" ? "vtx-btn-tab-active" : ""}`}
            onClick={() => {
              onPreviewLanguage("ar");
              updateDraft((prev) => ({ ...prev, language: "ar" }));
            }}
          >
            العربية (RTL)
          </button>
          <button
            type="button"
            aria-pressed={draft.language === "en"}
            className={`vtx-btn ${draft.language === "en" ? "vtx-btn-tab-active" : ""}`}
            onClick={() => {
              onPreviewLanguage("en");
              updateDraft((prev) => ({ ...prev, language: "en" }));
            }}
          >
            English (LTR)
          </button>
        </div>
      </div>

      <label className="vtx-checkbox-label">
        <input
          type="checkbox"
          data-testid="setting-warm-webview"
          checked={draft.warm_instant_webview}
          onChange={(e) =>
            updateDraft((prev) => ({ ...prev, warm_instant_webview: e.target.checked }))
          }
        />
        <span>{t("settings.warmWebview")}</span>
      </label>
    </>
  );
}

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

export function CaptureSettingsTab({
  draft,
  hostInput,
  hostError,
  updateDraft,
  onHostInputChange,
  onAddHost,
  onRemoveHost,
}: {
  readonly draft: AppConfigDto;
  readonly hostInput: string;
  readonly hostError: string;
  readonly updateDraft: UpdateDraft;
  readonly onHostInputChange: (val: string) => void;
  readonly onAddHost: () => void;
  readonly onRemoveHost: (host: string) => void;
}) {
  const { t } = useTranslation();
  const captureMinSizeKiB = Math.max(1, Math.round(draft.capture_rules.min_file_size_bytes / KIB));

  return (
    <>
      <label className="vtx-checkbox-label">
        <input
          type="checkbox"
          data-testid="setting-capture-enabled"
          checked={draft.capture_rules.enabled}
          onChange={(e) =>
            updateDraft((prev) => ({
              ...prev,
              capture_rules: { ...prev.capture_rules, enabled: e.target.checked },
            }))
          }
        />
        <span>{t("settings.captureEnabled")}</span>
      </label>

      <label className="vtx-field">
        <span className="vtx-field-label">{t("settings.captureMinSizeKiB")}</span>
        <input
          type="number"
          min={1}
          max={10_485_760}
          className="vtx-input vtx-tabular"
          data-testid="setting-capture-min-size"
          value={captureMinSizeKiB}
          onChange={(e) =>
            updateDraft((prev) => ({
              ...prev,
              capture_rules: {
                ...prev.capture_rules,
                min_file_size_bytes: clampInt(e.target.value, 1, 10_485_760, 1024) * KIB,
              },
            }))
          }
        />
      </label>

      <fieldset className="vtx-radio-group">
        <legend className="vtx-field-label">{t("settings.confirmPolicyLabel")}</legend>
        <label className="vtx-radio-card">
          <input
            type="radio"
            name="confirmPolicy"
            checked={!draft.auto_start_handoff}
            onChange={() => updateDraft((prev) => ({ ...prev, auto_start_handoff: false }))}
          />
          <span>{t("settings.confirmAlways")}</span>
        </label>
        <label className="vtx-radio-card">
          <input
            type="radio"
            name="confirmPolicy"
            checked={draft.auto_start_handoff}
            onChange={() => updateDraft((prev) => ({ ...prev, auto_start_handoff: true }))}
          />
          <span>{t("settings.confirmAutoSafe")}</span>
        </label>
      </fieldset>

      <label className="vtx-checkbox-label">
        <input
          type="checkbox"
          checked={draft.capture_rules.capture_in_incognito}
          onChange={(e) =>
            updateDraft((prev) => ({
              ...prev,
              capture_rules: { ...prev.capture_rules, capture_in_incognito: e.target.checked },
            }))
          }
        />
        <span>{t("settings.captureIncognito")}</span>
      </label>

      <label className="vtx-checkbox-label">
        <input
          type="checkbox"
          checked={draft.clipboard_monitor_enabled}
          onChange={(e) =>
            updateDraft((prev) => ({ ...prev, clipboard_monitor_enabled: e.target.checked }))
          }
        />
        <span>{t("settings.clipboardMonitor")}</span>
      </label>

      <label className="vtx-checkbox-label">
        <input
          type="checkbox"
          data-testid="setting-allow-private-net"
          checked={draft.allow_private_network}
          onChange={(e) =>
            updateDraft((prev) => ({ ...prev, allow_private_network: e.target.checked }))
          }
        />
        <span>{t("settings.allowPrivateNetwork")}</span>
      </label>

      <div className="vtx-field">
        <label htmlFor="vtx-add-host" className="vtx-field-label">
          {t("settings.excludedHosts")}
        </label>
        <div className="vtx-input-group">
          <input
            id="vtx-add-host"
            type="text"
            className="vtx-input vtx-ltr-isolate"
            dir="ltr"
            placeholder={t("settings.excludedPlaceholder")}
            value={hostInput}
            onChange={(e) => onHostInputChange(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") {
                e.preventDefault();
                onAddHost();
              }
            }}
          />
          <button type="button" className="vtx-btn" onClick={onAddHost}>
            <Plus size={14} aria-hidden="true" />
            <span>{t("settings.addHost")}</span>
          </button>
        </div>

        {hostError.length > 0 && (
          <div role="alert" className="vtx-inline-error">
            {hostError}
          </div>
        )}

        <div className="vtx-chip-list">
          {draft.capture_rules.excluded_hosts.map((host) => (
            <span key={host} className="vtx-chip vtx-ltr-isolate" dir="ltr">
              {host}
              <button
                type="button"
                className="vtx-chip-remove"
                aria-label={`${t("settings.removeHost")} ${host}`}
                onClick={() => onRemoveHost(host)}
              >
                <X size={12} aria-hidden="true" />
              </button>
            </span>
          ))}
        </div>
      </div>
    </>
  );
}
