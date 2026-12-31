/**
 * Browser Capture & Safety Settings Tab (`features/settings/CaptureSettingsTab.tsx` — `C4-025`, `C4-027`).
 */

import { useId } from "react";
import { useTranslation } from "react-i18next";
import { Plus, X } from "lucide-react";
import type { AppConfigDto } from "../../bindings/client.js";
import { clampInt } from "./settingsValidation.js";

const KIB = 1024;

type UpdateDraft = (updater: (prev: AppConfigDto) => AppConfigDto) => void;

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
  const addHostId = useId();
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
        <label htmlFor={addHostId} className="vtx-field-label">
          {t("settings.excludedHosts")}
        </label>
        <div className="vtx-input-group">
          <input
            id={addHostId}
            data-testid="input-add-host"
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
