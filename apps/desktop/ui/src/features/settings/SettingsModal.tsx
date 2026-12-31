/**
 * Native Settings Modal (`P1.5-T10`, `C4-025` / `W4-R4-14`).
 *
 * - Previews theme/language locally and rolls back cleanly on Cancel / Escape if unsaved.
 * - Supports `"system"` + `"dark"` + `"light"` themes and all `9` previously missing `AppConfig`
 *   fields via modular `GeneralSettingsTab`, `PerformanceSettingsTab`, and `CaptureSettingsTab`.
 * - Validates/normalizes excluded hostnames, implements WAI-ARIA `tablist`/`tab`/`tabpanel`,
 *   traps keyboard focus, and uses zero JSX `style={{...}}` attributes.
 */

import { useCallback, useEffect, useId, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { Check, FolderOpen, Gauge, Shield, SlidersHorizontal, X } from "lucide-react";
import {
  normalizeApiError,
  vortexApi,
  type AppConfigDto,
  type ThemePreference,
} from "../../bindings/client.js";
import { useFocusTrap } from "../../shared/ui/useFocusTrap.js";
import { CaptureSettingsTab } from "./CaptureSettingsTab.js";
import { GeneralSettingsTab } from "./GeneralSettingsTab.js";
import { PerformanceSettingsTab } from "./PerformanceSettingsTab.js";
import { normalizeAndValidateHost } from "./settingsValidation.js";

interface SettingsModalProps {
  readonly config: AppConfigDto;
  readonly theme: ThemePreference;
  readonly onChangeTheme: (theme: ThemePreference) => void;
  readonly onChangeLanguage: (lang: "ar" | "en") => void;
  readonly onSave: (next: AppConfigDto) => Promise<void>;
  readonly onClose: () => void;
}

type SettingsTab = "general" | "performance" | "capture";

export function SettingsModal({
  config,
  theme,
  onChangeTheme,
  onChangeLanguage,
  onSave,
  onClose,
}: SettingsModalProps) {
  const { t, i18n } = useTranslation();
  const [tab, setTab] = useState<SettingsTab>("general");
  const [draft, setDraft] = useState<AppConfigDto>(config);
  const [isDirty, setIsDirty] = useState(false);
  const [hostInput, setHostInput] = useState("");
  const [hostError, setHostError] = useState("");
  const [saveError, setSaveError] = useState("");
  const [saving, setSaving] = useState(false);
  const [savedNotice, setSavedNotice] = useState(false);

  const dialogRef = useRef<HTMLDivElement | null>(null);
  const initialThemeRef = useRef<ThemePreference>(theme);
  const initialLangRef = useRef<"ar" | "en">(i18n.language === "ar" ? "ar" : "en");
  const savedTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const headingId = useId();
  const tabBaseId = useId();

  useEffect(() => {
    if (!isDirty) setDraft(config);
  }, [config, isDirty]);

  useEffect(() => {
    return () => {
      if (savedTimerRef.current !== null) {
        clearTimeout(savedTimerRef.current);
        savedTimerRef.current = null;
      }
    };
  }, []);

  const updateDraft = useCallback((updater: (prev: AppConfigDto) => AppConfigDto): void => {
    setIsDirty(true);
    setSaveError("");
    setDraft(updater);
  }, []);

  const handleCancelClose = useCallback((): void => {
    onChangeTheme(initialThemeRef.current);
    onChangeLanguage(initialLangRef.current);
    onClose();
  }, [onChangeLanguage, onChangeTheme, onClose]);

  useFocusTrap({
    active: true,
    containerRef: dialogRef,
    onEscape: handleCancelClose,
  });

  const handlePickDefaultDir = async (): Promise<void> => {
    try {
      const picked = await vortexApi.pickFolder(draft.default_download_dir);
      if (picked !== null && picked.length > 0) {
        updateDraft((prev) => ({ ...prev, default_download_dir: picked }));
      }
    } catch (err) {
      const apiErr = normalizeApiError(err);
      setSaveError(
        t(apiErr.userMessageKey, {
          replace: apiErr.messageParams,
          defaultValue: t("settings.saveError"),
        }),
      );
    }
  };

  const handleAddHost = (): void => {
    const normalized = normalizeAndValidateHost(hostInput);
    if (normalized === null) {
      setHostError(t("settings.invalidHostError"));
      return;
    }
    setHostError("");
    if (!draft.capture_rules.excluded_hosts.includes(normalized)) {
      updateDraft((prev) => ({
        ...prev,
        capture_rules: {
          ...prev.capture_rules,
          excluded_hosts: [...prev.capture_rules.excluded_hosts, normalized],
        },
      }));
    }
    setHostInput("");
  };

  const handleRemoveHost = (host: string): void => {
    updateDraft((prev) => ({
      ...prev,
      capture_rules: {
        ...prev.capture_rules,
        excluded_hosts: prev.capture_rules.excluded_hosts.filter((h) => h !== host),
      },
    }));
  };

  const handleSubmit = async (): Promise<void> => {
    if (saving) return;
    setSaving(true);
    setSaveError("");
    try {
      await onSave(draft);
      initialThemeRef.current = draft.theme;
      initialLangRef.current = draft.language === "ar" ? "ar" : "en";
      setIsDirty(false);
      setSavedNotice(true);
      if (savedTimerRef.current !== null) clearTimeout(savedTimerRef.current);
      savedTimerRef.current = setTimeout(() => {
        savedTimerRef.current = null;
        setSavedNotice(false);
      }, 2500);
    } catch (err) {
      const apiErr = normalizeApiError(err);
      setSaveError(
        t(apiErr.userMessageKey, {
          replace: apiErr.messageParams,
          defaultValue: apiErr.technicalDetail || t("settings.saveError"),
        }),
      );
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="vtx-modal-scrim">
      <div
        ref={dialogRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby={headingId}
        className="vtx-settings-card"
      >
        <header className="vtx-confirm-header">
          <div className="vtx-confirm-title-group">
            <SlidersHorizontal size={18} aria-hidden="true" />
            <h2 id={headingId} className="vtx-confirm-heading">
              {t("settings.title")}
            </h2>
          </div>
          <button
            type="button"
            className="vtx-icon-btn"
            aria-label={t("settings.close")}
            onClick={handleCancelClose}
          >
            <X size={16} aria-hidden="true" />
          </button>
        </header>

        <div className="vtx-settings-layout">
          <div
            role="tablist"
            aria-orientation="vertical"
            aria-label={t("settings.title")}
            className="vtx-settings-rail"
          >
            {(
              [
                ["general", t("settings.general"), FolderOpen],
                ["performance", t("settings.performance"), Gauge],
                ["capture", t("settings.capture"), Shield],
              ] as const
            ).map(([key, label, Icon]) => {
              const selected = tab === key;
              return (
                <button
                  key={key}
                  id={`${tabBaseId}-tab-${key}`}
                  type="button"
                  role="tab"
                  aria-selected={selected}
                  aria-controls={`${tabBaseId}-panel-${key}`}
                  className={`vtx-nav-item ${selected ? "vtx-nav-item-active" : ""}`}
                  onClick={() => setTab(key)}
                >
                  <span className="vtx-nav-label">
                    <Icon size={15} aria-hidden="true" />
                    <span>{label}</span>
                  </span>
                </button>
              );
            })}
          </div>

          <div
            id={`${tabBaseId}-panel-${tab}`}
            role="tabpanel"
            aria-labelledby={`${tabBaseId}-tab-${tab}`}
            className="vtx-settings-content"
          >
            {tab === "general" && (
              <GeneralSettingsTab
                draft={draft}
                updateDraft={updateDraft}
                onPickDefaultDir={() => void handlePickDefaultDir()}
                onPreviewTheme={onChangeTheme}
                onPreviewLanguage={onChangeLanguage}
              />
            )}

            {tab === "performance" && (
              <PerformanceSettingsTab draft={draft} updateDraft={updateDraft} />
            )}

            {tab === "capture" && (
              <CaptureSettingsTab
                draft={draft}
                hostInput={hostInput}
                hostError={hostError}
                updateDraft={updateDraft}
                onHostInputChange={(val) => {
                  setHostInput(val);
                  if (hostError.length > 0) setHostError("");
                }}
                onAddHost={handleAddHost}
                onRemoveHost={handleRemoveHost}
              />
            )}

            {saveError.length > 0 && (
              <div role="alert" className="vtx-inline-error">
                {saveError}
              </div>
            )}
          </div>
        </div>

        <footer className="vtx-confirm-footer">
          <div role="status" aria-live="polite" className="vtx-saved-notice">
            {savedNotice && (
              <span className="vtx-inline-gap-sm">
                <Check size={14} aria-hidden="true" /> {t("settings.savedToast")}
              </span>
            )}
          </div>
          <div className="vtx-confirm-footer-end">
            <button type="button" className="vtx-btn" onClick={handleCancelClose}>
              {t("settings.close")}
            </button>
            <button
              type="button"
              className="vtx-btn vtx-btn-primary"
              disabled={saving}
              onClick={() => void handleSubmit()}
            >
              <Check size={14} aria-hidden="true" />
              <span>{t("settings.save")}</span>
            </button>
          </div>
        </footer>
      </div>
    </div>
  );
}
