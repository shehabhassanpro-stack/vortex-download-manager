/**
 * General & Folders Settings Tab (`features/settings/GeneralSettingsTab.tsx` — `C4-025`, `C4-027`).
 */

import { useId } from "react";
import { useTranslation } from "react-i18next";
import type { AppConfigDto, ThemePreference } from "../../bindings/client.js";
import { IconFolderOpen } from "../../shared/ui/icons.js";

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
  const settingsDirId = useId();

  return (
    <>
      <div className="vtx-field">
        <label htmlFor={settingsDirId} className="vtx-field-label">
          {t("settings.defaultDir")}
        </label>
        <div className="vtx-input-group">
          <input
            id={settingsDirId}
            type="text"
            className="vtx-input vtx-ltr-isolate"
            dir="ltr"
            value={draft.default_download_dir}
            onChange={(e) =>
              updateDraft((prev) => ({ ...prev, default_download_dir: e.target.value }))
            }
          />
          <button type="button" className="vtx-btn" onClick={onPickDefaultDir}>
            <IconFolderOpen size={15} />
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
