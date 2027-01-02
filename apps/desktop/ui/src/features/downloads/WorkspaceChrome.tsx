/**
 * Top Command Bar & Navigation Sidebar for Main Workspace Shell (`App.tsx` size-gate hygiene).
 */

import type { RefObject } from "react";
import { useTranslation } from "react-i18next";
import type { AppConfigDto } from "../../bindings/client.js";
import { formatBytes } from "../../shared/lib/format.js";
import {
  IconAlertTriangle,
  IconCheckCircle,
  IconDownload,
  IconFileArchive,
  IconFileAudio,
  IconFileDoc,
  IconFileImage,
  IconFileProgram,
  IconFileVideo,
  IconHardDrive,
  IconLayers,
  IconMoon,
  IconPause,
  IconPauseCircle,
  IconPlus,
  IconPulse,
  IconSearch,
  IconSettings,
  IconShieldCheck,
  IconSun,
} from "../../shared/ui/icons.js";
import { TopBarBrandTelemetry } from "./TopBarTelemetryPill.js";

export interface WorkspaceHeaderProps {
  readonly searchInputRef: RefObject<HTMLInputElement | null>;
  readonly searchInput: string;
  readonly activeCount: number;
  readonly inspectorOpen: boolean;
  readonly activeModal: "none" | "settings" | "diagnostics";
  readonly resolvedTheme: "dark" | "light";
  readonly onSearchChange: (val: string) => void;
  readonly onOpenManualAdd: () => void;
  readonly onPauseAll: () => void;
  readonly onToggleInspector: () => void;
  readonly onToggleDiagnostics: () => void;
  readonly onToggleSettings: () => void;
  readonly onToggleTheme: () => void;
  readonly onToggleLang: () => void;
}

export function WorkspaceHeader({
  searchInputRef,
  searchInput,
  activeCount,
  inspectorOpen,
  activeModal,
  resolvedTheme,
  onSearchChange,
  onOpenManualAdd,
  onPauseAll,
  onToggleInspector,
  onToggleDiagnostics,
  onToggleSettings,
  onToggleTheme,
  onToggleLang,
}: WorkspaceHeaderProps) {
  const { t } = useTranslation();

  return (
    <header className="vtx-command-bar">
      <TopBarBrandTelemetry />

      <div className="vtx-command-actions">
        <div className="vtx-search-box">
          <IconSearch size={15} className="vtx-search-icon" />
          <input
            ref={searchInputRef}
            type="search"
            className="vtx-search-input"
            value={searchInput}
            onChange={(ev) => onSearchChange(ev.target.value)}
            placeholder={t("toolbar.searchPlaceholder")}
            aria-label={t("toolbar.searchPlaceholder")}
          />
        </div>

        <button
          type="button"
          className="vtx-btn vtx-btn-primary"
          data-testid="btn-add-url"
          onClick={onOpenManualAdd}
        >
          <IconPlus size={15} />
          <span>{t("toolbar.addUrl")}</span>
        </button>

        {activeCount > 0 && (
          <button
            type="button"
            className="vtx-btn"
            title={t("toolbar.pauseAll")}
            onClick={onPauseAll}
          >
            <IconPauseCircle size={15} />
            <span>{t("toolbar.pauseAll")}</span>
          </button>
        )}

        <button
          type="button"
          className={`vtx-icon-btn ${inspectorOpen ? "vtx-icon-btn-active" : ""}`}
          title={t("nav.progress")}
          aria-label={t("nav.progress")}
          onClick={onToggleInspector}
        >
          <IconPulse size={16} />
        </button>

        <button
          type="button"
          className={`vtx-icon-btn ${activeModal === "diagnostics" ? "vtx-icon-btn-active" : ""}`}
          title={t("nav.diagnostics")}
          aria-label={t("nav.diagnostics")}
          onClick={onToggleDiagnostics}
        >
          <IconShieldCheck size={16} />
        </button>

        <button
          type="button"
          className={`vtx-icon-btn ${activeModal === "settings" ? "vtx-icon-btn-active" : ""}`}
          title={t("nav.settings")}
          aria-label={t("nav.settings")}
          onClick={onToggleSettings}
        >
          <IconSettings size={16} />
        </button>

        <button
          type="button"
          className="vtx-icon-btn"
          title={
            resolvedTheme === "dark" ? t("toolbar.switchThemeLight") : t("toolbar.switchThemeDark")
          }
          aria-label={
            resolvedTheme === "dark" ? t("toolbar.switchThemeLight") : t("toolbar.switchThemeDark")
          }
          onClick={onToggleTheme}
        >
          {resolvedTheme === "dark" ? <IconSun size={16} /> : <IconMoon size={16} />}
        </button>

        <button type="button" className="vtx-btn vtx-lang-btn" onClick={onToggleLang}>
          {t("toolbar.switchLang")}
        </button>
      </div>
    </header>
  );
}

export interface WorkspaceSidebarProps {
  readonly activeStateFilter: string | null;
  readonly activeCategoryFilter: string | null;
  readonly counts: {
    readonly byState: Readonly<Record<string, number>>;
    readonly byCat: Readonly<Record<string, number>>;
  };
  readonly freeDiskBytes: number | null;
  readonly settings: AppConfigDto | null;
  readonly onSelectState: (slug: string | null) => void;
  readonly onSelectCategory: (catId: string | null) => void;
}

export function WorkspaceSidebar({
  activeStateFilter,
  activeCategoryFilter,
  counts,
  freeDiskBytes,
  settings,
  onSelectState,
  onSelectCategory,
}: WorkspaceSidebarProps) {
  const { t } = useTranslation();

  return (
    <aside className="vtx-nav-rail" aria-label={t("nav.categories")}>
      <div className="vtx-nav-section-label">{t("nav.statusSection")}</div>

      {(
        [
          [null, t("nav.all"), IconLayers, counts.byState["all"] ?? 0],
          ["downloading", t("nav.downloading"), IconDownload, counts.byState["downloading"] ?? 0],
          ["completed", t("nav.completed"), IconCheckCircle, counts.byState["completed"] ?? 0],
          ["paused", t("nav.paused"), IconPause, counts.byState["paused"] ?? 0],
          [
            "needs_attention",
            t("nav.needs_attention"),
            IconAlertTriangle,
            counts.byState["needs_attention"] ?? 0,
          ],
        ] as const
      ).map(([slug, label, Icon, count]) => {
        const active = activeStateFilter === slug && activeCategoryFilter === null;
        return (
          <button
            key={slug ?? "all"}
            type="button"
            className={`vtx-nav-item ${active ? "vtx-nav-item-active" : ""}`}
            onClick={() => onSelectState(slug)}
          >
            <span className="vtx-nav-label">
              <Icon size={15} />
              <span>{label}</span>
            </span>
            <span className="vtx-nav-count vtx-tabular">{count}</span>
          </button>
        );
      })}

      <div className="vtx-nav-divider" />
      <div className="vtx-nav-section-label">{t("nav.categories")}</div>

      {(
        [
          ["video", t("nav.cat_video"), IconFileVideo],
          ["audio", t("nav.cat_audio"), IconFileAudio],
          ["compressed", t("nav.cat_compressed"), IconFileArchive],
          ["programs", t("nav.cat_programs"), IconFileProgram],
          ["documents", t("nav.cat_documents"), IconFileDoc],
          ["images", t("nav.cat_images"), IconFileImage],
        ] as const
      ).map(([catId, label, Icon]) => {
        const active = activeCategoryFilter === catId;
        const count = counts.byCat[catId] ?? 0;
        return (
          <button
            key={catId}
            type="button"
            className={`vtx-nav-item ${active ? "vtx-nav-item-active" : ""}`}
            onClick={() => onSelectCategory(active ? null : catId)}
          >
            <span className="vtx-nav-label">
              <Icon size={15} />
              <span>{label}</span>
            </span>
            {count > 0 && <span className="vtx-nav-count vtx-tabular">{count}</span>}
          </button>
        );
      })}

      <div className="vtx-storage-card">
        <div className="vtx-storage-head">
          <IconHardDrive size={14} />
          <span>{t("nav.storageLabel")}</span>
        </div>
        <strong className="vtx-storage-value vtx-tabular">
          {freeDiskBytes !== null ? formatBytes(freeDiskBytes) : "—"}
        </strong>
        {settings !== null && (
          <div
            className="vtx-storage-path vtx-ltr-isolate"
            dir="ltr"
            title={settings.default_download_dir}
          >
            {settings.default_download_dir}
          </div>
        )}
      </div>
    </aside>
  );
}
