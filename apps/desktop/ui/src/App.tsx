/**
 * Root Application Shell (`apps/desktop/ui/src/App.tsx`).
 *
 * - Zero `10 Hz` telemetry subscriptions at root (`<TopBarBrandTelemetry />`, `<DownloadGridRow />`,
 *   and `<LiveInspectorDrawer />` subscribe exclusively via leaf Zustand selectors — `C4-020`).
 * - `<StrictMode>`-safe event lifecycle, cold-boot `takePendingOpenUrls()` drain, `StateResyncRequired`
 *   resync, and explicit `?mode=confirm` loading skeleton (`C4-019`).
 * - `TH-23` `ExecutableLaunchDialog` wiring (`confirmHighRisk: true`) and `UX-M11` `Shift+Delete`.
 */

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import {
  vortexApi,
  type ClipboardUrlDetectedDto,
  type DownloadSummaryDto,
  type PostActionCountdownDto,
  type ThemePreference,
} from "./bindings/client.js";
import { ClipboardBanner } from "./features/capture/ClipboardBanner.js";
import { SmartConfirmModal } from "./features/capture/SmartConfirmModal.js";
import { DiagnosticsPanel } from "./features/diagnostics/DiagnosticsPanel.js";
import { VirtualizedDownloadsTable } from "./features/downloads/VirtualizedDownloadsTable.js";
import { WorkspaceHeader, WorkspaceSidebar } from "./features/downloads/WorkspaceChrome.js";
import {
  ActionErrorToast,
  PermanentDeleteDialog,
  PostActionBanner,
  UndoToastStack,
} from "./features/downloads/WorkspaceDialogs.js";
import { useDownloadsStore } from "./features/downloads/store.js";
import { useCoreEvents } from "./features/downloads/useCoreEvents.js";
import {
  syncBootPrefsStorage,
  useResolvedTheme,
  useWorkspaceShortcuts,
} from "./features/downloads/useWorkspaceShortcuts.js";
import { LiveInspectorDrawer } from "./features/progress/LiveInspectorDrawer.js";
import { SettingsModal } from "./features/settings/SettingsModal.js";
import { ensureI18n } from "./shared/i18n/index.js";
import { ExecutableLaunchDialog } from "./shared/security/ExecutableLaunchDialog.js";
import { isExecutableFilename } from "./shared/security/executable-policy.js";
import { VortexErrorBoundary } from "./shared/ui/ErrorBoundaries.js";
import { VortexLogo } from "./shared/ui/VortexLogo.js";
import { DegradedModeBanner } from "./shared/ui/VtxErrorCard.js";

ensureI18n();

type ActiveModal = "none" | "settings" | "diagnostics";
type ConfirmBootState = "loading" | "staged" | "manual";

const DROP_URL_RE = /^(?:https?|ftps?):\/\//i;

function readConfirmParams(): { readonly confirmMode: boolean; readonly forceManual: boolean } {
  if (typeof window === "undefined") {
    return { confirmMode: false, forceManual: false };
  }
  const params = new URLSearchParams(window.location.search);
  return {
    confirmMode: params.get("mode") === "confirm",
    forceManual: params.get("manual") === "1",
  };
}

export function App() {
  const { t, i18n } = useTranslation();
  const { confirmMode: isConfirmPopupMode, forceManual } = useMemo(() => readConfirmParams(), []);

  const [themePref, setThemePref] = useState<ThemePreference>("dark");
  const resolvedTheme = useResolvedTheme(themePref);
  const [activeModal, setActiveModal] = useState<ActiveModal>("none");
  const [diagAutoPreview, setDiagAutoPreview] = useState(false);
  const [manualAddOpen, setManualAddOpen] = useState(false);
  const [droppedUrl, setDroppedUrl] = useState("");
  const [mediaClipboardNotice, setMediaClipboardNotice] = useState<ClipboardUrlDetectedDto | null>(
    null,
  );
  const [clipboardNotice, setClipboardNotice] = useState<ClipboardUrlDetectedDto | null>(null);
  const [postActionCountdown, setPostActionCountdown] = useState<PostActionCountdownDto | null>(
    null,
  );
  const [linkRefreshRequest, setLinkRefreshRequest] = useState<{
    readonly downloadId: string;
    readonly nonce: number;
  } | null>(null);
  const [isDraggingOver, setIsDraggingOver] = useState(false);
  const [pendingExecOpen, setPendingExecOpen] = useState<DownloadSummaryDto | null>(null);
  const [pendingPermDelete, setPendingPermDelete] = useState<readonly DownloadSummaryDto[]>([]);
  const [selectedIds, setSelectedIds] = useState<ReadonlySet<string>>(() => new Set());
  const [searchInput, setSearchInput] = useState("");
  const [confirmBootState, setConfirmBootState] = useState<ConfirmBootState>(
    forceManual ? "manual" : "loading",
  );
  const [sawStagedInPopup, setSawStagedInPopup] = useState(false);

  const searchInputRef = useRef<HTMLInputElement | null>(null);
  const dragDepthRef = useRef(0);
  const dismissedClipboardUrlRef = useRef<string | null>(null);
  const confirmOpenRef = useRef(false);

  const items = useDownloadsStore((s) => s.items);
  const allItems = useDownloadsStore((s) => s.allItems);
  const selectedId = useDownloadsStore((s) => s.selectedId);
  const activeStateFilter = useDownloadsStore((s) => s.activeStateFilter);
  const activeCategoryFilter = useDownloadsStore((s) => s.activeCategoryFilter);
  const undoStack = useDownloadsStore((s) => s.undoStack);
  const lastActionError = useDownloadsStore((s) => s.lastActionError);
  const degradedMode = useDownloadsStore((s) => s.degradedMode);
  const stagedQueue = useDownloadsStore((s) => s.stagedQueue);
  const settings = useDownloadsStore((s) => s.settings);
  const freeDiskBytes = useDownloadsStore((s) => s.freeDiskBytes);
  const inspectorOpen = useDownloadsStore((s) => s.inspectorOpen);

  const refresh = useDownloadsStore((s) => s.refresh);
  const refreshStagedQueue = useDownloadsStore((s) => s.refreshStagedQueue);
  const saveSettings = useDownloadsStore((s) => s.saveSettings);
  const setFilters = useDownloadsStore((s) => s.setFilters);
  const selectDownload = useDownloadsStore((s) => s.selectDownload);
  const setInspectorOpen = useDownloadsStore((s) => s.setInspectorOpen);
  const togglePauseResumeById = useDownloadsStore((s) => s.togglePauseResumeById);
  const pauseOrResumeSelected = useDownloadsStore((s) => s.pauseOrResumeSelected);
  const pauseAll = useDownloadsStore((s) => s.pauseAll);
  const removeWithUndo = useDownloadsStore((s) => s.removeWithUndo);
  const removePermanent = useDownloadsStore((s) => s.removePermanent);
  const undoRemoveById = useDownloadsStore((s) => s.undoRemoveById);
  const pauseUndoTimers = useDownloadsStore((s) => s.pauseUndoTimers);
  const resumeUndoTimers = useDownloadsStore((s) => s.resumeUndoTimers);
  const dismissActionError = useDownloadsStore((s) => s.dismissActionError);
  const reportActionError = useDownloadsStore((s) => s.reportActionError);
  const discardStaged = useDownloadsStore((s) => s.discardStaged);
  const discardAllStaged = useDownloadsStore((s) => s.discardAllStaged);
  const blockHostAndDiscard = useDownloadsStore((s) => s.blockHostAndDiscard);

  const isAr = i18n.language === "ar";
  const showConfirmModal = manualAddOpen || stagedQueue.length > 0;
  confirmOpenRef.current = showConfirmModal;

  useEffect(() => {
    document.documentElement.lang = isAr ? "ar" : "en";
    document.documentElement.dir = isAr ? "rtl" : "ltr";
    document.documentElement.setAttribute("data-theme", resolvedTheme);
  }, [isAr, resolvedTheme]);

  useCoreEvents({
    isConfirmPopupMode,
    onIncomingUrl: (incoming) => {
      setMediaClipboardNotice(null);
      setDroppedUrl(incoming);
      setManualAddOpen(true);
    },
    onClipboardDetected: (payload) => {
      if (confirmOpenRef.current) return;
      if (dismissedClipboardUrlRef.current === payload.display_url) return;
      setClipboardNotice(payload);
    },
    onPostActionCountdown: (payload) => {
      setPostActionCountdown(payload.seconds_remaining > 0 ? payload : null);
    },
    onPostActionCancelled: (queueId) => {
      setPostActionCountdown((prev) => (prev?.queue_id === queueId ? null : prev));
    },
    onConfigChanged: (cfg) => {
      useDownloadsStore.setState({ settings: cfg });
    },
    onConfirmStagedLoaded: (count) => {
      if (!isConfirmPopupMode || forceManual) return;
      if (count > 0) {
        setSawStagedInPopup(true);
        setConfirmBootState("staged");
      } else {
        void vortexApi.closeCurrentWindow();
      }
    },
  });

  useEffect(() => {
    if (settings === null) return;
    if (settings.theme === "light" || settings.theme === "dark" || settings.theme === "system") {
      setThemePref(settings.theme);
    }
    if (settings.language !== i18n.language) {
      void i18n.changeLanguage(settings.language);
    }
    syncBootPrefsStorage(settings.theme, settings.language);
  }, [settings?.theme, settings?.language, i18n]);

  const didMountSearchRef = useRef(false);
  useEffect(() => {
    if (!didMountSearchRef.current) {
      didMountSearchRef.current = true;
      return undefined;
    }
    const timer = window.setTimeout(() => {
      void setFilters({ searchQuery: searchInput });
    }, 150);
    return () => window.clearTimeout(timer);
  }, [searchInput, setFilters]);

  useEffect(() => {
    if (!isConfirmPopupMode || forceManual) return;
    if (stagedQueue.length > 0) {
      setSawStagedInPopup(true);
      setConfirmBootState("staged");
    } else if (sawStagedInPopup) {
      void vortexApi.closeCurrentWindow();
    }
  }, [forceManual, isConfirmPopupMode, sawStagedInPopup, stagedQueue.length]);

  const anyModalOpen =
    showConfirmModal ||
    activeModal !== "none" ||
    pendingExecOpen !== null ||
    pendingPermDelete.length > 0;

  const targetIdsForDelete = useCallback((): readonly string[] => {
    if (selectedIds.size > 0) return Array.from(selectedIds);
    return selectedId !== null ? [selectedId] : [];
  }, [selectedId, selectedIds]);

  useWorkspaceShortcuts({
    enabled: !isConfirmPopupMode,
    anyModalOpen,
    onNewUrl: () => {
      setMediaClipboardNotice(null);
      setDroppedUrl("");
      setManualAddOpen(true);
    },
    onFocusSearch: () => {
      setActiveModal("none");
      searchInputRef.current?.focus();
    },
    onPauseAll: () => void pauseAll(),
    onOpenSettings: () => setActiveModal("settings"),
    onOpenDiagnostics: () => {
      setDiagAutoPreview(false);
      setActiveModal("diagnostics");
    },
    onTogglePauseSelected: () => void pauseOrResumeSelected(),
    onSoftDeleteSelected: () => {
      for (const id of targetIdsForDelete()) {
        void removeWithUndo(id);
      }
    },
    onPermanentDeleteSelected: () => {
      const idSet = new Set(targetIdsForDelete());
      const targets = items.filter((r) => idSet.has(r.id));
      if (targets.length > 0) setPendingPermDelete(targets);
    },
    onEscape: () => {
      if (pendingExecOpen !== null) {
        setPendingExecOpen(null);
      } else if (pendingPermDelete.length > 0) {
        setPendingPermDelete([]);
      } else if (activeModal !== "none") {
        setActiveModal("none");
      } else if (clipboardNotice !== null) {
        dismissedClipboardUrlRef.current = clipboardNotice.display_url;
        setClipboardNotice(null);
      } else if (inspectorOpen) {
        setInspectorOpen(false);
      } else if (selectedIds.size > 1) {
        setSelectedIds(selectedId !== null ? new Set([selectedId]) : new Set());
      }
    },
  });

  const counts = useMemo(() => {
    const byState: Record<string, number> = {
      all: allItems.length,
      downloading: 0,
      completed: 0,
      paused: 0,
      needs_attention: 0,
    };
    const byCat: Record<string, number> = {
      video: 0,
      audio: 0,
      compressed: 0,
      programs: 0,
      documents: 0,
      images: 0,
    };
    for (const d of allItems) {
      if (d.state_slug === "downloading" || d.state_slug === "probing") {
        byState["downloading"] = (byState["downloading"] ?? 0) + 1;
      } else if (d.state_slug === "completed") {
        byState["completed"] = (byState["completed"] ?? 0) + 1;
      } else if (d.state_slug === "paused" || d.state_slug === "queued") {
        byState["paused"] = (byState["paused"] ?? 0) + 1;
      } else if (d.state_slug === "needs_attention" || d.state_slug === "failed") {
        byState["needs_attention"] = (byState["needs_attention"] ?? 0) + 1;
      }
      if (d.category_id in byCat) {
        byCat[d.category_id] = (byCat[d.category_id] ?? 0) + 1;
      }
    }
    return { byState, byCat };
  }, [allItems]);

  const activeCount = counts.byState["downloading"] ?? 0;
  const selectedItem = useMemo(
    () => items.find((i) => i.id === selectedId) ?? null,
    [items, selectedId],
  );

  const handleOpenCompletedFile = useCallback(
    (item: DownloadSummaryDto): void => {
      if (isExecutableFilename(item.file_name)) {
        setPendingExecOpen(item);
        return;
      }
      void vortexApi.openDownloadedFile(item.id, false).catch(reportActionError);
    },
    [reportActionError],
  );

  const handleToggleTheme = (): void => {
    const next: ThemePreference = resolvedTheme === "dark" ? "light" : "dark";
    setThemePref(next);
    syncBootPrefsStorage(next, i18n.language);
    if (settings !== null) {
      void saveSettings({ ...settings, theme: next }).catch(reportActionError);
    }
  };

  const handleToggleLang = (): void => {
    const nextLang: "ar" | "en" = isAr ? "en" : "ar";
    void i18n.changeLanguage(nextLang);
    syncBootPrefsStorage(themePref, nextLang);
    if (settings !== null) {
      void saveSettings({ ...settings, language: nextLang }).catch(reportActionError);
    }
  };

  if (isConfirmPopupMode) {
    return (
      <VortexErrorBoundary
        featureName="StandaloneConfirmShell"
        isRoot
        onReportError={(comp, msg) => vortexApi.logFrontendError(comp, msg)}
      >
        {confirmBootState === "loading" ? (
          <main className="vtx-standalone-confirm-shell" aria-busy="true" role="status">
            <div className="vtx-confirm-skeleton">
              <VortexLogo size={44} spinning />
              <span>{t("confirm.loadingCapture")}</span>
            </div>
          </main>
        ) : (
          <SmartConfirmModal
            stagedQueue={stagedQueue}
            manualMode={confirmBootState === "manual"}
            defaultSaveDir={settings?.default_download_dir ?? ""}
            standaloneWindow
            onConfirmed={() => void refreshStagedQueue()}
            onDiscardStaged={discardStaged}
            onDiscardAllStaged={discardAllStaged}
            onBlockHost={blockHostAndDiscard}
            onJumpToExisting={() => void vortexApi.openMainWindow()}
            onCloseManual={() => void vortexApi.closeCurrentWindow()}
          />
        )}
      </VortexErrorBoundary>
    );
  }

  return (
    <VortexErrorBoundary
      featureName="RootShell"
      isRoot
      onReportError={(comp, msg) => vortexApi.logFrontendError(comp, msg)}
    >
      <div
        className="vtx-app-shell"
        onDragEnter={(ev) => {
          ev.preventDefault();
          dragDepthRef.current += 1;
          setIsDraggingOver(true);
        }}
        onDragOver={(ev) => ev.preventDefault()}
        onDragLeave={() => {
          dragDepthRef.current = Math.max(0, dragDepthRef.current - 1);
          if (dragDepthRef.current === 0) setIsDraggingOver(false);
        }}
        onDrop={(ev) => {
          ev.preventDefault();
          dragDepthRef.current = 0;
          setIsDraggingOver(false);
          const text =
            ev.dataTransfer.getData("text/uri-list") || ev.dataTransfer.getData("text/plain");
          const firstUrl = text
            .split(/\r?\n/)
            .map((l) => l.trim())
            .find((l) => DROP_URL_RE.test(l));
          if (firstUrl !== undefined) {
            setMediaClipboardNotice(null);
            setDroppedUrl(firstUrl);
            setManualAddOpen(true);
          }
        }}
      >
        <DegradedModeBanner visible={degradedMode} onRetry={() => void refresh()} />

        <WorkspaceHeader
          searchInputRef={searchInputRef}
          searchInput={searchInput}
          activeCount={activeCount}
          inspectorOpen={inspectorOpen}
          activeModal={activeModal}
          resolvedTheme={resolvedTheme}
          onSearchChange={setSearchInput}
          onOpenManualAdd={() => {
            setMediaClipboardNotice(null);
            setDroppedUrl("");
            setManualAddOpen(true);
          }}
          onPauseAll={() => void pauseAll()}
          onToggleInspector={() => setInspectorOpen(!inspectorOpen)}
          onToggleDiagnostics={() => {
            setDiagAutoPreview(false);
            setActiveModal((prev) => (prev === "diagnostics" ? "none" : "diagnostics"));
          }}
          onToggleSettings={() =>
            setActiveModal((prev) => (prev === "settings" ? "none" : "settings"))
          }
          onToggleTheme={handleToggleTheme}
          onToggleLang={handleToggleLang}
        />

        <div className="vtx-workspace-body">
          <WorkspaceSidebar
            activeStateFilter={activeStateFilter}
            activeCategoryFilter={activeCategoryFilter}
            counts={counts}
            freeDiskBytes={freeDiskBytes}
            settings={settings}
            onSelectState={(slug) => void setFilters({ categoryFilter: null, stateFilter: slug })}
            onSelectCategory={(catId) =>
              void setFilters({ stateFilter: null, categoryFilter: catId })
            }
          />

          <main className="vtx-main-stage" aria-label={t("nav.main")}>
            <PostActionBanner
              countdown={postActionCountdown}
              onCancel={(queueId) => {
                void vortexApi
                  .cancelPostAction(queueId)
                  .then(() => setPostActionCountdown(null))
                  .catch(reportActionError);
              }}
            />

            {clipboardNotice !== null && (
              <ClipboardBanner
                item={clipboardNotice}
                onAddDownload={(detected) => {
                  setDroppedUrl(detected.display_url);
                  setMediaClipboardNotice(detected.kind === "media_url" ? detected : null);
                  setManualAddOpen(true);
                  setClipboardNotice(null);
                }}
                onDismiss={() => {
                  dismissedClipboardUrlRef.current = clipboardNotice.display_url;
                  setClipboardNotice(null);
                }}
              />
            )}

            <VortexErrorBoundary
              featureName="MainDownloadsWindow"
              onReportError={(comp, msg) => vortexApi.logFrontendError(comp, msg)}
            >
              <div className="vtx-stage-content">
                <VirtualizedDownloadsTable
                  items={items}
                  selectedId={selectedId}
                  selectedIds={selectedIds}
                  onSelect={(id) => {
                    selectDownload(id);
                    setSelectedIds(new Set([id]));
                  }}
                  onSelectionChange={(nextSet, primaryId) => {
                    setSelectedIds(nextSet);
                    selectDownload(primaryId);
                  }}
                  onInspectProgress={(id) => {
                    selectDownload(id);
                    setInspectorOpen(true);
                  }}
                  onTogglePauseResume={(item) => void togglePauseResumeById(item.id)}
                  onRefreshLink={(item) => {
                    selectDownload(item.id);
                    setInspectorOpen(true);
                    setLinkRefreshRequest((prev) => ({
                      downloadId: item.id,
                      nonce: (prev?.nonce ?? 0) + 1,
                    }));
                  }}
                  onRevealInFolder={(id) =>
                    void vortexApi.revealInFolder(id).catch(reportActionError)
                  }
                  onOpenFile={handleOpenCompletedFile}
                  onDelete={(id) => void removeWithUndo(id)}
                  onAddFirstUrl={() => {
                    setMediaClipboardNotice(null);
                    setDroppedUrl("");
                    setManualAddOpen(true);
                  }}
                />
              </div>

              {inspectorOpen && selectedItem !== null && (
                <VortexErrorBoundary
                  featureName="LiveInspectorDrawer"
                  onReportError={(comp, msg) => vortexApi.logFrontendError(comp, msg)}
                >
                  <LiveInspectorDrawer
                    item={selectedItem}
                    theme={resolvedTheme}
                    onTogglePauseResume={(item) => void togglePauseResumeById(item.id)}
                    onRevealInFolder={(id) =>
                      void vortexApi.revealInFolder(id).catch(reportActionError)
                    }
                    onOpenFile={handleOpenCompletedFile}
                    onOpenDiagnostics={(autoPreview) => {
                      setDiagAutoPreview(autoPreview === true);
                      setActiveModal("diagnostics");
                    }}
                    onInspectUrl={(targetUrl) => {
                      setMediaClipboardNotice(null);
                      setDroppedUrl(targetUrl);
                      setManualAddOpen(true);
                    }}
                    onRefresh={() => void refresh()}
                    refreshRequestNonce={
                      linkRefreshRequest?.downloadId === selectedItem.id
                        ? linkRefreshRequest.nonce
                        : 0
                    }
                    onLinkRefreshed={() => {
                      setLinkRefreshRequest(null);
                      void refresh();
                    }}
                    onClose={() => {
                      setLinkRefreshRequest(null);
                      setInspectorOpen(false);
                    }}
                  />
                </VortexErrorBoundary>
              )}
            </VortexErrorBoundary>
          </main>
        </div>

        <footer className="vtx-status-bar">
          <div className="vtx-status-group">
            <span className="vtx-pulse-dot" aria-hidden="true" />
            <span>{t("app.ready")}</span>
            <span className="vtx-status-sep">·</span>
            <span className="vtx-tabular">{t("toolbar.itemsCount", { count: items.length })}</span>
          </div>
          <div className="vtx-status-group">
            <span className="vtx-kbd-hint vtx-ltr-isolate" dir="ltr">
              Ctrl+N
            </span>
            <span className="vtx-kbd-hint vtx-ltr-isolate" dir="ltr">
              Ctrl+F
            </span>
            <span className="vtx-kbd-hint vtx-ltr-isolate" dir="ltr">
              Space
            </span>
          </div>
        </footer>

        <UndoToastStack
          stack={undoStack}
          onUndo={(id) => void undoRemoveById(id)}
          onPauseTimers={pauseUndoTimers}
          onResumeTimers={resumeUndoTimers}
        />

        <ActionErrorToast error={lastActionError} onDismiss={dismissActionError} />

        {isDraggingOver && (
          <div role="status" className="vtx-drop-portal">
            <div className="vtx-drop-portal-card">
              <VortexLogo size={52} spinning />
              <strong>{t("toolbar.dropHint")}</strong>
            </div>
          </div>
        )}

        {showConfirmModal && (
          <VortexErrorBoundary
            featureName="SmartConfirmModal"
            onReportError={(comp, msg) => vortexApi.logFrontendError(comp, msg)}
          >
            <SmartConfirmModal
              stagedQueue={stagedQueue}
              manualMode={manualAddOpen}
              initialUrl={droppedUrl}
              mediaNotice={mediaClipboardNotice}
              defaultSaveDir={settings?.default_download_dir ?? ""}
              onConfirmed={() => {
                setDroppedUrl("");
                setMediaClipboardNotice(null);
                setManualAddOpen(false);
                void refresh();
                void refreshStagedQueue();
              }}
              onDiscardStaged={discardStaged}
              onDiscardAllStaged={discardAllStaged}
              onBlockHost={blockHostAndDiscard}
              onJumpToExisting={(existingId) => {
                selectDownload(existingId);
                setInspectorOpen(true);
              }}
              onCloseManual={() => {
                setDroppedUrl("");
                setMediaClipboardNotice(null);
                setManualAddOpen(false);
              }}
            />
          </VortexErrorBoundary>
        )}

        {activeModal === "settings" && settings !== null && (
          <VortexErrorBoundary
            featureName="SettingsModal"
            onReportError={(comp, msg) => vortexApi.logFrontendError(comp, msg)}
          >
            <SettingsModal
              config={settings}
              theme={themePref}
              onChangeTheme={(next) => {
                setThemePref(next);
                syncBootPrefsStorage(next, i18n.language);
              }}
              onChangeLanguage={(lang) => {
                void i18n.changeLanguage(lang);
                syncBootPrefsStorage(themePref, lang);
              }}
              onSave={async (next) => {
                await saveSettings(next);
              }}
              onClose={() => setActiveModal("none")}
            />
          </VortexErrorBoundary>
        )}

        {activeModal === "diagnostics" && (
          <VortexErrorBoundary
            featureName="DiagnosticsPanel"
            onReportError={(comp, msg) => vortexApi.logFrontendError(comp, msg)}
          >
            <DiagnosticsPanel
              autoPreview={diagAutoPreview}
              onClose={() => {
                setDiagAutoPreview(false);
                setActiveModal("none");
              }}
            />
          </VortexErrorBoundary>
        )}

        <ExecutableLaunchDialog
          item={pendingExecOpen}
          onCancel={() => setPendingExecOpen(null)}
          onRevealInFolder={(id) => void vortexApi.revealInFolder(id).catch(reportActionError)}
          onConfirmLaunch={async (id, confirmHighRisk) => {
            setPendingExecOpen(null);
            await vortexApi.openDownloadedFile(id, confirmHighRisk).catch(reportActionError);
          }}
        />

        <PermanentDeleteDialog
          items={pendingPermDelete}
          onCancel={() => setPendingPermDelete([])}
          onConfirm={() => {
            const ids = pendingPermDelete.map((i) => i.id);
            setPendingPermDelete([]);
            void removePermanent(ids);
          }}
        />
      </div>
    </VortexErrorBoundary>
  );
}
