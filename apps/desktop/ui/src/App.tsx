/**
 * Root Application Shell (`apps/desktop/ui/src/App.tsx` — `C4-019`, `C4-020`, `C4-026`).
 *
 * - Imports strictly from Feature-Sliced Design public barrels (`./features/<slice>/index.js`).
 * - Zero `10 Hz` telemetry subscriptions at root (`<TopBarBrandTelemetry />`, `<DownloadGridRow />`,
 *   and `<LiveInspectorDrawer />` subscribe exclusively via leaf Zustand selectors — `C4-020`).
 */

import { useTranslation } from "react-i18next";
import { AppModals } from "./AppModals.js";
import { AppStandaloneConfirm } from "./AppStandaloneConfirm.js";
import { vortexApi } from "./bindings/client.js";
import { ClipboardBanner } from "./features/capture/index.js";
import {
  PostActionBanner,
  VirtualizedDownloadsTable,
  WorkspaceHeader,
  WorkspaceSidebar,
  syncBootPrefsStorage,
} from "./features/downloads/index.js";
import { LiveInspectorDrawer } from "./features/progress/index.js";
import { ensureI18n } from "./shared/i18n/index.js";
import { VortexErrorBoundary } from "./shared/ui/ErrorBoundaries.js";
import { DegradedModeBanner } from "./shared/ui/VtxErrorCard.js";
import { useAppWorkspaceState } from "./useAppWorkspaceState.js";

ensureI18n();

export function App() {
  const { t } = useTranslation();
  const ws = useAppWorkspaceState();

  if (ws.isConfirmPopupMode) {
    return (
      <AppStandaloneConfirm
        confirmBootState={ws.confirmBootState}
        stagedQueue={ws.stagedQueue}
        defaultSaveDir={ws.settings?.default_download_dir ?? ""}
        onRefreshStaged={() => void ws.refreshStagedQueue()}
        onDiscardStaged={ws.discardStaged}
        onDiscardAllStaged={ws.discardAllStaged}
        onBlockHost={ws.blockHostAndDiscard}
      />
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
        onDragEnter={ws.handleDragEnter}
        onDragOver={(ev) => ev.preventDefault()}
        onDragLeave={ws.handleDragLeave}
        onDrop={ws.handleDrop}
      >
        <DegradedModeBanner visible={ws.degradedMode} onRetry={() => void ws.refresh()} />

        <WorkspaceHeader
          searchInputRef={ws.searchInputRef}
          searchInput={ws.searchInput}
          activeCount={ws.activeCount}
          inspectorOpen={ws.inspectorOpen}
          activeModal={ws.activeModal}
          resolvedTheme={ws.resolvedTheme}
          onSearchChange={ws.setSearchInput}
          onOpenManualAdd={() => {
            ws.setMediaClipboardNotice(null);
            ws.setDroppedUrl("");
            ws.setManualAddOpen(true);
          }}
          onPauseAll={() => void ws.pauseAll()}
          onToggleInspector={() => ws.setInspectorOpen(!ws.inspectorOpen)}
          onToggleDiagnostics={() => {
            ws.setDiagAutoPreview(false);
            ws.setActiveModal((prev) => (prev === "diagnostics" ? "none" : "diagnostics"));
          }}
          onToggleSettings={() =>
            ws.setActiveModal((prev) => (prev === "settings" ? "none" : "settings"))
          }
          onToggleTheme={ws.handleToggleTheme}
          onToggleLang={ws.handleToggleLang}
        />

        <div className="vtx-workspace-body">
          <WorkspaceSidebar
            activeStateFilter={ws.activeStateFilter}
            activeCategoryFilter={ws.activeCategoryFilter}
            counts={ws.counts}
            freeDiskBytes={ws.freeDiskBytes}
            settings={ws.settings}
            onSelectState={(slug) =>
              void ws.setFilters({ categoryFilter: null, stateFilter: slug })
            }
            onSelectCategory={(catId) =>
              void ws.setFilters({ stateFilter: null, categoryFilter: catId })
            }
          />

          <main className="vtx-main-stage" aria-label={t("nav.main")}>
            <PostActionBanner
              countdown={ws.postActionCountdown}
              onCancel={(queueId) => {
                void vortexApi
                  .cancelPostAction(queueId)
                  .then(() => ws.setPostActionCountdown(null))
                  .catch(ws.reportActionError);
              }}
            />

            {ws.clipboardNotice !== null && (
              <ClipboardBanner
                item={ws.clipboardNotice}
                onAddDownload={(detected) => {
                  ws.setDroppedUrl(detected.display_url);
                  ws.setMediaClipboardNotice(detected.kind === "media_url" ? detected : null);
                  ws.setManualAddOpen(true);
                  ws.setClipboardNotice(null);
                }}
                onDismiss={ws.dismissClipboardNotice}
              />
            )}

            <VortexErrorBoundary
              featureName="MainDownloadsWindow"
              onReportError={(comp, msg) => vortexApi.logFrontendError(comp, msg)}
            >
              <div className="vtx-stage-content">
                <VirtualizedDownloadsTable
                  items={ws.items}
                  selectedId={ws.selectedId}
                  selectedIds={ws.selectedIds}
                  onSelect={(id) => {
                    ws.selectDownload(id);
                    ws.setSelectedIds(new Set([id]));
                  }}
                  onSelectionChange={(nextSet, primaryId) => {
                    ws.setSelectedIds(nextSet);
                    ws.selectDownload(primaryId);
                  }}
                  onInspectProgress={(id) => {
                    ws.selectDownload(id);
                    ws.setInspectorOpen(true);
                  }}
                  onTogglePauseResume={(item) => void ws.togglePauseResumeById(item.id)}
                  onRefreshLink={(item) => {
                    ws.selectDownload(item.id);
                    ws.setInspectorOpen(true);
                    ws.setLinkRefreshRequest((prev) => ({
                      downloadId: item.id,
                      nonce: (prev?.nonce ?? 0) + 1,
                    }));
                  }}
                  onRevealInFolder={(id) =>
                    void vortexApi.revealInFolder(id).catch(ws.reportActionError)
                  }
                  onOpenFile={ws.handleOpenCompletedFile}
                  onDelete={(id) => void ws.removeWithUndo(id)}
                  onAddFirstUrl={() => {
                    ws.setMediaClipboardNotice(null);
                    ws.setDroppedUrl("");
                    ws.setManualAddOpen(true);
                  }}
                />
              </div>

              {ws.inspectorOpen && ws.selectedItem !== null && (
                <VortexErrorBoundary
                  featureName="LiveInspectorDrawer"
                  onReportError={(comp, msg) => vortexApi.logFrontendError(comp, msg)}
                >
                  <LiveInspectorDrawer
                    item={ws.selectedItem}
                    theme={ws.resolvedTheme}
                    onTogglePauseResume={(item) => void ws.togglePauseResumeById(item.id)}
                    onRevealInFolder={(id) =>
                      void vortexApi.revealInFolder(id).catch(ws.reportActionError)
                    }
                    onOpenFile={ws.handleOpenCompletedFile}
                    onOpenDiagnostics={(autoPreview) => {
                      ws.setDiagAutoPreview(autoPreview === true);
                      ws.setActiveModal("diagnostics");
                    }}
                    onInspectUrl={(targetUrl) => {
                      ws.setMediaClipboardNotice(null);
                      ws.setDroppedUrl(targetUrl);
                      ws.setManualAddOpen(true);
                    }}
                    onRefresh={() => void ws.refresh()}
                    refreshRequestNonce={
                      ws.linkRefreshRequest?.downloadId === ws.selectedItem.id
                        ? ws.linkRefreshRequest.nonce
                        : 0
                    }
                    onLinkRefreshed={() => {
                      ws.setLinkRefreshRequest(null);
                      void ws.refresh();
                    }}
                    onClose={() => {
                      ws.setLinkRefreshRequest(null);
                      ws.setInspectorOpen(false);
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
            <span className="vtx-tabular">
              {t("toolbar.itemsCount", { count: ws.items.length })}
            </span>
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

        <AppModals
          undoStack={ws.undoStack}
          lastActionError={ws.lastActionError}
          isDraggingOver={ws.isDraggingOver}
          showConfirmModal={ws.showConfirmModal}
          stagedQueue={ws.stagedQueue}
          manualAddOpen={ws.manualAddOpen}
          droppedUrl={ws.droppedUrl}
          mediaClipboardNotice={ws.mediaClipboardNotice}
          activeModal={ws.activeModal}
          diagAutoPreview={ws.diagAutoPreview}
          settings={ws.settings}
          themePref={ws.themePref}
          pendingExecOpen={ws.pendingExecOpen}
          pendingPermDelete={ws.pendingPermDelete}
          onUndoRemove={(id) => void ws.undoRemoveById(id)}
          onPauseUndoTimers={ws.pauseUndoTimers}
          onResumeUndoTimers={ws.resumeUndoTimers}
          onDismissActionError={ws.dismissActionError}
          onConfirmSuccess={() => {
            ws.setDroppedUrl("");
            ws.setMediaClipboardNotice(null);
            ws.setManualAddOpen(false);
            void ws.refresh();
            void ws.refreshStagedQueue();
          }}
          onDiscardStaged={ws.discardStaged}
          onDiscardAllStaged={ws.discardAllStaged}
          onBlockHost={ws.blockHostAndDiscard}
          onJumpToExisting={(existingId) => {
            ws.selectDownload(existingId);
            ws.setInspectorOpen(true);
          }}
          onCloseManualAdd={() => {
            ws.setDroppedUrl("");
            ws.setMediaClipboardNotice(null);
            ws.setManualAddOpen(false);
          }}
          onChangeTheme={(next) => {
            ws.setThemePref(next);
            syncBootPrefsStorage(next, ws.i18n.language);
          }}
          onChangeLanguage={(lang) => {
            void ws.i18n.changeLanguage(lang);
            syncBootPrefsStorage(ws.themePref, lang);
          }}
          onSaveSettings={async (next) => {
            await ws.saveSettings(next);
          }}
          onCloseSettings={() => ws.setActiveModal("none")}
          onCloseDiagnostics={() => {
            ws.setDiagAutoPreview(false);
            ws.setActiveModal("none");
          }}
          onCancelExecOpen={() => ws.setPendingExecOpen(null)}
          onRevealInFolder={(id) => void vortexApi.revealInFolder(id).catch(ws.reportActionError)}
          onConfirmExecLaunch={async (id, confirmHighRisk) => {
            ws.setPendingExecOpen(null);
            await vortexApi.openDownloadedFile(id, confirmHighRisk).catch(ws.reportActionError);
          }}
          onCancelPermDelete={() => ws.setPendingPermDelete([])}
          onConfirmPermDelete={() => {
            const ids = ws.pendingPermDelete.map((i) => i.id);
            ws.setPendingPermDelete([]);
            void ws.removePermanent(ids);
          }}
        />
      </div>
    </VortexErrorBoundary>
  );
}
