/**
 * Workspace Overlay Modals, Toasts & Drag-Drop Portal (`apps/desktop/ui/src/AppModals.tsx` — `C4-026`).
 */

import type { ApiError } from "@vortex/protocol";
import { useTranslation } from "react-i18next";
import {
  vortexApi,
  type AppConfigDto,
  type ClipboardUrlDetectedDto,
  type DownloadSummaryDto,
  type StagedDownloadDto,
  type ThemePreference,
} from "./bindings/client.js";
import { SmartConfirmModal } from "./features/capture/index.js";
import { DiagnosticsPanel } from "./features/diagnostics/index.js";
import {
  ActionErrorToast,
  PermanentDeleteDialog,
  UndoToastStack,
  type UndoState,
} from "./features/downloads/index.js";
import { SettingsModal } from "./features/settings/index.js";
import { ExecutableLaunchDialog } from "./shared/security/ExecutableLaunchDialog.js";
import { VortexErrorBoundary } from "./shared/ui/ErrorBoundaries.js";
import { VortexLogo } from "./shared/ui/VortexLogo.js";

export type ActiveModal = "none" | "settings" | "diagnostics";

export interface AppModalsProps {
  readonly undoStack: readonly UndoState[];
  readonly lastActionError: ApiError | null;
  readonly isDraggingOver: boolean;
  readonly showConfirmModal: boolean;
  readonly stagedQueue: readonly StagedDownloadDto[];
  readonly manualAddOpen: boolean;
  readonly droppedUrl: string;
  readonly mediaClipboardNotice: ClipboardUrlDetectedDto | null;
  readonly activeModal: ActiveModal;
  readonly diagAutoPreview: boolean;
  readonly settings: AppConfigDto | null;
  readonly themePref: ThemePreference;
  readonly pendingExecOpen: DownloadSummaryDto | null;
  readonly pendingPermDelete: readonly DownloadSummaryDto[];
  readonly onUndoRemove: (id: string) => void;
  readonly onPauseUndoTimers: () => void;
  readonly onResumeUndoTimers: () => void;
  readonly onDismissActionError: () => void;
  readonly onConfirmSuccess: () => void;
  readonly onDiscardStaged: (stagedId: string) => Promise<void>;
  readonly onDiscardAllStaged: () => Promise<void>;
  readonly onBlockHost: (stagedId: string, host: string) => Promise<void>;
  readonly onJumpToExisting: (existingId: string) => void;
  readonly onCloseManualAdd: () => void;
  readonly onChangeTheme: (next: ThemePreference) => void;
  readonly onChangeLanguage: (lang: "ar" | "en") => void;
  readonly onSaveSettings: (next: AppConfigDto) => Promise<void>;
  readonly onCloseSettings: () => void;
  readonly onCloseDiagnostics: () => void;
  readonly onCancelExecOpen: () => void;
  readonly onRevealInFolder: (id: string) => void;
  readonly onConfirmExecLaunch: (id: string, confirmHighRisk: boolean) => Promise<void>;
  readonly onCancelPermDelete: () => void;
  readonly onConfirmPermDelete: () => void;
}

export function AppModals({
  undoStack,
  lastActionError,
  isDraggingOver,
  showConfirmModal,
  stagedQueue,
  manualAddOpen,
  droppedUrl,
  mediaClipboardNotice,
  activeModal,
  diagAutoPreview,
  settings,
  themePref,
  pendingExecOpen,
  pendingPermDelete,
  onUndoRemove,
  onPauseUndoTimers,
  onResumeUndoTimers,
  onDismissActionError,
  onConfirmSuccess,
  onDiscardStaged,
  onDiscardAllStaged,
  onBlockHost,
  onJumpToExisting,
  onCloseManualAdd,
  onChangeTheme,
  onChangeLanguage,
  onSaveSettings,
  onCloseSettings,
  onCloseDiagnostics,
  onCancelExecOpen,
  onRevealInFolder,
  onConfirmExecLaunch,
  onCancelPermDelete,
  onConfirmPermDelete,
}: AppModalsProps) {
  const { t } = useTranslation();

  return (
    <>
      <UndoToastStack
        stack={undoStack}
        onUndo={onUndoRemove}
        onPauseTimers={onPauseUndoTimers}
        onResumeTimers={onResumeUndoTimers}
      />

      <ActionErrorToast error={lastActionError} onDismiss={onDismissActionError} />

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
            onConfirmed={onConfirmSuccess}
            onDiscardStaged={onDiscardStaged}
            onDiscardAllStaged={onDiscardAllStaged}
            onBlockHost={onBlockHost}
            onJumpToExisting={onJumpToExisting}
            onCloseManual={onCloseManualAdd}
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
            onChangeTheme={onChangeTheme}
            onChangeLanguage={onChangeLanguage}
            onSave={onSaveSettings}
            onClose={onCloseSettings}
          />
        </VortexErrorBoundary>
      )}

      {activeModal === "diagnostics" && (
        <VortexErrorBoundary
          featureName="DiagnosticsPanel"
          onReportError={(comp, msg) => vortexApi.logFrontendError(comp, msg)}
        >
          <DiagnosticsPanel autoPreview={diagAutoPreview} onClose={onCloseDiagnostics} />
        </VortexErrorBoundary>
      )}

      <ExecutableLaunchDialog
        item={pendingExecOpen}
        onCancel={onCancelExecOpen}
        onRevealInFolder={onRevealInFolder}
        onConfirmLaunch={onConfirmExecLaunch}
      />

      <PermanentDeleteDialog
        items={pendingPermDelete}
        onCancel={onCancelPermDelete}
        onConfirm={onConfirmPermDelete}
      />
    </>
  );
}
