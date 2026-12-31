/**
 * Standalone `?mode=confirm` Tray Popup Shell (`apps/desktop/ui/src/AppStandaloneConfirm.tsx` — `C4-019`, `C4-026`).
 */

import { useTranslation } from "react-i18next";
import { vortexApi, type StagedDownloadDto } from "./bindings/client.js";
import { SmartConfirmModal } from "./features/capture/index.js";
import { VortexErrorBoundary } from "./shared/ui/ErrorBoundaries.js";
import { VortexLogo } from "./shared/ui/VortexLogo.js";

export type ConfirmBootState = "loading" | "staged" | "manual";

export interface AppStandaloneConfirmProps {
  readonly confirmBootState: ConfirmBootState;
  readonly stagedQueue: readonly StagedDownloadDto[];
  readonly defaultSaveDir: string;
  readonly onRefreshStaged: () => void;
  readonly onDiscardStaged: (stagedId: string) => Promise<void>;
  readonly onDiscardAllStaged: () => Promise<void>;
  readonly onBlockHost: (stagedId: string, host: string) => Promise<void>;
}

export function AppStandaloneConfirm({
  confirmBootState,
  stagedQueue,
  defaultSaveDir,
  onRefreshStaged,
  onDiscardStaged,
  onDiscardAllStaged,
  onBlockHost,
}: AppStandaloneConfirmProps) {
  const { t } = useTranslation();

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
          defaultSaveDir={defaultSaveDir}
          standaloneWindow
          onConfirmed={onRefreshStaged}
          onDiscardStaged={onDiscardStaged}
          onDiscardAllStaged={onDiscardAllStaged}
          onBlockHost={onBlockHost}
          onJumpToExisting={() => void vortexApi.openMainWindow()}
          onCloseManual={() => void vortexApi.closeCurrentWindow()}
        />
      )}
    </VortexErrorBoundary>
  );
}
