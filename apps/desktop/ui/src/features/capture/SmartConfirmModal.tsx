/**
 * Smart Capture Confirmation & New Download Modal (`BP01 §2.7`, `C4-022`, `C4-023`, `C4-026`).
 *
 * - Render-synchronous monotonic `350ms` `TH-20` grace lock (`useSynchronousGraceLock`).
 * - Locks `Enter` & auto-focuses prominent `[Discard]` on `Danger`, `WeaponizedScriptOrShortcut`,
 *   and `HtmlTrap`, demoting `[Download Anyway]` to secondary non-submit ghost button.
 * - Synchronously clears `manualPreview` on URL edits & discards superseded/late `16 MiB` probes.
 * - Routes `media_url` clipboard notices cleanly without HTTP `HtmlTrap` false positives.
 */

import { useEffect, useId, useRef } from "react";
import { useTranslation } from "react-i18next";
import { AlertTriangle, ExternalLink, Film, Trash2 } from "lucide-react";
import {
  vortexApi,
  type ClipboardUrlDetectedDto,
  type StagedDownloadDto,
} from "../../bindings/client.js";
import { useFocusTrap } from "../../shared/ui/useFocusTrap.js";
import {
  ConfirmModalFooter,
  ConfirmModalHeader,
  ConfirmQueuePriorityRow,
} from "./ConfirmModalSections.js";
import { ConfirmPathControls } from "./ConfirmPathControls.js";
import { SecurityShieldBanner } from "./SecurityShieldBanner.js";
import { HTTP_URL_RE, useConfirmState } from "./useConfirmState.js";

interface SmartConfirmModalProps {
  readonly stagedQueue: readonly StagedDownloadDto[];
  readonly manualMode: boolean;
  readonly initialUrl?: string;
  readonly mediaNotice?: ClipboardUrlDetectedDto | null;
  readonly defaultSaveDir?: string;
  readonly standaloneWindow?: boolean;
  readonly onConfirmed: () => void;
  readonly onDiscardStaged: (stagedId: string) => Promise<void>;
  readonly onDiscardAllStaged: () => Promise<void>;
  readonly onBlockHost: (stagedId: string, host: string) => Promise<void>;
  readonly onJumpToExisting?: (existingId: string) => void;
  readonly onCloseManual: () => void;
}

export function SmartConfirmModal({
  stagedQueue,
  manualMode,
  initialUrl = "",
  mediaNotice = null,
  defaultSaveDir = "",
  standaloneWindow = false,
  onConfirmed,
  onDiscardStaged,
  onDiscardAllStaged,
  onBlockHost,
  onJumpToExisting,
  onCloseManual,
}: SmartConfirmModalProps) {
  const { t } = useTranslation();
  const dialogRef = useRef<HTMLDivElement | null>(null);
  const discardBtnRef = useRef<HTMLButtonElement | null>(null);
  const headingId = useId();

  const st = useConfirmState({
    stagedQueue,
    manualMode,
    initialUrl,
    mediaNotice,
    defaultSaveDir,
    onConfirmed,
    onDiscardStaged,
    onCloseManual,
  });

  useEffect(() => {
    if (st.enterLocked) discardBtnRef.current?.focus();
  }, [st.enterLocked, st.activeStagedId]);

  useFocusTrap({
    active: true,
    containerRef: dialogRef,
    ...(st.enterLocked ? { initialFocusRef: discardBtnRef } : {}),
    onEscape: () => void st.handleDiscard(),
  });

  const dialogCard = (
    <div
      ref={dialogRef}
      role="dialog"
      aria-modal={!standaloneWindow}
      aria-labelledby={headingId}
      className={`vtx-confirm-card ${standaloneWindow ? "vtx-confirm-standalone" : ""}`}
      data-testid="smart-confirm-dialog"
    >
      <ConfirmModalHeader
        headingId={headingId}
        standaloneWindow={standaloneWindow}
        activeStaged={st.activeStaged}
        stagedCount={stagedQueue.length}
        isMediaClipboardMode={st.isMediaClipboardMode}
        effectiveCategory={st.effectiveCategory}
        fileName={st.fileName}
        effectiveTotalSize={st.effectiveTotalSize}
        canonicalTransformed={st.manualPreview?.canonical_url_transformed === true}
        effectiveSupportsRange={st.effectiveSupportsRange}
        effectiveServerChecksum={st.effectiveServerChecksum}
        busyAction={st.busyAction}
        onOpenMainWindow={() => void vortexApi.openMainWindow()}
        onDiscard={() => void st.handleDiscard()}
      />

      {st.activeStaged !== null &&
        (st.activeStaged.burst_quarantined || stagedQueue.length > 1) && (
          <div role="alert" className="vtx-burst-banner">
            <div className="vtx-burst-text">
              <AlertTriangle size={16} aria-hidden="true" />
              <span>{t("confirm.burstBanner")}</span>
            </div>
            {stagedQueue.length > 1 && (
              <button
                type="button"
                className="vtx-btn vtx-btn-danger-ghost"
                disabled={st.busyAction}
                onClick={async () => {
                  st.setBusyAction(true);
                  try {
                    await onDiscardAllStaged();
                  } finally {
                    st.setBusyAction(false);
                  }
                }}
              >
                <Trash2 size={14} aria-hidden="true" />
                <span>{t("confirm.discardAll", { count: stagedQueue.length })}</span>
              </button>
            )}
          </div>
        )}

      <form
        className="vtx-confirm-body"
        onSubmit={(ev) => {
          ev.preventDefault();
          if (st.enterLocked || st.graceLocked) return;
          void st.handleSubmit(true);
        }}
      >
        {st.isMediaClipboardMode && (
          <div role="status" className="vtx-shield-banner vtx-shield-safe">
            <div className="vtx-shield-icon">
              <Film size={20} aria-hidden="true" />
            </div>
            <div className="vtx-shield-body">
              <div className="vtx-shield-title">{t("confirm.mediaModeTitle")}</div>
              <div className="vtx-shield-desc">{t("confirm.mediaModeDesc")}</div>
            </div>
          </div>
        )}

        {!st.isMediaClipboardMode && st.effectiveSecurity !== null && (
          <SecurityShieldBanner security={st.effectiveSecurity} />
        )}

        {st.isInteractiveViewer && HTTP_URL_RE.test(st.url.trim()) && (
          <div className="vtx-flex-end">
            <button type="button" className="vtx-btn" onClick={() => void st.handleOpenInBrowser()}>
              <ExternalLink size={14} aria-hidden="true" />
              <span>{t("confirm.openInBrowser")}</span>
            </button>
          </div>
        )}

        <ConfirmPathControls
          manualMode={manualMode}
          isMediaClipboardMode={st.isMediaClipboardMode}
          activeStaged={st.activeStaged}
          url={st.url}
          fileName={st.fileName}
          saveDir={st.saveDir}
          originalExt={st.originalExt}
          extensionAltered={st.extensionAltered}
          effectiveDuplicate={st.effectiveDuplicate}
          overwriteExisting={st.overwriteExisting}
          freeBytes={st.freeBytes}
          isLowDisk={st.isLowDisk}
          showAdvanced={st.showAdvanced}
          expectedHash={st.expectedHash}
          onUrlChange={st.handleUrlChange}
          onFileNameChange={st.handleFileNameChange}
          onSaveDirChange={st.handleSaveDirChange}
          onBrowseFolder={() => void st.handleBrowseFolder()}
          onOverwriteChange={st.setOverwriteExisting}
          onToggleAdvanced={() => st.setShowAdvanced((v) => !v)}
          onExpectedHashChange={st.setExpectedHash}
          {...(onJumpToExisting !== undefined ? { onJumpToExisting } : {})}
          onDiscardAfterJump={() => void st.handleDiscard()}
        />

        <ConfirmQueuePriorityRow
          queues={st.queues}
          queueId={st.queueId}
          priority={st.priority}
          onChangeQueue={st.setQueueId}
          onChangePriority={st.setPriority}
        />

        {st.errorMsg.length > 0 && (
          <div role="alert" className="vtx-inline-error">
            {st.errorMsg}
          </div>
        )}

        <ConfirmModalFooter
          discardBtnRef={discardBtnRef}
          activeStaged={st.activeStaged}
          blockableHost={st.blockableHost}
          enterLocked={st.enterLocked}
          graceLocked={st.graceLocked}
          submitting={st.submitting}
          busyAction={st.busyAction}
          onDiscard={() => void st.handleDiscard()}
          onBlockHost={async () => {
            if (st.activeStaged === null) return;
            st.setBusyAction(true);
            try {
              await onBlockHost(st.activeStaged.staged_id, st.blockableHost);
            } finally {
              st.setBusyAction(false);
            }
          }}
          onAddPaused={() => void st.handleSubmit(false)}
          onStartDangerAnyway={() => void st.handleSubmit(true)}
        />
      </form>
    </div>
  );

  if (standaloneWindow) {
    return <main className="vtx-standalone-confirm-shell">{dialogCard}</main>;
  }
  return <div className="vtx-modal-scrim">{dialogCard}</div>;
}
