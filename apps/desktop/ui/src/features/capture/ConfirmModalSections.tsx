/**
 * Modular Header, Footer & Queue/Priority Sections for `SmartConfirmModal` (`C4-022`, `C4-023`).
 */

import type { RefObject } from "react";
import { useTranslation } from "react-i18next";
import {
  AlertOctagon,
  Ban,
  Clock,
  Download,
  ExternalLink,
  ShieldCheck,
  Trash2,
  X,
  Zap,
} from "lucide-react";
import type { Checksum, Priority, QueueDto, StagedDownloadDto } from "../../bindings/client.js";
import { formatBytesDual } from "../../shared/lib/format.js";
import { FileTypeBadge } from "../../shared/ui/FileTypeBadge.js";
import { VortexLogo } from "../../shared/ui/VortexLogo.js";

export interface ConfirmModalHeaderProps {
  readonly headingId: string;
  readonly standaloneWindow: boolean;
  readonly activeStaged: StagedDownloadDto | null;
  readonly stagedCount: number;
  readonly isMediaClipboardMode: boolean;
  readonly effectiveCategory: string;
  readonly fileName: string;
  readonly effectiveTotalSize: number | null;
  readonly canonicalTransformed: boolean;
  readonly effectiveSupportsRange: boolean;
  readonly effectiveServerChecksum: Checksum | null;
  readonly busyAction: boolean;
  readonly onOpenMainWindow: () => void;
  readonly onDiscard: () => void;
}

export function ConfirmModalHeader({
  headingId,
  standaloneWindow,
  activeStaged,
  stagedCount,
  isMediaClipboardMode,
  effectiveCategory,
  fileName,
  effectiveTotalSize,
  canonicalTransformed,
  effectiveSupportsRange,
  effectiveServerChecksum,
  busyAction,
  onOpenMainWindow,
  onDiscard,
}: ConfirmModalHeaderProps) {
  const { t } = useTranslation();

  return (
    <header className="vtx-confirm-header">
      <div className="vtx-confirm-title-group">
        {standaloneWindow ? (
          <VortexLogo size={32} />
        ) : (
          <FileTypeBadge
            categoryId={effectiveCategory}
            fileName={fileName || "file.bin"}
            size="md"
          />
        )}
        <div className="vtx-min-w-0">
          <h2 id={headingId} className="vtx-confirm-heading">
            {activeStaged !== null
              ? t("confirm.browserTitle")
              : isMediaClipboardMode
                ? t("confirm.mediaModeTitle")
                : t("confirm.manualTitle")}
          </h2>
          <div className="vtx-confirm-submeta">
            {activeStaged !== null && (
              <span className="vtx-pill vtx-pill-cyan">
                <Zap size={12} aria-hidden="true" /> {t("confirm.warmStreamBadge")}
              </span>
            )}
            {effectiveTotalSize !== null && (
              <span className="vtx-pill vtx-tabular">{formatBytesDual(effectiveTotalSize)}</span>
            )}
            {canonicalTransformed && (
              <span className="vtx-pill vtx-pill-cyan">{t("confirm.canonicalRewritten")}</span>
            )}
            {effectiveSupportsRange && (
              <span className="vtx-pill vtx-pill-success">{t("confirm.rangeSupported")}</span>
            )}
            {effectiveServerChecksum !== null && (
              <span
                className="vtx-pill vtx-pill-cyan"
                title={`${effectiveServerChecksum.algorithm}:${effectiveServerChecksum.hex_digest}`}
              >
                <ShieldCheck size={12} aria-hidden="true" />{" "}
                {t("confirm.serverDigestBadge", {
                  algo: effectiveServerChecksum.algorithm.toUpperCase(),
                })}
              </span>
            )}
          </div>
        </div>
      </div>

      <div className="vtx-confirm-header-actions">
        {activeStaged !== null && stagedCount > 1 && (
          <span className="vtx-pill vtx-pill-warning vtx-tabular">
            {t("confirm.queueCounter", { current: 1, total: stagedCount })}
          </span>
        )}
        {standaloneWindow && (
          <button
            type="button"
            className="vtx-icon-btn"
            title={t("confirm.openMainApp")}
            aria-label={t("confirm.openMainApp")}
            onClick={onOpenMainWindow}
          >
            <ExternalLink size={15} aria-hidden="true" />
          </button>
        )}
        <button
          type="button"
          className="vtx-icon-btn"
          disabled={busyAction}
          aria-label={t("confirm.cancel")}
          onClick={onDiscard}
        >
          <X size={16} aria-hidden="true" />
        </button>
      </div>
    </header>
  );
}

export function ConfirmQueuePriorityRow({
  queues,
  queueId,
  priority,
  onChangeQueue,
  onChangePriority,
}: {
  readonly queues: readonly QueueDto[];
  readonly queueId: string;
  readonly priority: Priority;
  readonly onChangeQueue: (q: string) => void;
  readonly onChangePriority: (p: Priority) => void;
}) {
  const { t } = useTranslation();

  return (
    <div className="vtx-confirm-grid-2">
      <label className="vtx-field">
        <span className="vtx-field-label">{t("confirm.queueLabel")}</span>
        <select
          className="vtx-input"
          value={queueId}
          onChange={(e) => onChangeQueue(e.target.value)}
        >
          {queues.length > 0 ? (
            queues.map((q) => (
              <option key={q.id} value={q.id}>
                {q.name}
              </option>
            ))
          ) : (
            <option value="main">Main Queue</option>
          )}
        </select>
      </label>

      <label className="vtx-field">
        <span className="vtx-field-label">{t("confirm.priorityLabel")}</span>
        <select
          className="vtx-input"
          value={priority}
          onChange={(e) => onChangePriority(e.target.value as Priority)}
        >
          <option value="low">{t("confirm.priorityLow")}</option>
          <option value="normal">{t("confirm.priorityNormal")}</option>
          <option value="high">{t("confirm.priorityHigh")}</option>
          <option value="critical">{t("confirm.priorityCritical")}</option>
        </select>
      </label>
    </div>
  );
}

export interface ConfirmModalFooterProps {
  readonly discardBtnRef: RefObject<HTMLButtonElement | null>;
  readonly activeStaged: StagedDownloadDto | null;
  readonly blockableHost: string;
  readonly enterLocked: boolean;
  readonly graceLocked: boolean;
  readonly submitting: boolean;
  readonly busyAction: boolean;
  readonly onDiscard: () => void;
  readonly onBlockHost: () => void;
  readonly onAddPaused: () => void;
  readonly onStartDangerAnyway: () => void;
}

export function ConfirmModalFooter({
  discardBtnRef,
  activeStaged,
  blockableHost,
  enterLocked,
  graceLocked,
  submitting,
  busyAction,
  onDiscard,
  onBlockHost,
  onAddPaused,
  onStartDangerAnyway,
}: ConfirmModalFooterProps) {
  const { t } = useTranslation();
  const actionDisabled = graceLocked || submitting || busyAction;

  return (
    <footer className="vtx-confirm-footer">
      <div className="vtx-confirm-footer-start">
        <button
          ref={discardBtnRef}
          type="button"
          disabled={busyAction}
          className={enterLocked ? "vtx-btn vtx-btn-primary" : "vtx-btn vtx-btn-danger-ghost"}
          data-testid="btn-discard-staged"
          onClick={onDiscard}
        >
          <Trash2 size={14} aria-hidden="true" />
          <span>{activeStaged !== null ? t("confirm.discard") : t("confirm.cancel")}</span>
        </button>

        {activeStaged !== null && blockableHost.length > 0 && (
          <button
            type="button"
            className="vtx-btn vtx-btn-ghost"
            disabled={busyAction}
            onClick={onBlockHost}
          >
            <Ban size={14} aria-hidden="true" />
            <span>{t("confirm.blockHost", { host: blockableHost })}</span>
          </button>
        )}
      </div>

      <div className="vtx-confirm-footer-end">
        <button type="button" className="vtx-btn" disabled={actionDisabled} onClick={onAddPaused}>
          <Clock size={14} aria-hidden="true" />
          <span>{t("confirm.addPaused")}</span>
        </button>

        {enterLocked ? (
          <button
            type="button"
            className="vtx-btn vtx-btn-danger-ghost"
            disabled={actionDisabled}
            data-testid="btn-confirm-start"
            onClick={onStartDangerAnyway}
          >
            <AlertOctagon size={14} aria-hidden="true" />
            <span>{graceLocked ? t("confirm.graceLockHint") : t("confirm.startDangerAnyway")}</span>
          </button>
        ) : (
          <button
            type="submit"
            className="vtx-btn vtx-btn-primary"
            disabled={actionDisabled}
            data-testid="btn-confirm-start"
          >
            <Download size={14} aria-hidden="true" />
            <span>{graceLocked ? t("confirm.graceLockHint") : t("confirm.startNow")}</span>
          </button>
        )}
      </div>
    </footer>
  );
}
