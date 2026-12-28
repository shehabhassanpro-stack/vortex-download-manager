/**
 * Workspace Overlay Dialogs & Notification Banners (`C4-019`, `C4-020`).
 *
 * - `PermanentDeleteDialog`: Red `role="alertdialog"` for `Shift+Delete` (`UX-M11`).
 * - `PostActionBanner`: Cancellable `30s` scheduled post-action countdown (`cmd_cancel_post_action`).
 * - `UndoToastStack`: Multi-slot (`max 5`) hover/focus-pausable undo delete toasts.
 * - `ActionErrorToast`: Dismissible normalized `ApiError` toast for failed store actions.
 */

import type { ApiError } from "@vortex/protocol";
import { useId, useRef } from "react";
import { useTranslation } from "react-i18next";
import { AlertTriangle, Trash2, Undo2, X } from "lucide-react";
import type { DownloadSummaryDto, PostActionCountdownDto } from "../../bindings/client.js";
import { useFocusTrap } from "../../shared/ui/useFocusTrap.js";
import type { UndoState } from "./store.js";

interface PermanentDeleteDialogProps {
  readonly items: readonly DownloadSummaryDto[];
  readonly onCancel: () => void;
  readonly onConfirm: () => void;
}

export function PermanentDeleteDialog({ items, onCancel, onConfirm }: PermanentDeleteDialogProps) {
  const { t } = useTranslation();
  const dialogRef = useRef<HTMLDivElement | null>(null);
  const cancelBtnRef = useRef<HTMLButtonElement | null>(null);
  const headingId = useId();
  const descId = useId();

  useFocusTrap({
    active: items.length > 0,
    containerRef: dialogRef,
    initialFocusRef: cancelBtnRef,
    onEscape: onCancel,
  });

  if (items.length === 0) return null;

  const displayName =
    items.length === 1
      ? (items[0]?.file_name ?? "")
      : t("toolbar.itemsCount", { count: items.length });

  return (
    <div className="vtx-modal-scrim">
      <div
        ref={dialogRef}
        role="alertdialog"
        aria-modal="true"
        aria-labelledby={headingId}
        aria-describedby={descId}
        className="vtx-exec-guard-card"
      >
        <header className="vtx-confirm-header">
          <div className="vtx-confirm-title-group">
            <AlertTriangle
              size={20}
              aria-hidden="true"
              className="vtx-exec-guard-icon vtx-exec-guard-icon-danger"
            />
            <h2 id={headingId} className="vtx-confirm-heading">
              {t("confirm.permDeleteTitle")}
            </h2>
          </div>
          <button
            type="button"
            className="vtx-icon-btn"
            aria-label={t("confirm.cancel")}
            onClick={onCancel}
          >
            <X size={16} aria-hidden="true" />
          </button>
        </header>

        <p id={descId} className="vtx-exec-guard-body">
          {t("confirm.permDeleteBody", { name: displayName })}
        </p>

        <footer className="vtx-confirm-footer-end">
          <button ref={cancelBtnRef} type="button" className="vtx-btn" onClick={onCancel}>
            {t("confirm.cancel")}
          </button>
          <button
            type="button"
            className="vtx-btn vtx-btn-danger"
            data-testid="btn-confirm-permanent-delete"
            onClick={onConfirm}
          >
            <Trash2 size={14} aria-hidden="true" />
            <span>{t("confirm.permDeleteConfirm")}</span>
          </button>
        </footer>
      </div>
    </div>
  );
}

interface PostActionBannerProps {
  readonly countdown: PostActionCountdownDto | null;
  readonly onCancel: (queueId: string) => void;
}

export function PostActionBanner({ countdown, onCancel }: PostActionBannerProps) {
  const { t } = useTranslation();
  if (countdown === null) return null;

  const actionLabel = t(`confirm.postAction_${countdown.action}`, {
    defaultValue: countdown.action,
  });

  return (
    <div
      role="alertdialog"
      aria-label={t("confirm.postActionTitle")}
      className="vtx-post-action-banner"
      data-testid="post-action-banner"
    >
      <span className="vtx-inline-gap-sm">
        <AlertTriangle size={15} aria-hidden="true" />
        <span>
          {t("confirm.postActionBody", {
            action: actionLabel,
            seconds: countdown.seconds_remaining,
          })}
        </span>
      </span>
      <button
        type="button"
        className="vtx-btn vtx-btn-danger"
        data-testid="btn-cancel-post-action"
        onClick={() => onCancel(countdown.queue_id)}
      >
        {t("confirm.postActionCancel")}
      </button>
    </div>
  );
}

interface UndoToastStackProps {
  readonly stack: readonly UndoState[];
  readonly onUndo: (id: string) => void;
  readonly onPauseTimers: () => void;
  readonly onResumeTimers: () => void;
}

export function UndoToastStack({
  stack,
  onUndo,
  onPauseTimers,
  onResumeTimers,
}: UndoToastStackProps) {
  const { t } = useTranslation();
  if (stack.length === 0) return null;

  return (
    <div
      className="vtx-undo-stack"
      onMouseEnter={onPauseTimers}
      onMouseLeave={onResumeTimers}
      onFocus={onPauseTimers}
      onBlur={onResumeTimers}
    >
      {stack.map((entry) => (
        <div key={entry.id} role="status" aria-live="polite" className="vtx-undo-toast">
          <span>{t("toolbar.undoDeleted", { name: entry.fileName })}</span>
          <button
            type="button"
            className="vtx-btn vtx-btn-primary"
            onClick={() => onUndo(entry.id)}
          >
            <Undo2 size={14} aria-hidden="true" />
            <span>{t("toolbar.undoAction")}</span>
          </button>
        </div>
      ))}
    </div>
  );
}

interface ActionErrorToastProps {
  readonly error: ApiError | null;
  readonly onDismiss: () => void;
}

export function ActionErrorToast({ error, onDismiss }: ActionErrorToastProps) {
  const { t } = useTranslation();
  if (error === null) return null;

  const message = t(error.userMessageKey, {
    replace: error.messageParams,
    defaultValue: t("errors.fallback"),
  });

  return (
    <div role="alert" className="vtx-action-error-toast" data-testid="action-error-toast">
      <span>
        {message} (
        <code className="vtx-ltr-isolate" dir="ltr">
          {error.code}
        </code>
        )
      </span>
      <button
        type="button"
        className="vtx-icon-btn"
        aria-label={t("confirm.cancel")}
        onClick={onDismiss}
      >
        <X size={14} aria-hidden="true" />
      </button>
    </div>
  );
}
