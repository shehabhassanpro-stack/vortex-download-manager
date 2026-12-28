/**
 * Accessible `TH-23` High-Risk Executable Launch Confirmation Guard (`BP01 §2.7`, `C4-018`).
 *
 * - Renders `role="alertdialog"` with `aria-modal="true"`, `aria-labelledby`, and `aria-describedby`.
 * - Displays sanitized `display_url` provenance (`dir="ltr"`), detected high-risk extension, and
 *   double-extension / Unicode RTLO warnings.
 * - Traps keyboard focus (`Tab` / `Shift+Tab`), auto-focuses `[Cancel]`, handles `Escape`, and
 *   blocks background window shortcuts (`Space`, `Delete`, etc.) while open.
 * - Promotes `[Reveal in Folder]` as primary CTA and styles `[Launch]` as non-primary warning CTA
 *   requiring explicit confirmation (`confirmHighRisk = true`).
 * - Strictly zero inline style attributes (`R4-T01` `style-src 'self'` CSP compliance).
 */

import { useEffect, useId, useRef, type RefObject } from "react";
import { useTranslation } from "react-i18next";
import { ExternalLink, FolderOpen, ShieldAlert, X } from "lucide-react";
import { vortexApi, type DownloadSummaryDto } from "../../bindings/client.js";
import { assessExecutableLaunch, type ExecutableLaunchAssessment } from "./executable-policy.js";

export type ExecutableLaunchItem = Pick<
  DownloadSummaryDto,
  "id" | "file_name" | "display_url" | "save_dir"
>;

export interface ExecutableLaunchDialogProps {
  readonly item: ExecutableLaunchItem | null;
  readonly onCancel: () => void;
  readonly onRevealInFolder?: (id: string) => void;
  readonly onConfirmLaunch?: (id: string, confirmExecutable: true) => void | Promise<void>;
}

const FOCUSABLE_SELECTOR =
  'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

function handleDialogKeyEvent(
  ev: KeyboardEvent,
  dialog: HTMLDivElement,
  onCancel: () => void,
): void {
  if (ev.key === "Escape") {
    ev.preventDefault();
    ev.stopPropagation();
    onCancel();
    return;
  }

  if (ev.key === "Tab") {
    const focusables = Array.from(dialog.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR));
    if (focusables.length === 0) {
      ev.preventDefault();
      return;
    }
    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    const active = document.activeElement;
    if (ev.shiftKey && (active === first || !dialog.contains(active))) {
      ev.preventDefault();
      last?.focus();
    } else if (!ev.shiftKey && (active === last || !dialog.contains(active))) {
      ev.preventDefault();
      first?.focus();
    }
    ev.stopPropagation();
    return;
  }

  // Block global workspace shortcuts (Space/Delete/Ctrl+N/etc.) from leaking to background UI.
  const targetNode = ev.target instanceof Node ? ev.target : null;
  if (targetNode === null || !dialog.contains(targetNode)) {
    ev.preventDefault();
    ev.stopPropagation();
  } else if (ev.key === "Delete" || (ev.key === " " && !(ev.target instanceof HTMLButtonElement))) {
    ev.preventDefault();
    ev.stopPropagation();
  } else {
    ev.stopPropagation();
  }
}

function useExecDialogFocusTrap(
  active: boolean,
  dialogRef: RefObject<HTMLDivElement | null>,
  cancelBtnRef: RefObject<HTMLButtonElement | null>,
  onCancel: () => void,
): void {
  useEffect(() => {
    if (!active) return undefined;
    const prevActive =
      document.activeElement instanceof HTMLElement ? document.activeElement : null;
    cancelBtnRef.current?.focus();

    const onWindowKeyDown = (ev: KeyboardEvent): void => {
      const dialog = dialogRef.current;
      if (dialog !== null) {
        handleDialogKeyEvent(ev, dialog, onCancel);
      }
    };

    window.addEventListener("keydown", onWindowKeyDown, true);
    return () => {
      window.removeEventListener("keydown", onWindowKeyDown, true);
      prevActive?.focus();
    };
  }, [active, dialogRef, cancelBtnRef, onCancel]);
}

function ExecLaunchProvenanceBody({
  item,
  assessment,
  descriptionId,
}: {
  readonly item: ExecutableLaunchItem;
  readonly assessment: ExecutableLaunchAssessment;
  readonly descriptionId: string;
}) {
  const { t } = useTranslation();
  return (
    <div className="vtx-exec-guard-content">
      <p id={descriptionId} className="vtx-exec-guard-copy">
        {t("confirm.execOpenConfirmBody", { name: item.file_name })}
      </p>

      {assessment.hasDoubleExtension && (
        <div className="vtx-exec-guard-alert" role="note">
          {t("confirm.execOpenDoubleExtWarn")}
        </div>
      )}

      {assessment.hasBidiSpoof && (
        <div className="vtx-exec-guard-alert" role="note">
          {t("confirm.execOpenBidiWarn")}
        </div>
      )}

      <div className="vtx-exec-guard-meta">
        {assessment.extension.length > 0 && (
          <div className="vtx-exec-guard-meta-row">
            <span className="vtx-exec-guard-label">{t("confirm.execOpenExtensionBadge")}</span>
            <code className="vtx-ltr-isolate vtx-pill vtx-pill-warning" dir="ltr">
              .{assessment.extension}
            </code>
          </div>
        )}
        <div className="vtx-exec-guard-meta-row">
          <span className="vtx-exec-guard-label">{t("confirm.execOpenProvenance")}</span>
          <code className="vtx-ltr-isolate vtx-exec-guard-value" dir="ltr">
            {item.display_url}
          </code>
        </div>
      </div>
    </div>
  );
}

export function ExecutableLaunchDialog({
  item,
  onCancel,
  onRevealInFolder,
  onConfirmLaunch,
}: ExecutableLaunchDialogProps) {
  const { t } = useTranslation();
  const dialogRef = useRef<HTMLDivElement | null>(null);
  const cancelBtnRef = useRef<HTMLButtonElement | null>(null);
  const headingId = useId();
  const descriptionId = useId();

  useExecDialogFocusTrap(item !== null, dialogRef, cancelBtnRef, onCancel);

  if (item === null) {
    return null;
  }

  const assessment = assessExecutableLaunch(item.file_name);
  const elevatedDanger =
    assessment.hasDoubleExtension || assessment.hasBidiSpoof || assessment.isWeaponized;

  const handleConfirm = (): void => {
    if (onConfirmLaunch !== undefined) {
      void onConfirmLaunch(item.id, true);
    } else {
      void vortexApi.openDownloadedFile(item.id, true);
    }
  };

  const handleReveal = (): void => {
    if (onRevealInFolder !== undefined) {
      onRevealInFolder(item.id);
    } else {
      void vortexApi.revealInFolder(item.id);
    }
    onCancel();
  };

  return (
    <div className="vtx-modal-scrim">
      <div
        ref={dialogRef}
        role="alertdialog"
        aria-modal="true"
        aria-labelledby={headingId}
        aria-describedby={descriptionId}
        className="vtx-exec-guard-card"
      >
        <header className="vtx-confirm-header">
          <div className="vtx-confirm-title-group">
            <ShieldAlert
              size={20}
              aria-hidden="true"
              className={
                elevatedDanger
                  ? "vtx-exec-guard-icon vtx-exec-guard-icon-danger"
                  : "vtx-exec-guard-icon"
              }
            />
            <h2 id={headingId} className="vtx-confirm-heading">
              {t("confirm.execOpenConfirmTitle")}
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

        <ExecLaunchProvenanceBody
          item={item}
          assessment={assessment}
          descriptionId={descriptionId}
        />

        <footer className="vtx-confirm-footer-end">
          <button
            ref={cancelBtnRef}
            type="button"
            className="vtx-btn"
            data-testid="btn-exec-cancel"
            onClick={onCancel}
          >
            {t("confirm.cancel")}
          </button>

          <button
            type="button"
            className="vtx-btn vtx-btn-primary"
            data-testid="btn-exec-reveal"
            onClick={handleReveal}
          >
            <FolderOpen size={14} aria-hidden="true" />
            <span>{t("confirm.execOpenRevealPrimary")}</span>
          </button>

          <button
            type="button"
            className="vtx-btn vtx-btn-danger-ghost"
            data-testid="btn-exec-launch"
            onClick={handleConfirm}
          >
            <ExternalLink size={14} aria-hidden="true" />
            <span>{t("confirm.execOpenProceed")}</span>
          </button>
        </footer>
      </div>
    </div>
  );
}
