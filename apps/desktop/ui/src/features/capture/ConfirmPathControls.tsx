/**
 * URL, Filename, Save Directory (`useId()`) & Advanced Checksum Controls for `SmartConfirmModal` (`C4-026`, `C4-027`).
 */

import { useId } from "react";
import { useTranslation } from "react-i18next";
import {
  AlertTriangle,
  ChevronDown,
  ChevronUp,
  ExternalLink,
  FolderOpen,
  HardDrive,
} from "lucide-react";
import type { DuplicateMatchDto, StagedDownloadDto } from "../../bindings/client.js";
import { formatBytes } from "../../shared/lib/format.js";
import {
  extractCompoundDisplayExtension,
  replaceDisplayExtension,
} from "../../shared/security/executable-policy.js";

export interface ConfirmPathControlsProps {
  readonly manualMode: boolean;
  readonly isMediaClipboardMode: boolean;
  readonly activeStaged: StagedDownloadDto | null;
  readonly url: string;
  readonly fileName: string;
  readonly saveDir: string;
  readonly originalExt: string;
  readonly extensionAltered: boolean;
  readonly effectiveDuplicate: DuplicateMatchDto | null;
  readonly overwriteExisting: boolean;
  readonly freeBytes: number | null;
  readonly isLowDisk: boolean;
  readonly showAdvanced: boolean;
  readonly expectedHash: string;
  readonly onUrlChange: (val: string) => void;
  readonly onFileNameChange: (val: string) => void;
  readonly onSaveDirChange: (val: string) => void;
  readonly onBrowseFolder: () => void;
  readonly onOverwriteChange: (checked: boolean) => void;
  readonly onToggleAdvanced: () => void;
  readonly onExpectedHashChange: (val: string) => void;
  readonly onJumpToExisting?: (existingId: string) => void;
  readonly onDiscardAfterJump: () => void;
}

export function ConfirmPathControls({
  manualMode,
  isMediaClipboardMode,
  activeStaged,
  url,
  fileName,
  saveDir,
  originalExt,
  extensionAltered,
  effectiveDuplicate,
  overwriteExisting,
  freeBytes,
  isLowDisk,
  showAdvanced,
  expectedHash,
  onUrlChange,
  onFileNameChange,
  onSaveDirChange,
  onBrowseFolder,
  onOverwriteChange,
  onToggleAdvanced,
  onExpectedHashChange,
  onJumpToExisting,
  onDiscardAfterJump,
}: ConfirmPathControlsProps) {
  const { t } = useTranslation();
  const saveDirInputId = useId();

  return (
    <>
      {manualMode ? (
        <label className="vtx-field">
          <span className="vtx-field-label">{t("addDialog.urlLabel")}</span>
          <input
            type="url"
            className="vtx-input vtx-ltr-isolate"
            dir="ltr"
            placeholder={t("addDialog.urlPlaceholder")}
            value={url}
            onChange={(e) => onUrlChange(e.target.value)}
            required
          />
        </label>
      ) : (
        <div
          className="vtx-url-preview vtx-ltr-isolate"
          dir="ltr"
          title={activeStaged?.display_url}
        >
          {activeStaged?.display_url}
        </div>
      )}

      {effectiveDuplicate !== null && (
        <div role="alert" className="vtx-inline-warn">
          <div className="vtx-inline-warn-head">
            <AlertTriangle size={15} aria-hidden="true" />
            <span>{t("addDialog.duplicateWarn", { name: effectiveDuplicate.file_name })}</span>
          </div>
          <div className="vtx-flex-wrap-row">
            <label className="vtx-checkbox-label">
              <input
                type="checkbox"
                checked={overwriteExisting}
                onChange={(e) => onOverwriteChange(e.target.checked)}
              />
              <span>{t("addDialog.overwriteToggle")}</span>
            </label>
            {onJumpToExisting !== undefined && (
              <button
                type="button"
                className="vtx-btn"
                onClick={() => {
                  onJumpToExisting(effectiveDuplicate.existing_id);
                  onDiscardAfterJump();
                }}
              >
                <ExternalLink size={13} aria-hidden="true" />
                <span>{t("confirm.jumpToExisting")}</span>
              </button>
            )}
          </div>
        </div>
      )}

      <label className="vtx-field">
        <span className="vtx-field-label">{t("addDialog.nameLabel")}</span>
        <input
          type="text"
          className="vtx-input vtx-ltr-isolate"
          dir="ltr"
          value={fileName}
          onFocus={(e) => {
            const ext = extractCompoundDisplayExtension(e.currentTarget.value);
            const stemEnd =
              ext.length > 0
                ? e.currentTarget.value.length - ext.length
                : e.currentTarget.value.length;
            if (stemEnd > 0) e.currentTarget.setSelectionRange(0, stemEnd);
          }}
          onChange={(e) => onFileNameChange(e.target.value)}
          required={!isMediaClipboardMode}
        />
        {extensionAltered && (
          <div role="status" className="vtx-inline-warn vtx-mt-xs">
            <span>{t("confirm.extRemovedWarn", { ext: originalExt })}</span>
            <button
              type="button"
              className="vtx-btn"
              onClick={() => onFileNameChange(replaceDisplayExtension(fileName, originalExt))}
            >
              {t("confirm.restoreExt", { ext: originalExt })}
            </button>
          </div>
        )}
      </label>

      <div className="vtx-field">
        <label htmlFor={saveDirInputId} className="vtx-field-label">
          {t("addDialog.dirLabel")}
        </label>
        <div className="vtx-input-group">
          <input
            id={saveDirInputId}
            type="text"
            className="vtx-input vtx-ltr-isolate"
            dir="ltr"
            value={saveDir}
            onChange={(e) => onSaveDirChange(e.target.value)}
            required
          />
          <button type="button" className="vtx-btn" onClick={onBrowseFolder}>
            <FolderOpen size={15} aria-hidden="true" />
            <span>{t("confirm.browse")}</span>
          </button>
        </div>
        {freeBytes !== null && (
          <div className={`vtx-disk-hint vtx-tabular ${isLowDisk ? "vtx-disk-hint-danger" : ""}`}>
            <HardDrive size={13} aria-hidden="true" />
            <span>
              {isLowDisk
                ? t("confirm.lowDiskWarn")
                : t("confirm.freeSpace", { free: formatBytes(freeBytes) })}
            </span>
          </div>
        )}
      </div>

      <div>
        <button
          type="button"
          className="vtx-disclosure-btn"
          onClick={onToggleAdvanced}
          aria-expanded={showAdvanced}
        >
          {showAdvanced ? (
            <ChevronUp size={14} aria-hidden="true" />
          ) : (
            <ChevronDown size={14} aria-hidden="true" />
          )}
          <span>{t("confirm.advancedToggle")}</span>
        </button>

        {showAdvanced && (
          <div className="vtx-advanced-box">
            <label className="vtx-field">
              <span className="vtx-field-label">{t("addDialog.hashLabel")}</span>
              <input
                type="text"
                className="vtx-input vtx-ltr-isolate"
                dir="ltr"
                placeholder={t("addDialog.hashPlaceholder")}
                value={expectedHash}
                onChange={(e) => onExpectedHashChange(e.target.value)}
              />
            </label>
            <label className="vtx-checkbox-label">
              <input
                type="checkbox"
                checked={overwriteExisting}
                onChange={(e) => onOverwriteChange(e.target.checked)}
              />
              <span>{t("addDialog.overwriteToggle")}</span>
            </label>
          </div>
        )}
      </div>
    </>
  );
}
