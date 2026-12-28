/**
 * Smart Capture Confirmation & New Download Modal (`BP01 §2.7`, `C4-022`, `C4-023`).
 *
 * - Render-synchronous monotonic `350ms` `TH-20` grace lock (`useSynchronousGraceLock`).
 * - Locks `Enter` & auto-focuses prominent `[Discard]` on `Danger`, `WeaponizedScriptOrShortcut`,
 *   and `HtmlTrap`, demoting `[Download Anyway]` to secondary non-submit ghost button.
 * - Synchronously clears `manualPreview` on URL edits & discards superseded/late `16 MiB` probes.
 * - Routes `media_url` clipboard notices cleanly without HTTP `HtmlTrap` false positives.
 */

import { useCallback, useEffect, useId, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import {
  AlertTriangle,
  ChevronDown,
  ChevronUp,
  ExternalLink,
  Film,
  FolderOpen,
  HardDrive,
  Trash2,
} from "lucide-react";
import {
  normalizeApiError,
  vortexApi,
  type AddDownloadPreviewDto,
  type ClipboardUrlDetectedDto,
  type ContentSecurityAssessment,
  type Priority,
  type QueueDto,
  type StagedDownloadDto,
} from "../../bindings/client.js";
import { formatBytes } from "../../shared/lib/format.js";
import { useFocusTrap } from "../../shared/ui/useFocusTrap.js";
import {
  ConfirmModalFooter,
  ConfirmModalHeader,
  ConfirmQueuePriorityRow,
} from "./ConfirmModalSections.js";
import {
  SecurityShieldBanner,
  extractExtension,
  replaceExtension,
} from "./SecurityShieldBanner.js";
import { DEFAULT_GRACE_LOCK_MS, useSynchronousGraceLock } from "./useGraceLock.js";

const HTTP_URL_RE = /^https?:\/\//i;
const PROBEABLE_URL_RE = /^(?:https?|ftps?):\/\//i;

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
  const activeStaged: StagedDownloadDto | null =
    !manualMode && stagedQueue.length > 0 ? (stagedQueue[0] ?? null) : null;
  const activeStagedId = activeStaged?.staged_id ?? null;
  const isMediaClipboardMode =
    manualMode && mediaNotice !== null && mediaNotice.kind === "media_url";

  const [url, setUrl] = useState(initialUrl);
  const [fileName, setFileName] = useState(mediaNotice?.suggested_filename ?? "");
  const [saveDir, setSaveDir] = useState(defaultSaveDir);
  const [queueId, setQueueId] = useState("main");
  const [priority, setPriority] = useState<Priority>("normal");
  const [queues, setQueues] = useState<readonly QueueDto[]>([]);
  const [expectedHash, setExpectedHash] = useState("");
  const [overwriteExisting, setOverwriteExisting] = useState(false);
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [manualPreview, setManualPreview] = useState<AddDownloadPreviewDto | null>(null);
  const [freeBytes, setFreeBytes] = useState<number | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [busyAction, setBusyAction] = useState(false);
  const [errorMsg, setErrorMsg] = useState("");

  const dialogRef = useRef<HTMLDivElement | null>(null);
  const discardBtnRef = useRef<HTMLButtonElement | null>(null);
  const activeManualProbeIdRef = useRef<string | null>(null);
  const userEditedNameRef = useRef(false);
  const userEditedDirRef = useRef(false);
  const headingId = useId();

  const graceLocked = useSynchronousGraceLock(activeStagedId, DEFAULT_GRACE_LOCK_MS);

  const releaseActiveManualProbe = useCallback((): void => {
    const prevId = activeManualProbeIdRef.current;
    if (prevId !== null) {
      activeManualProbeIdRef.current = null;
      void vortexApi.discardStagedDownload(prevId).catch(() => undefined);
    }
  }, []);

  useEffect(() => {
    let cancelled = false;
    void vortexApi
      .listQueues()
      .then((list) => {
        if (!cancelled) setQueues(list);
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    return () => {
      releaseActiveManualProbe();
    };
  }, [releaseActiveManualProbe]);

  useEffect(() => {
    if (activeStaged === null) return;
    userEditedNameRef.current = false;
    userEditedDirRef.current = false;
    setUrl(activeStaged.display_url);
    setFileName(activeStaged.suggested_file_name);
    setSaveDir(activeStaged.suggested_save_dir);
    setFreeBytes(activeStaged.free_disk_bytes);
    setExpectedHash("");
    setOverwriteExisting(false);
    setErrorMsg("");
  }, [activeStagedId]);

  useEffect(() => {
    if (!manualMode) return;
    userEditedNameRef.current = false;
    userEditedDirRef.current = false;
    setUrl(initialUrl);
    if (defaultSaveDir.length > 0 && saveDir.length === 0) {
      setSaveDir(defaultSaveDir);
    }
  }, [manualMode, initialUrl, defaultSaveDir]);

  useEffect(() => {
    if (!manualMode || isMediaClipboardMode) {
      setManualPreview(null);
      return undefined;
    }
    const trimmed = url.trim();
    if (!PROBEABLE_URL_RE.test(trimmed)) {
      setManualPreview(null);
      return undefined;
    }
    let cancelled = false;
    const timer = window.setTimeout(() => {
      void vortexApi
        .prepareAddDownload(trimmed)
        .then((p) => {
          if (cancelled) {
            void vortexApi.discardStagedDownload(p.staged_id).catch(() => undefined);
            return;
          }
          if (
            activeManualProbeIdRef.current !== null &&
            activeManualProbeIdRef.current !== p.staged_id
          ) {
            void vortexApi
              .discardStagedDownload(activeManualProbeIdRef.current)
              .catch(() => undefined);
          }
          activeManualProbeIdRef.current = p.staged_id;
          setManualPreview(p);
          if (!userEditedNameRef.current) setFileName(p.suggested_file_name);
          if (!userEditedDirRef.current) setSaveDir(p.suggested_save_dir);
          setFreeBytes(p.free_disk_bytes);
          setErrorMsg("");
        })
        .catch(() => undefined);
    }, 180);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [isMediaClipboardMode, manualMode, url]);

  useEffect(() => {
    const trimmedDir = saveDir.trim();
    if (trimmedDir.length === 0) return undefined;
    let cancelled = false;
    const timer = window.setTimeout(() => {
      void vortexApi
        .getFreeDiskBytes(trimmedDir)
        .then((bytes) => {
          if (!cancelled) setFreeBytes(bytes);
        })
        .catch(() => undefined);
    }, 250);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [saveDir]);

  const effectiveSecurity: ContentSecurityAssessment | null =
    activeStaged?.security ?? manualPreview?.security ?? null;
  const effectiveTotalSize: number | null =
    activeStaged?.total_size ?? manualPreview?.total_size ?? null;
  const effectiveSupportsRange: boolean =
    activeStaged?.supports_range ?? manualPreview?.supports_range ?? false;
  const effectiveDuplicate = activeStaged?.duplicate ?? manualPreview?.duplicate ?? null;
  const effectiveServerChecksum =
    activeStaged?.server_checksum ?? manualPreview?.server_checksum ?? null;
  const effectiveCategory =
    activeStaged?.category_id ??
    manualPreview?.category_id ??
    (isMediaClipboardMode ? "video" : "others");
  const originalFileName =
    activeStaged?.suggested_file_name ?? manualPreview?.suggested_file_name ?? "";
  const originalExt = extractExtension(originalFileName);
  const extensionAltered =
    originalExt.length > 0 &&
    fileName.trim().length > 0 &&
    !fileName.trim().toLowerCase().endsWith(originalExt.toLowerCase());

  const isDanger = effectiveSecurity?.risk_level === "danger";
  const isWeaponized =
    effectiveSecurity?.warnings.includes("weaponized_script_or_shortcut") ?? false;
  const isHtmlTrap = effectiveSecurity?.warnings.includes("html_trap") ?? false;
  const enterLocked =
    (effectiveSecurity?.block_enter_shortcut ?? false) || isDanger || isWeaponized || isHtmlTrap;
  const isInteractiveViewer =
    !isMediaClipboardMode &&
    (manualPreview?.url_provider_hint === "interactive_viewer" || isHtmlTrap);
  const isLowDisk =
    freeBytes !== null && effectiveTotalSize !== null && effectiveTotalSize > freeBytes;
  const blockableHost = activeStaged?.security.origin_host ?? "";

  useEffect(() => {
    if (enterLocked) discardBtnRef.current?.focus();
  }, [enterLocked, activeStagedId]);

  const handleDiscard = useCallback(async (): Promise<void> => {
    if (submitting || busyAction) return;
    setBusyAction(true);
    try {
      if (activeStaged !== null) {
        await onDiscardStaged(activeStaged.staged_id);
        return;
      }
      releaseActiveManualProbe();
      setManualPreview(null);
      onCloseManual();
    } finally {
      setBusyAction(false);
    }
  }, [
    activeStaged,
    busyAction,
    onCloseManual,
    onDiscardStaged,
    releaseActiveManualProbe,
    submitting,
  ]);

  useFocusTrap({
    active: true,
    containerRef: dialogRef,
    ...(enterLocked ? { initialFocusRef: discardBtnRef } : {}),
    onEscape: () => void handleDiscard(),
  });

  const handleBrowseFolder = async (): Promise<void> => {
    try {
      const picked = await vortexApi.pickFolder(saveDir || undefined);
      if (picked !== null && picked.length > 0) {
        userEditedDirRef.current = true;
        setSaveDir(picked);
        setFreeBytes(await vortexApi.getFreeDiskBytes(picked));
      }
    } catch {
      // Picker cancelled
    }
  };

  const handleSubmit = async (autoStart: boolean): Promise<void> => {
    if (graceLocked || submitting || busyAction) return;
    setSubmitting(true);
    setErrorMsg("");
    try {
      const stagedId = activeStaged?.staged_id ?? manualPreview?.staged_id;
      const trimmedFileName = fileName.trim();
      const trimmedSaveDir = saveDir.trim();
      const trimmedHash = expectedHash.trim();
      await vortexApi.addDownload({
        ...(stagedId !== undefined ? { stagedId } : {}),
        url: url.trim(),
        ...(trimmedFileName.length > 0 ? { fileName: trimmedFileName } : {}),
        ...(trimmedSaveDir.length > 0 ? { saveDir: trimmedSaveDir } : {}),
        categoryId: effectiveCategory,
        queueId,
        priority,
        ...(trimmedHash.length > 0 ? { expectedChecksum: trimmedHash } : {}),
        autoStart,
        overwriteExisting,
      });
      activeManualProbeIdRef.current = null;
      onConfirmed();
    } catch (err) {
      const apiErr = normalizeApiError(err);
      setErrorMsg(
        t(apiErr.userMessageKey, {
          replace: apiErr.messageParams,
          defaultValue: apiErr.technicalDetail || t("errors.fallback"),
        }),
      );
    } finally {
      setSubmitting(false);
    }
  };

  const handleOpenInBrowser = async (): Promise<void> => {
    const trimmed = url.trim();
    if (!HTTP_URL_RE.test(trimmed)) return;
    try {
      await vortexApi.openExternalUrl(trimmed);
      await handleDiscard();
    } catch (err) {
      const apiErr = normalizeApiError(err);
      setErrorMsg(
        t(apiErr.userMessageKey, {
          replace: apiErr.messageParams,
          defaultValue: t("errors.fallback"),
        }),
      );
    }
  };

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
        activeStaged={activeStaged}
        stagedCount={stagedQueue.length}
        isMediaClipboardMode={isMediaClipboardMode}
        effectiveCategory={effectiveCategory}
        fileName={fileName}
        effectiveTotalSize={effectiveTotalSize}
        canonicalTransformed={manualPreview?.canonical_url_transformed === true}
        effectiveSupportsRange={effectiveSupportsRange}
        effectiveServerChecksum={effectiveServerChecksum}
        busyAction={busyAction}
        onOpenMainWindow={() => void vortexApi.openMainWindow()}
        onDiscard={() => void handleDiscard()}
      />

      {activeStaged !== null && (activeStaged.burst_quarantined || stagedQueue.length > 1) && (
        <div role="alert" className="vtx-burst-banner">
          <div className="vtx-burst-text">
            <AlertTriangle size={16} aria-hidden="true" />
            <span>{t("confirm.burstBanner")}</span>
          </div>
          {stagedQueue.length > 1 && (
            <button
              type="button"
              className="vtx-btn vtx-btn-danger-ghost"
              disabled={busyAction}
              onClick={async () => {
                setBusyAction(true);
                try {
                  await onDiscardAllStaged();
                } finally {
                  setBusyAction(false);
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
          if (enterLocked || graceLocked) return;
          void handleSubmit(true);
        }}
      >
        {isMediaClipboardMode && (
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

        {!isMediaClipboardMode && effectiveSecurity !== null && (
          <SecurityShieldBanner security={effectiveSecurity} />
        )}

        {isInteractiveViewer && HTTP_URL_RE.test(url.trim()) && (
          <div className="vtx-flex-end">
            <button type="button" className="vtx-btn" onClick={() => void handleOpenInBrowser()}>
              <ExternalLink size={14} aria-hidden="true" />
              <span>{t("confirm.openInBrowser")}</span>
            </button>
          </div>
        )}

        {manualMode ? (
          <label className="vtx-field">
            <span className="vtx-field-label">{t("addDialog.urlLabel")}</span>
            <input
              type="url"
              className="vtx-input vtx-ltr-isolate"
              dir="ltr"
              placeholder={t("addDialog.urlPlaceholder")}
              value={url}
              onChange={(e) => {
                releaseActiveManualProbe();
                setManualPreview(null);
                setUrl(e.target.value);
              }}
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
                  onChange={(e) => setOverwriteExisting(e.target.checked)}
                />
                <span>{t("addDialog.overwriteToggle")}</span>
              </label>
              {onJumpToExisting !== undefined && (
                <button
                  type="button"
                  className="vtx-btn"
                  onClick={() => {
                    onJumpToExisting(effectiveDuplicate.existing_id);
                    void handleDiscard();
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
              const ext = extractExtension(e.currentTarget.value);
              const stemEnd =
                ext.length > 0
                  ? e.currentTarget.value.length - ext.length
                  : e.currentTarget.value.length;
              if (stemEnd > 0) e.currentTarget.setSelectionRange(0, stemEnd);
            }}
            onChange={(e) => {
              userEditedNameRef.current = true;
              setFileName(e.target.value);
            }}
            required={!isMediaClipboardMode}
          />
          {extensionAltered && (
            <div role="status" className="vtx-inline-warn vtx-mt-xs">
              <span>{t("confirm.extRemovedWarn", { ext: originalExt })}</span>
              <button
                type="button"
                className="vtx-btn"
                onClick={() => {
                  userEditedNameRef.current = true;
                  setFileName((prev) => replaceExtension(prev, originalExt));
                }}
              >
                {t("confirm.restoreExt", { ext: originalExt })}
              </button>
            </div>
          )}
        </label>

        <div className="vtx-field">
          <label htmlFor="vtx-confirm-dir" className="vtx-field-label">
            {t("addDialog.dirLabel")}
          </label>
          <div className="vtx-input-group">
            <input
              id="vtx-confirm-dir"
              type="text"
              className="vtx-input vtx-ltr-isolate"
              dir="ltr"
              value={saveDir}
              onChange={(e) => {
                userEditedDirRef.current = true;
                setSaveDir(e.target.value);
              }}
              required
            />
            <button type="button" className="vtx-btn" onClick={() => void handleBrowseFolder()}>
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

        <ConfirmQueuePriorityRow
          queues={queues}
          queueId={queueId}
          priority={priority}
          onChangeQueue={setQueueId}
          onChangePriority={setPriority}
        />

        <div>
          <button
            type="button"
            className="vtx-disclosure-btn"
            onClick={() => setShowAdvanced((v) => !v)}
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
                  onChange={(e) => setExpectedHash(e.target.value)}
                />
              </label>
              <label className="vtx-checkbox-label">
                <input
                  type="checkbox"
                  checked={overwriteExisting}
                  onChange={(e) => setOverwriteExisting(e.target.checked)}
                />
                <span>{t("addDialog.overwriteToggle")}</span>
              </label>
            </div>
          )}
        </div>

        {errorMsg.length > 0 && (
          <div role="alert" className="vtx-inline-error">
            {errorMsg}
          </div>
        )}

        <ConfirmModalFooter
          discardBtnRef={discardBtnRef}
          activeStaged={activeStaged}
          blockableHost={blockableHost}
          enterLocked={enterLocked}
          graceLocked={graceLocked}
          submitting={submitting}
          busyAction={busyAction}
          onDiscard={() => void handleDiscard()}
          onBlockHost={async () => {
            if (activeStaged === null) return;
            setBusyAction(true);
            try {
              await onBlockHost(activeStaged.staged_id, blockableHost);
            } finally {
              setBusyAction(false);
            }
          }}
          onAddPaused={() => void handleSubmit(false)}
          onStartDangerAnyway={() => void handleSubmit(true)}
        />
      </form>
    </div>
  );

  if (standaloneWindow) {
    return <main className="vtx-standalone-confirm-shell">{dialogCard}</main>;
  }
  return <div className="vtx-modal-scrim">{dialogCard}</div>;
}
