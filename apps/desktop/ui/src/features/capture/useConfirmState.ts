/**
 * State & Lifecycle Hook for `SmartConfirmModal` (`features/capture/useConfirmState.ts` — `C4-026`).
 */

import { useCallback, useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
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
import { extractCompoundDisplayExtension } from "../../shared/security/executable-policy.js";
import { DEFAULT_GRACE_LOCK_MS, useSynchronousGraceLock } from "./useGraceLock.js";

export const HTTP_URL_RE = /^https?:\/\//i;
const PROBEABLE_URL_RE = /^(?:https?|ftps?):\/\//i;

export interface UseConfirmStateOptions {
  readonly stagedQueue: readonly StagedDownloadDto[];
  readonly manualMode: boolean;
  readonly initialUrl: string;
  readonly mediaNotice: ClipboardUrlDetectedDto | null;
  readonly defaultSaveDir: string;
  readonly onConfirmed: () => void;
  readonly onDiscardStaged: (stagedId: string) => Promise<void>;
  readonly onCloseManual: () => void;
}

export function useConfirmState({
  stagedQueue,
  manualMode,
  initialUrl,
  mediaNotice,
  defaultSaveDir,
  onConfirmed,
  onDiscardStaged,
  onCloseManual,
}: UseConfirmStateOptions) {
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

  const activeManualProbeIdRef = useRef<string | null>(null);
  const userEditedNameRef = useRef(false);
  const userEditedDirRef = useRef(false);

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
  const originalExt = extractCompoundDisplayExtension(originalFileName);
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

  const handleUrlChange = (nextUrl: string): void => {
    releaseActiveManualProbe();
    setManualPreview(null);
    setUrl(nextUrl);
  };

  const handleFileNameChange = (nextName: string): void => {
    userEditedNameRef.current = true;
    setFileName(nextName);
  };

  const handleSaveDirChange = (nextDir: string): void => {
    userEditedDirRef.current = true;
    setSaveDir(nextDir);
  };

  return {
    activeStaged,
    activeStagedId,
    isMediaClipboardMode,
    url,
    fileName,
    saveDir,
    queueId,
    setQueueId,
    priority,
    setPriority,
    queues,
    expectedHash,
    setExpectedHash,
    overwriteExisting,
    setOverwriteExisting,
    showAdvanced,
    setShowAdvanced,
    manualPreview,
    freeBytes,
    submitting,
    busyAction,
    setBusyAction,
    errorMsg,
    graceLocked,
    effectiveSecurity,
    effectiveTotalSize,
    effectiveSupportsRange,
    effectiveDuplicate,
    effectiveServerChecksum,
    effectiveCategory,
    originalExt,
    extensionAltered,
    enterLocked,
    isInteractiveViewer,
    isLowDisk,
    blockableHost,
    handleDiscard,
    handleBrowseFolder,
    handleSubmit,
    handleOpenInBrowser,
    handleUrlChange,
    handleFileNameChange,
    handleSaveDirChange,
  };
}
