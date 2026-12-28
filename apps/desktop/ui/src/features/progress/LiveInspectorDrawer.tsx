/**
 * Dockable Live Inspector Drawer (`512-Bin` Segment Map + `60s` Speed Chart — `C1-004`, `C4-024`).
 *
 * - Subscribes directly to leaf `10 Hz` telemetry (`useDownloadRowTelemetry` / `useDownloadSpeedHistory`).
 * - Clears stale `details` immediately when switching rows (zero cross-row checksum flash).
 * - Promotes `[Reveal in Folder]` as primary CTA for completed high-risk executables (`TH-23`).
 * - Dispatches ALL `16 / 16` `SuggestedAction` variants cleanly via `suggestedActions.ts`.
 * - Strictly zero JSX `style={{...}}` attributes (`style-src 'self'` CSP compliance).
 */

import type { SuggestedAction } from "@vortex/protocol";
import { useEffect, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import {
  CheckCircle2,
  ExternalLink,
  FolderOpen,
  KeyRound,
  Pause,
  Play,
  ShieldAlert,
  ShieldCheck,
  X,
} from "lucide-react";
import {
  normalizeApiError,
  vortexApi,
  type ChecksumVerificationDto,
  type DownloadDetailsDto,
  type DownloadSummaryDto,
} from "../../bindings/client.js";
import { SegmentBarCanvas } from "../../SegmentBarCanvas.js";
import { formatBytes, formatBytesDual, formatEta, formatSpeed } from "../../shared/lib/format.js";
import { isExecutableFilename } from "../../shared/security/executable-policy.js";
import { FileTypeBadge } from "../../shared/ui/FileTypeBadge.js";
import { SpeedChartCanvas } from "../../shared/ui/SpeedChartCanvas.js";
import { VtxErrorCard } from "../../shared/ui/VtxErrorCard.js";
import { useDownloadRowTelemetry, useDownloadSpeedHistory } from "../downloads/index.js";
import { LinkRefreshPanel } from "./LinkRefreshPanel.js";
import { dispatchSuggestedAction } from "./suggestedActions.js";

interface LiveInspectorDrawerProps {
  readonly item: DownloadSummaryDto | null;
  readonly liveBins?: readonly number[];
  readonly speedHistory?: readonly number[];
  readonly protocol?: string;
  readonly concurrencyMode?: string;
  readonly theme: "dark" | "light";
  readonly onTogglePauseResume: (item: DownloadSummaryDto) => void;
  readonly onRevealInFolder: (id: string) => void;
  readonly onOpenFile: (item: DownloadSummaryDto) => void;
  readonly onOpenDiagnostics?: (autoPreview?: boolean) => void;
  readonly onInspectUrl?: (url: string) => void;
  readonly onRefresh?: () => void;
  readonly onLinkRefreshed?: (updated: DownloadSummaryDto) => void;
  readonly refreshRequestNonce?: number;
  readonly onClose: () => void;
}

const EMPTY_512_BINS = new Uint8Array(512);
const FULL_512_BINS = new Uint8Array(512).fill(1);

export function LiveInspectorDrawer({
  item,
  liveBins: propBins,
  speedHistory: propSpeedHistory,
  protocol: propProtocol,
  concurrencyMode: propConcurrencyMode,
  theme,
  onTogglePauseResume,
  onRevealInFolder,
  onOpenFile,
  onOpenDiagnostics,
  onInspectUrl,
  onRefresh,
  onLinkRefreshed,
  refreshRequestNonce = 0,
  onClose,
}: LiveInspectorDrawerProps) {
  const { t } = useTranslation();
  const itemId = item?.id ?? null;

  const liveTelemetry = useDownloadRowTelemetry(itemId);
  const storeSpeedHistory = useDownloadSpeedHistory(itemId);

  const [details, setDetails] = useState<DownloadDetailsDto | null>(null);
  const [hashInput, setHashInput] = useState("");
  const [verifying, setVerifying] = useState(false);
  const [verifyResult, setVerifyResult] = useState<ChecksumVerificationDto | null>(null);
  const [verifyError, setVerifyError] = useState("");
  const [localRefreshNonce, setLocalRefreshNonce] = useState(0);
  const [credentialsOpen, setCredentialsOpen] = useState(false);
  const [credentialsUrl, setCredentialsUrl] = useState("");
  const [applyingCredentials, setApplyingCredentials] = useState(false);
  const [actionStatus, setActionStatus] = useState("");
  const [actionError, setActionError] = useState("");

  // Immediately clear stale details & per-item UI state when switching rows (`C4-024`)
  useEffect(() => {
    setDetails(null);
    setHashInput("");
    setVerifyResult(null);
    setVerifyError("");
    setLocalRefreshNonce(0);
    setCredentialsOpen(false);
    setCredentialsUrl("");
    setActionStatus("");
    setActionError("");
  }, [itemId]);

  const effectiveStateSlug = liveTelemetry?.state_slug ?? item?.state_slug ?? "";

  useEffect(() => {
    if (itemId === null) {
      setDetails(null);
      return undefined;
    }
    let cancelled = false;
    void vortexApi
      .getDownloadDetails(itemId)
      .then((d) => {
        if (!cancelled) setDetails(d);
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
    };
  }, [itemId, effectiveStateSlug]);

  const effectiveBins = propBins ?? liveTelemetry?.bins;
  const effectiveSpeedHistory = propSpeedHistory ?? storeSpeedHistory;
  const effectiveProtocol = propProtocol ?? liveTelemetry?.protocol;
  const effectiveConcurrencyMode = propConcurrencyMode ?? liveTelemetry?.concurrency_mode;
  const effectiveDownloaded = liveTelemetry?.downloaded_bytes ?? item?.downloaded_bytes ?? 0;
  const effectiveTotal = liveTelemetry?.total_size ?? item?.total_size ?? null;
  const effectiveSpeedBps = liveTelemetry?.speed_fast_bps ?? item?.speed_bps ?? 0;
  const effectiveEtaSecs =
    liveTelemetry !== undefined ? liveTelemetry.eta_secs : (item?.eta_secs ?? null);
  const effectiveWorkers = liveTelemetry?.active_workers ?? item?.active_workers ?? 0;

  const binsArray = useMemo(() => {
    if (effectiveBins !== undefined && effectiveBins.length === 512) {
      return Uint8Array.from(effectiveBins);
    }
    if (details !== null && details.bins.length === 512) {
      return Uint8Array.from(details.bins);
    }
    if (effectiveStateSlug === "completed") {
      return FULL_512_BINS;
    }
    return EMPTY_512_BINS;
  }, [details, effectiveBins, effectiveStateSlug]);

  const chartSamples = useMemo(() => {
    if (effectiveSpeedHistory !== undefined && effectiveSpeedHistory.length >= 2) {
      return effectiveSpeedHistory;
    }
    return [0, effectiveSpeedBps];
  }, [effectiveSpeedBps, effectiveSpeedHistory]);

  if (item === null) {
    return null;
  }

  const isCompleted = effectiveStateSlug === "completed";
  const isDownloading = effectiveStateSlug === "downloading";
  const isExecCompleted = isCompleted && isExecutableFilename(item.file_name);
  const storedChecksum = details?.checksum ?? null;
  const storedVerified = details?.checksum_verified === true;
  const showIntegrityPanel = isCompleted || storedChecksum !== null;
  const effectiveRefreshNonce = refreshRequestNonce + localRefreshNonce;
  const showLinkRefreshPanel =
    !isCompleted &&
    (effectiveStateSlug === "needs_attention" ||
      item.error?.suggestedActions.includes("RefreshLink") === true ||
      effectiveRefreshNonce > 0);

  const handleVerifyChecksum = async (): Promise<void> => {
    const raw = hashInput.trim();
    if (verifying || raw.length === 0) return;
    setVerifying(true);
    setVerifyError("");
    try {
      const res = await vortexApi.verifyDownloadChecksum(item.id, raw);
      setVerifyResult(res);
      if (res.matched) {
        const refreshed = await vortexApi.getDownloadDetails(item.id).catch(() => null);
        if (refreshed !== null) setDetails(refreshed);
      }
    } catch (err) {
      const apiErr = normalizeApiError(err);
      setVerifyError(
        t(apiErr.userMessageKey, {
          replace: apiErr.messageParams,
          defaultValue: apiErr.technicalDetail || t("progress.integrityError"),
        }),
      );
      setVerifyResult(null);
    } finally {
      setVerifying(false);
    }
  };

  const handleApplyCredentials = async (): Promise<void> => {
    const trimmed = credentialsUrl.trim();
    if (applyingCredentials || trimmed.length === 0) return;
    setApplyingCredentials(true);
    setActionError("");
    try {
      const updated = await vortexApi.applyManualLinkRefresh(item.id, trimmed);
      setCredentialsOpen(false);
      setCredentialsUrl("");
      setActionStatus(t("linkRefresh.successNotice"));
      onLinkRefreshed?.(updated);
      onRefresh?.();
    } catch (err) {
      const apiErr = normalizeApiError(err);
      setActionError(
        t(apiErr.userMessageKey, {
          replace: apiErr.messageParams,
          defaultValue: apiErr.technicalDetail || t("errors.fallback"),
        }),
      );
    } finally {
      setApplyingCredentials(false);
    }
  };

  return (
    <section className="vtx-inspector-drawer" aria-label={t("progress.title")}>
      <header className="vtx-inspector-head">
        <div className="vtx-inspector-title-group">
          <FileTypeBadge categoryId={item.category_id} fileName={item.file_name} size="sm" />
          <div className="vtx-min-w-0">
            <strong className="vtx-inspector-filename">{item.file_name}</strong>
            <div className="vtx-inspector-sub vtx-tabular">
              {formatBytes(effectiveDownloaded)} / {formatBytesDual(effectiveTotal)}
            </div>
          </div>
        </div>

        <div className="vtx-inspector-actions">
          {!isCompleted ? (
            <button type="button" className="vtx-btn" onClick={() => onTogglePauseResume(item)}>
              {isDownloading ? (
                <Pause size={14} aria-hidden="true" />
              ) : (
                <Play size={14} aria-hidden="true" />
              )}
              <span>{isDownloading ? t("toolbar.pause") : t("toolbar.resume")}</span>
            </button>
          ) : isExecCompleted ? (
            <>
              <button
                type="button"
                className="vtx-btn vtx-btn-primary"
                onClick={() => onRevealInFolder(item.id)}
              >
                <FolderOpen size={14} aria-hidden="true" />
                <span>{t("toolbar.openFolder")}</span>
              </button>
              <button type="button" className="vtx-btn" onClick={() => onOpenFile(item)}>
                <ExternalLink size={14} aria-hidden="true" />
                <span>{t("toolbar.openFile")}</span>
              </button>
            </>
          ) : (
            <button
              type="button"
              className="vtx-btn vtx-btn-primary"
              onClick={() => onOpenFile(item)}
            >
              <ExternalLink size={14} aria-hidden="true" />
              <span>{t("toolbar.openFile")}</span>
            </button>
          )}

          {!isExecCompleted && (
            <button type="button" className="vtx-btn" onClick={() => onRevealInFolder(item.id)}>
              <FolderOpen size={14} aria-hidden="true" />
              <span>{t("toolbar.openFolder")}</span>
            </button>
          )}

          <button
            type="button"
            className="vtx-icon-btn"
            aria-label={t("progress.closeInspector")}
            onClick={onClose}
          >
            <X size={16} aria-hidden="true" />
          </button>
        </div>
      </header>

      <div className="vtx-inspector-grid">
        <div className="vtx-inspector-visuals">
          <SegmentBarCanvas
            bins={binsArray}
            theme={theme}
            ariaLabel={t("progress.segmentBarLabel")}
          />
          <SpeedChartCanvas
            samplesBps={chartSamples}
            theme={theme}
            ariaLabel={t("progress.speedChartLabel")}
          />
        </div>

        <div className="vtx-inspector-metrics">
          <div className="vtx-metric-tile">
            <span className="vtx-metric-label">{t("progress.speed")}</span>
            <strong className="vtx-tabular vtx-status-text-cyan">
              {formatSpeed(effectiveSpeedBps)}
            </strong>
          </div>
          <div className="vtx-metric-tile">
            <span className="vtx-metric-label">{t("progress.eta")}</span>
            <strong className="vtx-tabular">{formatEta(effectiveEtaSecs)}</strong>
          </div>
          <div className="vtx-metric-tile">
            <span className="vtx-metric-label">{t("progress.workers")}</span>
            <strong className="vtx-tabular">
              {effectiveWorkers}
              {effectiveConcurrencyMode !== undefined && (
                <span
                  className={
                    effectiveConcurrencyMode === "capped"
                      ? "vtx-worker-mode vtx-worker-mode-capped"
                      : "vtx-worker-mode"
                  }
                >
                  (
                  {effectiveConcurrencyMode === "capped"
                    ? t("progress.modeCapped")
                    : effectiveConcurrencyMode === "auto"
                      ? t("progress.modeAuto")
                      : t("progress.modeFixed")}
                  )
                </span>
              )}
            </strong>
          </div>
          <div className="vtx-metric-tile">
            <span className="vtx-metric-label">
              {effectiveProtocol !== undefined ? t("progress.protocol") : t("progress.resumeCap")}
            </span>
            <strong
              className={`vtx-ltr-isolate ${effectiveProtocol === "HTTP/2" ? "vtx-status-text-cyan" : "vtx-status-text-success"}`}
              dir="ltr"
            >
              {effectiveProtocol !== undefined
                ? effectiveProtocol
                : item.supports_range
                  ? t("progress.supported")
                  : t("progress.singleStream")}
            </strong>
          </div>
        </div>
      </div>

      {showIntegrityPanel && (
        <div className="vtx-inspector-integrity" data-testid="inspector-integrity-panel">
          <div className="vtx-inspector-integrity-head">
            <span className="vtx-metric-label">{t("progress.integrityTitle")}</span>
            {verifyResult !== null ? (
              <span
                role={verifyResult.matched ? "status" : "alert"}
                className={`vtx-pill ${verifyResult.matched ? "vtx-pill-success" : "vtx-pill-danger"}`}
              >
                {verifyResult.matched ? (
                  <ShieldCheck size={12} aria-hidden="true" />
                ) : (
                  <ShieldAlert size={12} aria-hidden="true" />
                )}
                <span>
                  {t(
                    verifyResult.matched
                      ? "progress.integrityVerified"
                      : "progress.integrityMismatch",
                    { algo: verifyResult.algorithm.toUpperCase() },
                  )}
                </span>
              </span>
            ) : storedChecksum !== null ? (
              <span
                role="status"
                className={`vtx-pill ${storedVerified ? "vtx-pill-success" : "vtx-pill-cyan"}`}
              >
                <ShieldCheck size={12} aria-hidden="true" />
                <span>
                  {t(storedVerified ? "progress.integrityVerified" : "progress.integrityExpected", {
                    algo: storedChecksum.algorithm.toUpperCase(),
                  })}
                </span>
              </span>
            ) : null}
          </div>

          {verifyResult !== null ? (
            <div className="vtx-integrity-digests vtx-ltr-isolate" dir="ltr">
              <div className="vtx-digest-row">
                <span className="vtx-metric-label">{t("progress.integrityComputedLabel")}:</span>
                <code className="vtx-digest-code">
                  {verifyResult.algorithm}:{verifyResult.actual_hex}
                </code>
              </div>
              {!verifyResult.matched && (
                <div className="vtx-digest-row">
                  <span className="vtx-metric-label">{t("progress.integrityExpectedLabel")}:</span>
                  <code className="vtx-digest-code">
                    {verifyResult.algorithm}:{verifyResult.expected_hex}
                  </code>
                </div>
              )}
            </div>
          ) : storedChecksum !== null ? (
            <code className="vtx-digest-code vtx-ltr-isolate" dir="ltr">
              {storedChecksum.algorithm}:{storedChecksum.hex_digest}
            </code>
          ) : null}

          {isCompleted && (
            <form
              className="vtx-input-group"
              onSubmit={(ev) => {
                ev.preventDefault();
                void handleVerifyChecksum();
              }}
            >
              <input
                type="text"
                className="vtx-input vtx-ltr-isolate"
                dir="ltr"
                aria-label={t("progress.integrityTitle")}
                placeholder={t("progress.integrityInputPlaceholder")}
                value={hashInput}
                onChange={(e) => setHashInput(e.target.value)}
              />
              <button
                type="submit"
                className="vtx-btn"
                disabled={verifying || hashInput.trim().length === 0}
                data-testid="btn-verify-checksum"
              >
                <ShieldCheck size={14} aria-hidden="true" />
                <span>
                  {verifying ? t("progress.integrityVerifying") : t("progress.integrityVerifyBtn")}
                </span>
              </button>
            </form>
          )}

          {verifyError.length > 0 && (
            <div role="alert" className="vtx-inline-error">
              {verifyError}
            </div>
          )}
        </div>
      )}

      {showLinkRefreshPanel && (
        <LinkRefreshPanel
          downloadId={item.id}
          triggerNonce={effectiveRefreshNonce}
          {...(onLinkRefreshed !== undefined ? { onApplied: onLinkRefreshed } : {})}
        />
      )}

      {credentialsOpen && (
        <form
          className="vtx-credentials-box"
          data-testid="inspector-credentials-form"
          onSubmit={(ev) => {
            ev.preventDefault();
            void handleApplyCredentials();
          }}
        >
          <span className="vtx-inline-gap-sm vtx-field-label">
            <KeyRound size={14} aria-hidden="true" />
            <span>{t("progress.credentialsTitle")}</span>
          </span>
          <div className="vtx-input-group">
            <input
              type="url"
              className="vtx-input vtx-ltr-isolate"
              dir="ltr"
              aria-label={t("progress.credentialsUrlLabel")}
              placeholder={t("progress.credentialsUrlPlaceholder")}
              value={credentialsUrl}
              onChange={(e) => setCredentialsUrl(e.target.value)}
              required
            />
            <button
              type="submit"
              className="vtx-btn vtx-btn-primary"
              disabled={applyingCredentials || credentialsUrl.trim().length === 0}
            >
              {t("progress.credentialsSubmit")}
            </button>
            <button type="button" className="vtx-btn" onClick={() => setCredentialsOpen(false)}>
              {t("progress.credentialsCancel")}
            </button>
          </div>
        </form>
      )}

      {actionStatus.length > 0 && (
        <div role="status" className="vtx-status-inline">
          <CheckCircle2 size={14} aria-hidden="true" />
          <span>{actionStatus}</span>
        </div>
      )}

      {actionError.length > 0 && (
        <div role="alert" className="vtx-inline-error">
          {actionError}
        </div>
      )}

      {item.error !== null && (
        <VtxErrorCard
          error={item.error}
          onAction={(action: SuggestedAction) => {
            void dispatchSuggestedAction(action, {
              item,
              t,
              onArmLinkRefresh: () => setLocalRefreshNonce((n) => n + 1),
              onOpenCredentials: () => setCredentialsOpen(true),
              onRevealInFolder,
              ...(onOpenDiagnostics !== undefined ? { onOpenDiagnostics } : {}),
              ...(onInspectUrl !== undefined ? { onInspectUrl } : {}),
              ...(onRefresh !== undefined ? { onRefresh } : {}),
              onStatus: setActionStatus,
              onError: setActionError,
            });
          }}
        />
      )}
    </section>
  );
}
