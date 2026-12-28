/**
 * Inline Link Refresh Control (`SADD §8.7`, `P2-T14`, `C4-024` / `W4-R4-13`).
 *
 * - Disarms Core + Extension via `cancelLinkRefresh` on `downloadId` switch or unmount.
 * - Deduplicates `triggerNonce` across React 19 `<StrictMode>` double-effect mounts (`1` begin call).
 * - Forwards sanitized `ApiError.messageParams` into localized error strings.
 * - Strictly zero JSX `style={{...}}` attributes (`style-src 'self'` CSP compliance).
 */

import { useCallback, useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { CheckCircle2, RefreshCw, X } from "lucide-react";
import {
  normalizeApiError,
  vortexApi,
  type DownloadSummaryDto,
  type LinkRefreshSessionDto,
} from "../../bindings/client.js";

interface LinkRefreshPanelProps {
  readonly downloadId: string;
  readonly triggerNonce: number;
  readonly onApplied?: (updated: DownloadSummaryDto) => void;
}

export function LinkRefreshPanel({ downloadId, triggerNonce, onApplied }: LinkRefreshPanelProps) {
  const { t } = useTranslation();
  const [session, setSession] = useState<LinkRefreshSessionDto | null>(null);
  const [manualUrl, setManualUrl] = useState("");
  const [starting, setStarting] = useState(false);
  const [applying, setApplying] = useState(false);
  const [statusMessage, setStatusMessage] = useState("");
  const [errorMessage, setErrorMessage] = useState("");

  const activeSessionIdRef = useRef<string | null>(null);
  const currentDownloadIdRef = useRef(downloadId);
  const mountedRef = useRef(true);
  const lastHandledTriggerKeyRef = useRef<string>("");

  currentDownloadIdRef.current = downloadId;

  // Track mount lifecycle and disarm any active LinkRefresh session cleanly on unmount or switch
  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      const activeId = activeSessionIdRef.current;
      if (activeId !== null) {
        activeSessionIdRef.current = null;
        void vortexApi.cancelLinkRefresh(activeId).catch(() => false);
      }
    };
  }, []);

  useEffect(() => {
    const prevActive = activeSessionIdRef.current;
    if (prevActive !== null && prevActive !== downloadId) {
      activeSessionIdRef.current = null;
      void vortexApi.cancelLinkRefresh(prevActive).catch(() => false);
    }
    setSession(null);
    setManualUrl("");
    setStatusMessage("");
    setErrorMessage("");
  }, [downloadId]);

  const handleBeginRefresh = useCallback(async (): Promise<void> => {
    const targetId = downloadId;
    setStarting(true);
    setErrorMessage("");
    setStatusMessage("");
    try {
      const next = await vortexApi.beginLinkRefresh(targetId);
      if (!mountedRef.current || currentDownloadIdRef.current !== targetId) {
        void vortexApi.cancelLinkRefresh(targetId).catch(() => false);
        return;
      }
      activeSessionIdRef.current = targetId;
      setSession(next);
    } catch (err) {
      if (!mountedRef.current || currentDownloadIdRef.current !== targetId) return;
      const apiErr = normalizeApiError(err);
      setErrorMessage(
        t(apiErr.userMessageKey, {
          replace: apiErr.messageParams,
          defaultValue: apiErr.technicalDetail || t("linkRefresh.failedError"),
        }),
      );
    } finally {
      if (mountedRef.current && currentDownloadIdRef.current === targetId) {
        setStarting(false);
      }
    }
  }, [downloadId, t]);

  // Deduplicate triggerNonce across React 19 <StrictMode> double-invocation (`C4-024`)
  useEffect(() => {
    if (triggerNonce <= 0) return;
    const key = `${downloadId}:${triggerNonce}`;
    if (lastHandledTriggerKeyRef.current === key) return;
    lastHandledTriggerKeyRef.current = key;
    void handleBeginRefresh();
  }, [downloadId, handleBeginRefresh, triggerNonce]);

  const handleCancel = async (): Promise<void> => {
    activeSessionIdRef.current = null;
    await vortexApi.cancelLinkRefresh(downloadId).catch(() => false);
    if (!mountedRef.current) return;
    setSession(null);
    setErrorMessage("");
  };

  const handleApplyManual = async (): Promise<void> => {
    const trimmed = manualUrl.trim();
    if (applying || trimmed.length === 0) return;
    setApplying(true);
    setErrorMessage("");
    setStatusMessage("");
    try {
      const updated = await vortexApi.applyManualLinkRefresh(downloadId, trimmed);
      if (!mountedRef.current) return;
      activeSessionIdRef.current = null;
      setSession(null);
      setManualUrl("");
      setStatusMessage(t("linkRefresh.successNotice"));
      onApplied?.(updated);
    } catch (err) {
      if (!mountedRef.current) return;
      const apiErr = normalizeApiError(err);
      const localized = t(apiErr.userMessageKey, {
        replace: apiErr.messageParams,
        defaultValue: t("linkRefresh.failedError"),
      });
      setErrorMessage(
        apiErr.technicalDetail.length > 0 ? `${localized} (${apiErr.code})` : localized,
      );
    } finally {
      if (mountedRef.current) {
        setApplying(false);
      }
    }
  };

  return (
    <div
      className="vtx-inspector-integrity"
      role="region"
      aria-label={t("linkRefresh.title")}
      data-testid="inspector-link-refresh-panel"
    >
      <div className="vtx-inspector-integrity-head">
        <span className="vtx-metric-label">{t("linkRefresh.title")}</span>
        <div className="vtx-inline-gap-sm">
          <button
            type="button"
            className="vtx-btn vtx-btn-primary"
            disabled={starting}
            data-testid="btn-begin-link-refresh"
            onClick={() => void handleBeginRefresh()}
          >
            <RefreshCw size={14} aria-hidden="true" />
            <span>{t("linkRefresh.openBrowserBtn")}</span>
          </button>

          {session !== null && (
            <button
              type="button"
              className="vtx-btn"
              data-testid="btn-cancel-link-refresh"
              onClick={() => void handleCancel()}
            >
              <X size={14} aria-hidden="true" />
              <span>{t("linkRefresh.cancelBtn")}</span>
            </button>
          )}
        </div>
      </div>

      {session !== null && (
        <div role="status" className="vtx-pill vtx-pill-cyan" data-testid="link-refresh-armed-hint">
          <RefreshCw size={12} aria-hidden="true" />
          <span>
            {session.mode === "referrer_opened"
              ? t("linkRefresh.referrerOpenedHint")
              : t("linkRefresh.armedManualHint")}
          </span>
        </div>
      )}

      <form
        className="vtx-input-group"
        onSubmit={(ev) => {
          ev.preventDefault();
          void handleApplyManual();
        }}
      >
        <input
          type="url"
          className="vtx-input vtx-ltr-isolate"
          dir="ltr"
          aria-label={t("linkRefresh.manualInputLabel")}
          placeholder={t("linkRefresh.manualInputPlaceholder")}
          value={manualUrl}
          onChange={(e) => setManualUrl(e.target.value)}
          data-testid="input-manual-refresh-url"
        />
        <button
          type="submit"
          className="vtx-btn"
          disabled={applying || manualUrl.trim().length === 0}
          data-testid="btn-apply-manual-refresh"
        >
          <RefreshCw size={14} aria-hidden="true" />
          <span>{applying ? t("linkRefresh.verifyingBtn") : t("linkRefresh.applyBtn")}</span>
        </button>
      </form>

      {statusMessage.length > 0 && (
        <div role="status" className="vtx-pill vtx-pill-success">
          <CheckCircle2 size={12} aria-hidden="true" />
          <span>{statusMessage}</span>
        </div>
      )}

      {errorMessage.length > 0 && (
        <div role="alert" className="vtx-inline-error" data-testid="link-refresh-error">
          {errorMessage}
        </div>
      )}
    </div>
  );
}
