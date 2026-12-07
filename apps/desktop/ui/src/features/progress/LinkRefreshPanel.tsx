/**
 * Inline Link Refresh control (`SADD §8.7` / `P2-T14`).
 *
 * Arms browser-extension capture (`linkRefresh.begin`) + opens `TH-03`-validated referrer tab,
 * and offers a compact inline manual-URL paste fallback enforcing the mandatory `64 KiB`
 * byte-prefix sanity check before mutating URL/validators or resuming.
 */

import { useEffect, useState } from "react";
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

  useEffect(() => {
    setSession(null);
    setManualUrl("");
    setStatusMessage("");
    setErrorMessage("");
  }, [downloadId]);

  const handleBeginRefresh = async (): Promise<void> => {
    if (starting) return;
    setStarting(true);
    setErrorMessage("");
    setStatusMessage("");
    try {
      const next = await vortexApi.beginLinkRefresh(downloadId);
      setSession(next);
    } catch (err) {
      const apiErr = normalizeApiError(err);
      setErrorMessage(
        t(`errors.${apiErr.code}`, {
          defaultValue: apiErr.technicalDetail || t("linkRefresh.failedError"),
        }),
      );
    } finally {
      setStarting(false);
    }
  };

  useEffect(() => {
    if (triggerNonce > 0) {
      void handleBeginRefresh();
    }
  }, [triggerNonce]);

  const handleCancel = async (): Promise<void> => {
    await vortexApi.cancelLinkRefresh(downloadId).catch(() => false);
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
      setSession(null);
      setManualUrl("");
      setStatusMessage(t("linkRefresh.successNotice"));
      onApplied?.(updated);
    } catch (err) {
      const apiErr = normalizeApiError(err);
      const localized = t(`errors.${apiErr.code}`, {
        defaultValue: t("linkRefresh.failedError"),
      });
      setErrorMessage(
        apiErr.technicalDetail.length > 0 ? `${localized} (${apiErr.code})` : localized,
      );
    } finally {
      setApplying(false);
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
        <div style={{ display: "flex", gap: "8px", alignItems: "center" }}>
          <button
            type="button"
            className="vtx-btn vtx-btn-primary"
            disabled={starting}
            data-testid="btn-begin-link-refresh"
            onClick={() => void handleBeginRefresh()}
          >
            <RefreshCw size={14} />
            <span>{t("linkRefresh.openBrowserBtn")}</span>
          </button>

          {session !== null && (
            <button
              type="button"
              className="vtx-btn"
              data-testid="btn-cancel-link-refresh"
              onClick={() => void handleCancel()}
            >
              <X size={14} />
              <span>{t("linkRefresh.cancelBtn")}</span>
            </button>
          )}
        </div>
      </div>

      {session !== null && (
        <div role="status" className="vtx-pill vtx-pill-cyan" data-testid="link-refresh-armed-hint">
          <RefreshCw size={12} />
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
          <RefreshCw size={14} />
          <span>{applying ? t("linkRefresh.verifyingBtn") : t("linkRefresh.applyBtn")}</span>
        </button>
      </form>

      {statusMessage.length > 0 && (
        <div role="status" className="vtx-pill vtx-pill-success">
          <CheckCircle2 size={12} />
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
