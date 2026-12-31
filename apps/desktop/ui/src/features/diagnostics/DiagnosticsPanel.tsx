/**
 * Diagnostics & Live Logs Modal (`P1-T34`, `C4-025`, `C4-026`).
 *
 * - 100% localized EN/AR labels (zero hardcoded English strings).
 * - Live `2s` `getRecentLogs` polling (paused on hover/scroll-up, cleaned up on unmount) + `[Refresh]`.
 * - Uses `pickFolder` before `exportDiagnosticBundle` with LTR-isolated output path.
 * - Inline `role="region"` bundle preview (zero nested `role="dialog"`), focus trap & Escape.
 * - Strictly zero JSX `style={{...}}` attributes (`style-src 'self'` CSP compliance).
 */

import { useCallback, useEffect, useId, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { CheckCircle2, PackageCheck, RefreshCw, ShieldCheck, Wrench, X } from "lucide-react";
import {
  normalizeApiError,
  vortexApi,
  type DiagnosticBundleReportDto,
  type HealthStatusDto,
  type LogEntryDto,
} from "../../bindings/client.js";
import { useFocusTrap } from "../../shared/ui/useFocusTrap.js";
import { BundlePreviewRegion } from "./BundlePreviewRegion.js";
import { HealthGrid } from "./HealthGrid.js";

const LOG_POLL_INTERVAL_MS = 2_000;

interface DiagnosticsPanelProps {
  readonly autoPreview?: boolean;
  readonly onClose?: () => void;
}

function joinExportZipPath(dir: string, suggestedPath: string): string {
  const cleanDir = dir.replace(/[\\/]+$/, "");
  const base = suggestedPath.split(/[\\/]/).pop() ?? "";
  const fileName = base.toLowerCase().endsWith(".zip") ? base : "vortex-diagnostics.zip";
  return `${cleanDir}/${fileName}`;
}

export function DiagnosticsPanel({ autoPreview = false, onClose }: DiagnosticsPanelProps) {
  const { t } = useTranslation();
  const [health, setHealth] = useState<HealthStatusDto | null>(null);
  const [logs, setLogs] = useState<readonly LogEntryDto[]>([]);
  const [bundlePreview, setBundlePreview] = useState<DiagnosticBundleReportDto | null>(null);
  const [exportStatus, setExportStatus] = useState("");
  const [exportedPath, setExportedPath] = useState("");
  const [errorMsg, setErrorMsg] = useState("");
  const [busy, setBusy] = useState(false);

  const panelRef = useRef<HTMLElement | null>(null);
  const pausePollRef = useRef(false);
  const mountedRef = useRef(true);
  const headingId = useId();

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const reportError = useCallback(
    (err: unknown): void => {
      if (!mountedRef.current) return;
      const apiErr = normalizeApiError(err);
      setErrorMsg(
        t(apiErr.userMessageKey, {
          replace: apiErr.messageParams,
          defaultValue: apiErr.technicalDetail || t("errors.fallback"),
        }),
      );
    },
    [t],
  );

  const reloadDiagnostics = useCallback(async (): Promise<void> => {
    try {
      const [h, recent] = await Promise.all([
        vortexApi.getHealthStatus(),
        vortexApi.getRecentLogs(200),
      ]);
      if (!mountedRef.current) return;
      setHealth(h);
      setLogs(recent);
    } catch (err) {
      reportError(err);
    }
  }, [reportError]);

  const handlePreviewBundle = useCallback(async (): Promise<void> => {
    setBusy(true);
    setErrorMsg("");
    try {
      const rep = await vortexApi.previewDiagnosticBundle();
      if (mountedRef.current) setBundlePreview(rep);
    } catch (err) {
      reportError(err);
    } finally {
      if (mountedRef.current) setBusy(false);
    }
  }, [reportError]);

  useEffect(() => {
    void reloadDiagnostics();
    if (autoPreview) {
      void handlePreviewBundle();
    }
  }, [autoPreview, handlePreviewBundle, reloadDiagnostics]);

  useEffect(() => {
    const timer = window.setInterval(() => {
      if (pausePollRef.current) return;
      void vortexApi
        .getRecentLogs(200)
        .then((recent) => {
          if (mountedRef.current) setLogs(recent);
        })
        .catch(() => undefined);
    }, LOG_POLL_INTERVAL_MS);
    return () => window.clearInterval(timer);
  }, []);

  const handleEscape = useCallback((): void => {
    if (bundlePreview !== null) {
      setBundlePreview(null);
      return;
    }
    onClose?.();
  }, [bundlePreview, onClose]);

  useFocusTrap({
    active: onClose !== undefined,
    containerRef: panelRef,
    onEscape: handleEscape,
  });

  const handleRepairBridge = async (): Promise<void> => {
    if (busy) return;
    setBusy(true);
    setErrorMsg("");
    try {
      await vortexApi.repairBrowserBridge();
      await reloadDiagnostics();
      if (mountedRef.current) {
        setExportedPath("");
        setExportStatus(t("diagnostics.repairDone"));
      }
    } catch (err) {
      reportError(err);
    } finally {
      if (mountedRef.current) setBusy(false);
    }
  };

  const handleToggleDebug = async (enabled: boolean): Promise<void> => {
    if (busy) return;
    setBusy(true);
    setErrorMsg("");
    try {
      await vortexApi.setDebugMode(enabled);
      await reloadDiagnostics();
    } catch (err) {
      reportError(err);
    } finally {
      if (mountedRef.current) setBusy(false);
    }
  };

  const handleConfirmExport = async (): Promise<void> => {
    if (busy || bundlePreview === null) return;
    setBusy(true);
    setErrorMsg("");
    try {
      const folder = await vortexApi.pickFolder();
      if (folder === null || folder.trim().length === 0) return;
      const destZip = joinExportZipPath(folder, bundlePreview.bundle_path);
      const saved = await vortexApi.exportDiagnosticBundle(destZip, undefined);
      if (mountedRef.current) {
        setExportStatus(t("diagnostics.exportPathLabel"));
        setExportedPath(saved.bundle_path);
        setBundlePreview(null);
      }
    } catch (err) {
      reportError(err);
    } finally {
      if (mountedRef.current) setBusy(false);
    }
  };

  const panelBody = (
    <section
      ref={panelRef}
      role={onClose !== undefined ? "dialog" : "region"}
      {...(onClose !== undefined ? { "aria-modal": true } : {})}
      aria-labelledby={headingId}
      className="vtx-diagnostics-card"
    >
      <header className="vtx-confirm-header">
        <div className="vtx-confirm-title-group">
          <ShieldCheck size={18} aria-hidden="true" />
          <h2 id={headingId} className="vtx-confirm-heading">
            {t("diagnostics.title")}
          </h2>
        </div>
        <div className="vtx-diag-header-actions">
          <button
            type="button"
            className="vtx-btn"
            disabled={busy}
            data-testid="btn-refresh-diagnostics"
            onClick={() => void reloadDiagnostics()}
          >
            <RefreshCw size={14} aria-hidden="true" />
            <span>{t("diagnostics.refreshBtn")}</span>
          </button>
          {onClose !== undefined && (
            <button
              type="button"
              className="vtx-icon-btn"
              aria-label={t("diagnostics.close")}
              onClick={onClose}
            >
              <X size={16} aria-hidden="true" />
            </button>
          )}
        </div>
      </header>

      <div className="vtx-diagnostics-body">
        {health !== null && <HealthGrid health={health} />}

        <div className="vtx-diag-actions">
          <button
            type="button"
            className="vtx-btn"
            disabled={busy}
            onClick={() => void handleRepairBridge()}
          >
            <Wrench size={14} aria-hidden="true" />
            <span>{t("diagnostics.repairBridge")}</span>
          </button>

          <button
            type="button"
            className="vtx-btn vtx-btn-primary"
            disabled={busy}
            onClick={() => void handlePreviewBundle()}
          >
            <PackageCheck size={14} aria-hidden="true" />
            <span>{t("diagnostics.exportBundle")}</span>
          </button>
        </div>

        <label className="vtx-checkbox-label">
          <input
            type="checkbox"
            disabled={busy}
            checked={health?.debug_mode_active ?? false}
            onChange={(ev) => void handleToggleDebug(ev.target.checked)}
          />
          <span>{t("diagnostics.debugToggle")}</span>
        </label>

        {errorMsg.length > 0 && (
          <div role="alert" className="vtx-inline-error">
            {errorMsg}
          </div>
        )}

        {exportStatus.length > 0 && (
          <div role="status" className="vtx-status-inline">
            <CheckCircle2 size={14} aria-hidden="true" />
            <span>{exportStatus}</span>
            {exportedPath.length > 0 && (
              <code className="vtx-ltr-isolate vtx-diag-path-code" dir="ltr">
                {exportedPath}
              </code>
            )}
          </div>
        )}

        {bundlePreview !== null && (
          <BundlePreviewRegion
            preview={bundlePreview}
            busy={busy}
            onClose={() => setBundlePreview(null)}
            onConfirmExport={() => void handleConfirmExport()}
          />
        )}

        <div
          role="log"
          aria-label={t("diagnostics.logsLabel")}
          className="vtx-log-viewer"
          onMouseEnter={() => {
            pausePollRef.current = true;
          }}
          onMouseLeave={() => {
            pausePollRef.current = false;
          }}
          onScroll={(ev) => {
            const el = ev.currentTarget;
            const atBottom = el.scrollHeight - el.scrollTop - el.clientHeight <= 8;
            pausePollRef.current = !atBottom;
          }}
        >
          {logs.map((entry, idx) => (
            <div
              key={`${entry.timestamp}-${idx}`}
              className="vtx-log-line vtx-ltr-isolate"
              dir="ltr"
            >
              <span className={`vtx-log-level vtx-log-level-${entry.level.toLowerCase()}`}>
                {entry.level}
              </span>
              <span className="vtx-log-target">{entry.target}</span>
              <span className="vtx-log-msg">{entry.message}</span>
            </div>
          ))}
        </div>
      </div>
    </section>
  );

  if (onClose !== undefined) {
    return <div className="vtx-modal-scrim">{panelBody}</div>;
  }
  return panelBody;
}
