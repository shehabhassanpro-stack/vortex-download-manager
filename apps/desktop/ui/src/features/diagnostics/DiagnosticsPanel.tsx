/**
 * Diagnostics & Live Logs Modal (`P1-T34`, `C4-025` / `W4-R4-14`).
 *
 * - 100% localized EN/AR labels (zero hardcoded English strings).
 * - Live `2s` `getRecentLogs` polling (paused on hover/scroll-up, cleaned up on unmount) + `[Refresh]`.
 * - Colors Core/SQLite green ONLY when `health.core_ok && health.db_ok`, and surfaces
 *   `health.quarantined_records` explicitly.
 * - Uses `pickFolder` before `exportDiagnosticBundle` with LTR-isolated output path.
 * - Inline `role="region"` bundle preview (zero nested `role="dialog"`), focus trap & Escape.
 * - Strictly zero JSX `style={{...}}` attributes (`style-src 'self'` CSP compliance).
 */

import { useCallback, useEffect, useId, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import {
  AlertTriangle,
  Cable,
  CheckCircle2,
  Database,
  Globe,
  HardDrive,
  PackageCheck,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Wrench,
  X,
} from "lucide-react";
import {
  normalizeApiError,
  vortexApi,
  type DiagnosticBundleReportDto,
  type HealthStatusDto,
  type LogEntryDto,
} from "../../bindings/client.js";
import { formatBytes } from "../../shared/lib/format.js";
import { useFocusTrap } from "../../shared/ui/useFocusTrap.js";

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

  // Live 2s log polling while open (paused on hover or scroll-up)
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

  const coreHealthy = health !== null && health.core_ok && health.db_ok;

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
        {health !== null && (
          <div className="vtx-health-grid">
            <div className="vtx-health-card">
              <div className="vtx-health-label">
                <Database size={14} aria-hidden="true" /> {t("diagnostics.coreSqliteLabel")}
              </div>
              <strong
                data-testid="diag-core-status"
                className={`vtx-health-value ${coreHealthy ? "vtx-status-text-success" : "vtx-status-text-danger"}`}
              >
                {coreHealthy ? (
                  <>
                    <CheckCircle2 size={15} aria-hidden="true" /> {t("diagnostics.healthyWal")}
                  </>
                ) : (
                  <>
                    <AlertTriangle size={15} aria-hidden="true" /> {t("diagnostics.degradedStatus")}
                  </>
                )}
              </strong>
            </div>

            <div className="vtx-health-card">
              <div className="vtx-health-label">
                <Cable size={14} aria-hidden="true" /> {t("diagnostics.pipeLabel")}
              </div>
              <strong
                className={`vtx-health-value ${health.pipe_ok ? "vtx-status-text-success" : "vtx-status-text-warning"}`}
              >
                {health.pipe_ok ? (
                  <>
                    <CheckCircle2 size={15} aria-hidden="true" /> {t("diagnostics.pipeActive")}
                  </>
                ) : (
                  <>
                    <AlertTriangle size={15} aria-hidden="true" /> {t("diagnostics.pipeOffline")}
                  </>
                )}
              </strong>
            </div>

            <div className="vtx-health-card">
              <div className="vtx-health-label">
                <HardDrive size={14} aria-hidden="true" /> {t("diagnostics.freeDiskLabel")}
              </div>
              <strong className="vtx-health-value vtx-tabular">
                {formatBytes(health.free_disk_bytes)}
              </strong>
            </div>

            <div className="vtx-health-card">
              <div className="vtx-health-label">
                <ShieldAlert size={14} aria-hidden="true" /> {t("diagnostics.quarantinedLabel")}
              </div>
              <strong
                data-testid="diag-quarantined-records"
                className={`vtx-health-value vtx-tabular ${health.quarantined_records > 0 ? "vtx-status-text-warning" : "vtx-status-text-success"}`}
              >
                {health.quarantined_records > 0
                  ? t("diagnostics.quarantinedCount", { count: health.quarantined_records })
                  : t("diagnostics.quarantinedNone")}
              </strong>
            </div>

            <div className="vtx-health-card">
              <div className="vtx-health-label">
                <Globe size={14} aria-hidden="true" /> {t("diagnostics.browsersLabel")}
              </div>
              <div className="vtx-browser-badges">
                {health.browsers.map((b) => (
                  <span
                    key={b.browser}
                    className={`vtx-pill ${b.registered ? "vtx-pill-success" : "vtx-pill-warning"}`}
                  >
                    {b.browser}
                  </span>
                ))}
              </div>
            </div>
          </div>
        )}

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

        {/* Inline preview region — NEVER nested role="dialog" (`C4-025`) */}
        {bundlePreview !== null && (
          <section
            role="region"
            aria-label={t("diagnostics.previewTitle")}
            className="vtx-bundle-preview"
          >
            <strong>
              {t("diagnostics.previewTitle")} (
              <span className="vtx-tabular">{formatBytes(bundlePreview.total_zip_bytes)}</span>)
            </strong>
            <div className="vtx-status-inline">
              <ShieldCheck size={14} aria-hidden="true" />
              <span>{t("diagnostics.zeroLeakNote")}</span>
            </div>
            {bundlePreview.files.map((f) => (
              <div key={f.name} className="vtx-bundle-file">
                <div>
                  <code className="vtx-ltr-isolate" dir="ltr">
                    {f.name}
                  </code>{" "}
                  · <span className="vtx-tabular">{formatBytes(f.size_bytes)}</span>
                </div>
                <pre className="vtx-ltr-isolate vtx-bundle-excerpt" dir="ltr">
                  {f.preview_excerpt}
                </pre>
              </div>
            ))}
            <div className="vtx-confirm-footer-end">
              <button type="button" className="vtx-btn" onClick={() => setBundlePreview(null)}>
                {t("diagnostics.closePreview")}
              </button>
              <button
                type="button"
                className="vtx-btn vtx-btn-primary"
                disabled={busy}
                onClick={() => void handleConfirmExport()}
              >
                {t("diagnostics.confirmExport")}
              </button>
            </div>
          </section>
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
