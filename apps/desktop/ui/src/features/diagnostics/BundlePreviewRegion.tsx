/**
 * Inline Sanitized Diagnostic Bundle Preview Region (`role="region"`, zero nested `role="dialog"` — `C4-025`, `C4-026`).
 */

import { useTranslation } from "react-i18next";
import type { DiagnosticBundleReportDto } from "../../bindings/client.js";
import { formatBytes } from "../../shared/lib/format.js";
import { IconShieldCheck } from "../../shared/ui/icons.js";

export interface BundlePreviewRegionProps {
  readonly preview: DiagnosticBundleReportDto;
  readonly busy: boolean;
  readonly onClose: () => void;
  readonly onConfirmExport: () => void;
}

export function BundlePreviewRegion({
  preview,
  busy,
  onClose,
  onConfirmExport,
}: BundlePreviewRegionProps) {
  const { t } = useTranslation();

  return (
    <section
      role="region"
      aria-label={t("diagnostics.previewTitle")}
      className="vtx-bundle-preview"
    >
      <strong>
        {t("diagnostics.previewTitle")} (
        <span className="vtx-tabular">{formatBytes(preview.total_zip_bytes)}</span>)
      </strong>
      <div className="vtx-status-inline">
        <IconShieldCheck size={14} />
        <span>{t("diagnostics.zeroLeakNote")}</span>
      </div>
      {preview.files.map((f) => (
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
        <button type="button" className="vtx-btn" onClick={onClose}>
          {t("diagnostics.closePreview")}
        </button>
        <button
          type="button"
          className="vtx-btn vtx-btn-primary"
          disabled={busy}
          onClick={onConfirmExport}
        >
          {t("diagnostics.confirmExport")}
        </button>
      </div>
    </section>
  );
}
