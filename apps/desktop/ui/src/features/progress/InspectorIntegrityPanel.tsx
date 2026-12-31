/**
 * Cryptographic Checksum Display & Verification Form for `LiveInspectorDrawer` (`C4-026`).
 */

import { useTranslation } from "react-i18next";
import { ShieldAlert, ShieldCheck } from "lucide-react";
import type { Checksum, ChecksumVerificationDto } from "../../bindings/client.js";

export interface InspectorIntegrityPanelProps {
  readonly isCompleted: boolean;
  readonly storedChecksum: Checksum | null;
  readonly storedVerified: boolean;
  readonly verifyResult: ChecksumVerificationDto | null;
  readonly hashInput: string;
  readonly verifying: boolean;
  readonly verifyError: string;
  readonly onHashInputChange: (val: string) => void;
  readonly onVerify: () => void;
}

export function InspectorIntegrityPanel({
  isCompleted,
  storedChecksum,
  storedVerified,
  verifyResult,
  hashInput,
  verifying,
  verifyError,
  onHashInputChange,
  onVerify,
}: InspectorIntegrityPanelProps) {
  const { t } = useTranslation();

  return (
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
                verifyResult.matched ? "progress.integrityVerified" : "progress.integrityMismatch",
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
            onVerify();
          }}
        >
          <input
            type="text"
            className="vtx-input vtx-ltr-isolate"
            dir="ltr"
            aria-label={t("progress.integrityTitle")}
            placeholder={t("progress.integrityInputPlaceholder")}
            value={hashInput}
            onChange={(e) => onHashInputChange(e.target.value)}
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
  );
}
