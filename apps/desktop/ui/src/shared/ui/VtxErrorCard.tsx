/**
 * 3-Tier `VTX-*` Error Display & Calm Degraded Mode Banner (`P1-T31`, `C4-030` / `W4-R4-17`).
 *
 * Tier 1: Calm localized user message (validated `userMessageKey`, sandboxed `messageParams` blocking
 *         `i18next` option injection)
 * Tier 2: Actionable remediation buttons (disabling non-copy buttons when `onAction` is omitted,
 *         awaiting `navigator.clipboard.writeText` before reporting `"Copied"`)
 * Tier 3: Expandable sanitized technical details (`aria-controls`, localized labels, explicit `dir="ltr"`)
 *
 * Strictly zero inline style attributes (`R4-T01` `style-src 'self'` CSP compliance).
 */

import { useEffect, useId, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import type { ApiError, SuggestedAction } from "@vortex/protocol";
import { normalizeApiError } from "../../bindings/client.js";

const CANONICAL_ERROR_KEY_RE = /^errors\.VTX-[A-Z]+-\d{3}$/;

const RESERVED_I18NEXT_OPTIONS = new Set([
  "__proto__",
  "constructor",
  "prototype",
  "lng",
  "lngs",
  "ns",
  "fallbackLng",
  "fallbackNS",
  "defaultValue",
  "defaultNS",
  "count",
  "context",
  "replace",
  "interpolation",
  "postProcess",
  "keySeparator",
  "nsSeparator",
  "returnObjects",
  "returnDetails",
  "joinArrays",
  "skipInterpolation",
  "formatParams",
]);

function sanitizeErrorParams(params: Readonly<Record<string, string>>): Record<string, string> {
  const safe: Record<string, string> = Object.create(null) as Record<string, string>;
  for (const [key, value] of Object.entries(params)) {
    if (!RESERVED_I18NEXT_OPTIONS.has(key) && typeof value === "string") {
      safe[key] = value;
    }
  }
  return safe;
}

interface DegradedBannerProps {
  readonly visible: boolean;
  readonly onRetry: () => void;
}

export function DegradedModeBanner({ visible, onRetry }: DegradedBannerProps) {
  const { t } = useTranslation();
  if (!visible) {
    return null;
  }
  return (
    <div role="status" aria-live="polite" className="vtx-degraded-banner">
      <span className="vtx-degraded-banner-text">{t("app.degradedBanner")}</span>
      <button type="button" className="vtx-btn" onClick={onRetry}>
        {t("app.retryNow")}
      </button>
    </div>
  );
}

function useDiagnosticCopy(safeError: ApiError): {
  readonly copyState: "idle" | "copied" | "failed";
  readonly copyDiagnostics: () => Promise<void>;
} {
  const [copyState, setCopyState] = useState<"idle" | "copied" | "failed">("idle");
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) {
        clearTimeout(timerRef.current);
        timerRef.current = null;
      }
    };
  }, []);

  const scheduleReset = (): void => {
    if (timerRef.current !== null) {
      clearTimeout(timerRef.current);
    }
    timerRef.current = setTimeout(() => {
      timerRef.current = null;
      setCopyState("idle");
    }, 2000);
  };

  const copyDiagnostics = async (): Promise<void> => {
    const snippet = `[${safeError.code}] trace_id=${safeError.traceId} detail=${safeError.technicalDetail}`;
    const writer = navigator.clipboard?.writeText;
    if (typeof writer !== "function") {
      setCopyState("failed");
      scheduleReset();
      return;
    }
    try {
      await navigator.clipboard.writeText(snippet);
      setCopyState("copied");
    } catch {
      setCopyState("failed");
    }
    scheduleReset();
  };

  return { copyState, copyDiagnostics };
}

function VtxErrorDetailsPanel({
  detailsId,
  safeError,
}: {
  readonly detailsId: string;
  readonly safeError: ApiError;
}) {
  const { t } = useTranslation();
  return (
    <div id={detailsId} className="vtx-error-card-details">
      <div>
        {t("errors.codeLabel")}:{" "}
        <code className="vtx-ltr-isolate" dir="ltr">
          {safeError.code}
        </code>{" "}
        · {t("errors.traceLabel")}:{" "}
        <code className="vtx-ltr-isolate" dir="ltr">
          {safeError.traceId}
        </code>
      </div>
      {safeError.technicalDetail.length > 0 && (
        <div className="vtx-ltr-isolate" dir="ltr">
          {safeError.technicalDetail}
        </div>
      )}
    </div>
  );
}

interface VtxErrorCardProps {
  readonly error: ApiError;
  readonly onAction?: (action: SuggestedAction) => void;
}

export function VtxErrorCard({ error, onAction }: VtxErrorCardProps) {
  const { t } = useTranslation();
  const [expanded, setExpanded] = useState(false);
  const detailsId = useId();

  const safeError = normalizeApiError(error);
  const { copyState, copyDiagnostics } = useDiagnosticCopy(safeError);
  const actions = Array.isArray(safeError.suggestedActions) ? safeError.suggestedActions : [];
  const messageKey = CANONICAL_ERROR_KEY_RE.test(safeError.userMessageKey)
    ? safeError.userMessageKey
    : `errors.${safeError.code}`;
  const friendlyText = t(messageKey, {
    replace: sanitizeErrorParams(safeError.messageParams),
    defaultValue: t("errors.fallback"),
  });

  const isSevere =
    safeError.category === "Security" ||
    safeError.recoverability.kind === "Permanent" ||
    safeError.recoverability.kind === "IsolatedBug";

  return (
    <div
      role="region"
      aria-label={safeError.code}
      aria-live={isSevere ? "assertive" : "polite"}
      className={isSevere ? "vtx-error-card vtx-error-card-danger" : "vtx-error-card"}
    >
      <div className="vtx-error-card-summary">{friendlyText}</div>

      <div className="vtx-error-card-actions">
        {actions.map((act) => {
          const isCopy = act === "CopyDiagnostics";
          const disabled = !isCopy && onAction === undefined;
          return (
            <button
              key={act}
              type="button"
              className="vtx-btn"
              data-action={act}
              disabled={disabled}
              onClick={() => {
                if (isCopy) {
                  void copyDiagnostics();
                } else {
                  onAction?.(act);
                }
              }}
            >
              {isCopy && copyState === "copied"
                ? t("errors.copied")
                : t(`errors.actions.${act}`, { defaultValue: act })}
            </button>
          );
        })}

        <button
          type="button"
          className="vtx-btn"
          aria-expanded={expanded}
          aria-controls={detailsId}
          onClick={() => setExpanded((prev) => !prev)}
        >
          {t("errors.technicalToggle")}
        </button>

        {copyState === "failed" && (
          <span className="vtx-error-card-copy-failed" role="status">
            {t("errors.copyFailed")}
          </span>
        )}
      </div>

      {expanded && <VtxErrorDetailsPanel detailsId={detailsId} safeError={safeError} />}
    </div>
  );
}
