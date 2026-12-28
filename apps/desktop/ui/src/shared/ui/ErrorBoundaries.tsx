/**
 * Root & Feature React Error Boundaries (`P1-T31`, `C4-030` / `W4-R4-17`).
 *
 * Isolates unexpected UI render faults so sibling panels and the background Rust download engine
 * continue running uninterrupted, localizing fallback UI, redacting secrets/paths (`TH-08`),
 * rate-limiting `onReportError`, bounding retries (`MAX_RESETS = 3`), and using zero inline styles.
 */

import { Component, type ErrorInfo, type ReactNode } from "react";
import { redactClientText } from "../../bindings/errors.js";
import { ensureI18n } from "../i18n/index.js";

const MAX_BOUNDARY_RESETS = 3;
const REPORT_WINDOW_MS = 10_000;
const MAX_REPORTS_PER_WINDOW = 3;

interface BoundaryProps {
  readonly featureName: string;
  readonly isRoot?: boolean;
  readonly onReportError?: (component: string, message: string) => Promise<string>;
  readonly onReset?: () => void;
  readonly children?: ReactNode;
}

interface BoundaryState {
  readonly hasError: boolean;
  readonly errorMessage: string;
  readonly traceId: string;
  readonly resetCount: number;
}

export class VortexErrorBoundary extends Component<BoundaryProps, BoundaryState> {
  private mounted = false;
  private readonly reportTimestamps: number[] = [];

  public override state: BoundaryState = {
    hasError: false,
    errorMessage: "",
    traceId: "",
    resetCount: 0,
  };

  public static getDerivedStateFromError(error: unknown): Partial<BoundaryState> {
    const rawMsg = error instanceof Error ? error.message || error.name : String(error);
    return {
      hasError: true,
      errorMessage: redactClientText(rawMsg),
    };
  }

  public override componentDidMount(): void {
    this.mounted = true;
  }

  public override componentWillUnmount(): void {
    this.mounted = false;
  }

  private canReportNow(): boolean {
    const now = typeof performance !== "undefined" ? performance.now() : Date.now();
    while (
      this.reportTimestamps.length > 0 &&
      now - (this.reportTimestamps[0] ?? 0) >= REPORT_WINDOW_MS
    ) {
      this.reportTimestamps.shift();
    }
    if (this.reportTimestamps.length >= MAX_REPORTS_PER_WINDOW) {
      return false;
    }
    this.reportTimestamps.push(now);
    return true;
  }

  public override componentDidCatch(error: unknown, info: ErrorInfo): void {
    if (this.props.onReportError === undefined || !this.canReportNow()) {
      return;
    }
    const rawMsg = error instanceof Error ? error.message || error.name : String(error);
    const errStack = error instanceof Error && typeof error.stack === "string" ? error.stack : "";
    const compStack = info.componentStack ?? "";
    const sanitizedDetail = redactClientText(
      `${rawMsg} | errStack=${errStack} | componentStack=${compStack}`,
    );
    const sanitizedComponent = redactClientText(this.props.featureName);

    void Promise.resolve(this.props.onReportError(sanitizedComponent, sanitizedDetail))
      .then((tid) => {
        if (this.mounted && typeof tid === "string" && tid.length > 0) {
          this.setState({ traceId: redactClientText(tid) });
        }
      })
      .catch(() => undefined);
  }

  private readonly handleReset = (): void => {
    if (this.state.resetCount >= MAX_BOUNDARY_RESETS) {
      return;
    }
    this.setState((prev) => ({
      hasError: false,
      errorMessage: "",
      traceId: "",
      resetCount: prev.resetCount + 1,
    }));
    this.props.onReset?.();
  };

  public override render(): ReactNode {
    if (!this.state.hasError) {
      return this.props.children;
    }

    const i18n = ensureI18n();
    const title =
      this.props.isRoot === true
        ? i18n.t("errorBoundary.rootTitle", {
            defaultValue:
              "An unexpected display error occurred — background downloads continue safely",
          })
        : i18n.t("errorBoundary.featureTitle", {
            feature: this.props.featureName,
            defaultValue: `Panel (${this.props.featureName}) is temporarily unavailable`,
          });
    const traceLabel = i18n.t("errorBoundary.traceLabel", { defaultValue: "Trace ID" });
    const resetsExhausted = this.state.resetCount >= MAX_BOUNDARY_RESETS;
    const actionLabel = resetsExhausted
      ? i18n.t("errorBoundary.reloadExhausted", {
          defaultValue: "Reload limit reached — restart Vortex to recover",
        })
      : i18n.t("errorBoundary.reloadAction", { defaultValue: "Reload View" });

    return (
      <section className="vtx-error-boundary" role="alert">
        <strong className="vtx-error-boundary-title">{title}</strong>
        <div className="vtx-error-boundary-detail">
          <span className="vtx-ltr-isolate" dir="ltr">
            {this.state.errorMessage}
          </span>
          {this.state.traceId.length > 0 && (
            <div>
              {traceLabel}:{" "}
              <code className="vtx-ltr-isolate" dir="ltr">
                {this.state.traceId}
              </code>
            </div>
          )}
        </div>
        <div className="vtx-error-boundary-actions">
          <button
            type="button"
            className="vtx-btn vtx-btn-primary"
            disabled={resetsExhausted}
            onClick={this.handleReset}
          >
            {actionLabel}
          </button>
        </div>
      </section>
    );
  }
}
