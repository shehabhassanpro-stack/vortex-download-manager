import type { CaptureRules, UiLanguage } from "@vortex/protocol";
import { DEFAULT_CAPTURE_RULES } from "../../lib/capture-engine";
import { getElementByTag } from "../../lib/dom-guards";
import {
  DEFAULT_LOCALE,
  applyDocumentLocale,
  formatLocalizedError,
  getMessages,
  normalizeLocale,
  type ExtensionLocale,
} from "../../lib/i18n";
import { requestRequiredHostPermissions } from "../../lib/permissions";
import type { ExtensionLogEvent } from "../../lib/ring-buffer";
import { isCaptureRulesShape, isExtensionLogEventList, isRecord } from "../../lib/runtime-guards";

const MAX_MIN_SIZE_MIB = 10_240;

interface OptionsStatusReply {
  readonly rules?: CaptureRules;
  readonly language?: UiLanguage;
  readonly hostPermissionsGranted?: boolean;
}

interface OptionsOkReply {
  readonly ok: boolean;
  readonly error?: string;
}

let loadedRules: CaptureRules = DEFAULT_CAPTURE_RULES;
let currentLocale: ExtensionLocale = DEFAULT_LOCALE;
let isHydrated = false;
let lastLogs: readonly ExtensionLogEvent[] = [];

const hostPermCardEl = document.getElementById("host-perm-card");
const grantPermBtn = getElementByTag(document, "grant-perm-btn", "button");
const langEl = getElementByTag(document, "language-select", "select");
const minSizeEl = getElementByTag(document, "min-size-mb", "input");
const extEl = getElementByTag(document, "extensions-input", "textarea");
const hostsEl = getElementByTag(document, "excluded-hosts", "textarea");
const incogEl = getElementByTag(document, "incognito-toggle", "input");
const formEl = getElementByTag(document, "options-form", "form");
const saveBtnEl = getElementByTag(document, "options-save-btn", "button");
const statusEl = document.getElementById("save-status");
const logsPreEl = document.getElementById("logs-view");
const refreshLogsBtn = document.getElementById("refresh-logs");

function parseStatusReply(raw: unknown): OptionsStatusReply | undefined {
  if (!isRecord(raw)) return undefined;
  const lang = raw["language"] === "en" || raw["language"] === "ar" ? raw["language"] : undefined;
  return {
    ...(isCaptureRulesShape(raw["rules"]) ? { rules: raw["rules"] } : {}),
    ...(lang !== undefined ? { language: lang } : {}),
    ...(typeof raw["hostPermissionsGranted"] === "boolean"
      ? { hostPermissionsGranted: raw["hostPermissionsGranted"] }
      : {}),
  };
}

function parseOkReply(raw: unknown): OptionsOkReply | undefined {
  if (!isRecord(raw) || typeof raw["ok"] !== "boolean") return undefined;
  return {
    ok: raw["ok"],
    ...(typeof raw["error"] === "string" ? { error: raw["error"] } : {}),
  };
}

function parseLogsReply(raw: unknown): readonly ExtensionLogEvent[] | undefined {
  if (!isRecord(raw)) return undefined;
  return isExtensionLogEventList(raw["logs"]) ? raw["logs"] : undefined;
}

async function safeSendMessage<T>(
  payload: unknown,
  parse: (raw: unknown) => T | undefined,
): Promise<T | undefined> {
  try {
    const raw: unknown = await chrome.runtime.sendMessage(payload);
    return parse(raw);
  } catch (err: unknown) {
    setStatus(
      formatLocalizedError(err instanceof Error ? err.message : String(err), currentLocale),
      true,
    );
    return undefined;
  }
}

function setStatus(text: string, isError: boolean): void {
  if (statusEl === null) return;
  statusEl.textContent = text;
  if (isError) statusEl.dataset["tone"] = "error";
  else delete statusEl.dataset["tone"];
}

function setControlsReady(ready: boolean): void {
  isHydrated = ready;
  if (saveBtnEl !== null) saveBtnEl.disabled = !ready;
  if (langEl !== null) langEl.disabled = !ready;
}

function parseMinSizeBytes(raw: string): number | null {
  const trimmed = raw.trim();
  if (trimmed.length === 0) return null;
  const mb = Number(trimmed);
  if (!Number.isFinite(mb) || mb < 0 || mb > MAX_MIN_SIZE_MIB) return null;
  return Math.round(mb * 1_048_576);
}

function applyLocale(locale: ExtensionLocale): void {
  currentLocale = locale;
  const dict = applyDocumentLocale(document, locale);
  document.title = dict.optionsPageTitle;
  if (langEl !== null) langEl.value = locale;
  renderLogs();
}

function populateForm(rules: CaptureRules): void {
  loadedRules = rules;
  if (minSizeEl !== null) {
    minSizeEl.value = String(Number((rules.minFileSizeBytes / 1_048_576).toFixed(2)));
  }
  if (extEl !== null) extEl.value = rules.extensions.join(", ");
  if (hostsEl !== null) hostsEl.value = rules.excludedHosts.join("\n");
  if (incogEl !== null) incogEl.checked = rules.captureInIncognito;
}

function renderLogs(): void {
  if (logsPreEl === null) return;
  const msg = getMessages(currentLocale);
  logsPreEl.textContent =
    lastLogs.length === 0 ? msg.optionsNoLogs : lastLogs.map((l) => JSON.stringify(l)).join("\n");
}

function loadLogs(): void {
  void safeSendMessage({ kind: "vortex.getLogs" }, parseLogsReply).then((logs) => {
    if (logs !== undefined) {
      lastLogs = logs;
      renderLogs();
    }
  });
}

setControlsReady(false);
applyLocale(DEFAULT_LOCALE);

void safeSendMessage({ kind: "vortex.getStatus" }, parseStatusReply).then((r) => {
  if (r?.language !== undefined) applyLocale(normalizeLocale(r.language));
  if (r?.rules !== undefined) populateForm(r.rules);
  if (hostPermCardEl !== null) hostPermCardEl.hidden = r?.hostPermissionsGranted !== false;
  setControlsReady(true);
});
loadLogs();

grantPermBtn?.addEventListener("click", (ev) => {
  if (!ev.isTrusted) return;
  void requestRequiredHostPermissions(undefined, async () => {
    await safeSendMessage({ kind: "vortex.permissionsUpdated" }, parseOkReply);
  }).then((granted) => {
    if (!granted) return;
    if (hostPermCardEl !== null) hostPermCardEl.hidden = true;
    setStatus(getMessages(currentLocale).hostPermGrantedFeedback, false);
  });
});

langEl?.addEventListener("change", (ev) => {
  if (!ev.isTrusted || !isHydrated) return;
  const prevLocale = currentLocale;
  const nextLocale = normalizeLocale(langEl.value);
  applyLocale(nextLocale);
  void safeSendMessage({ kind: "vortex.setLanguage", language: nextLocale }, parseOkReply).then(
    (res) => {
      if (res?.ok !== true) applyLocale(prevLocale);
    },
  );
});

formEl?.addEventListener("submit", (ev) => {
  ev.preventDefault();
  if (!ev.isTrusted || !isHydrated) return;
  const msg = getMessages(currentLocale);
  const minFileSizeBytes = parseMinSizeBytes(minSizeEl?.value ?? "");
  if (minFileSizeBytes === null) {
    setStatus(msg.optionsMinSizeInvalid, true);
    return;
  }
  const extensions = (extEl?.value ?? "")
    .split(",")
    .map((s) => s.trim().toLowerCase().replace(/^\.+/, ""))
    .filter((s) => s.length > 0);
  const excludedHosts = (hostsEl?.value ?? "")
    .split(/\r?\n/)
    .map((s) => s.trim().toLowerCase())
    .filter((s) => s.length > 0);
  const updated: CaptureRules = {
    enabled: loadedRules.enabled,
    minFileSizeBytes,
    extensions,
    mimeTypes: loadedRules.mimeTypes,
    excludedHosts,
    captureInIncognito: incogEl?.checked ?? false,
  };
  void safeSendMessage({ kind: "vortex.updateRules", rules: updated }, parseOkReply).then(
    (resp) => {
      if (resp?.ok === true) {
        loadedRules = updated;
        setStatus(msg.optionsSavedStatus, false);
      } else if (resp !== undefined) {
        setStatus(
          resp.error !== undefined
            ? formatLocalizedError(resp.error, currentLocale)
            : msg.optionsSaveError,
          true,
        );
      }
    },
  );
});

refreshLogsBtn?.addEventListener("click", (ev) => {
  if (ev.isTrusted) loadLogs();
});
