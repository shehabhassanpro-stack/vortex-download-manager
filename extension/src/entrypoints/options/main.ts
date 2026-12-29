import type { CaptureRules, UiLanguage } from "@vortex/protocol";
import { DEFAULT_CAPTURE_RULES } from "../../lib/capture-engine";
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

const MAX_MIN_SIZE_MIB = 10_240;

let loadedRules: CaptureRules = DEFAULT_CAPTURE_RULES;
let currentLocale: ExtensionLocale = DEFAULT_LOCALE;
let isHydrated = false;
let lastLogs: readonly ExtensionLogEvent[] = [];

const hostPermCardEl = document.getElementById("host-perm-card");
const grantPermBtn = document.getElementById("grant-perm-btn") as HTMLButtonElement | null;
const langEl = document.getElementById("language-select") as HTMLSelectElement | null;
const minSizeEl = document.getElementById("min-size-mb") as HTMLInputElement | null;
const extEl = document.getElementById("extensions-input") as HTMLTextAreaElement | null;
const hostsEl = document.getElementById("excluded-hosts") as HTMLTextAreaElement | null;
const incogEl = document.getElementById("incognito-toggle") as HTMLInputElement | null;
const formEl = document.getElementById("options-form") as HTMLFormElement | null;
const saveBtnEl = document.getElementById("options-save-btn") as HTMLButtonElement | null;
const statusEl = document.getElementById("save-status");
const logsPreEl = document.getElementById("logs-view");
const refreshLogsBtn = document.getElementById("refresh-logs");

async function safeSendMessage<T>(payload: unknown): Promise<T | undefined> {
  try {
    return (await chrome.runtime.sendMessage(payload)) as T | undefined;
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
  if (isError) {
    statusEl.dataset["tone"] = "error";
  } else {
    delete statusEl.dataset["tone"];
  }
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
  if (langEl !== null) {
    langEl.value = locale;
  }
  renderLogs();
}

function populateForm(rules: CaptureRules): void {
  loadedRules = rules;
  if (minSizeEl !== null) {
    minSizeEl.value = String(Number((rules.minFileSizeBytes / 1_048_576).toFixed(2)));
  }
  if (extEl !== null) {
    extEl.value = rules.extensions.join(", ");
  }
  if (hostsEl !== null) {
    hostsEl.value = rules.excludedHosts.join("\n");
  }
  if (incogEl !== null) {
    incogEl.checked = rules.captureInIncognito;
  }
}

function renderLogs(): void {
  if (logsPreEl === null) return;
  const msg = getMessages(currentLocale);
  logsPreEl.textContent =
    lastLogs.length === 0 ? msg.optionsNoLogs : lastLogs.map((l) => JSON.stringify(l)).join("\n");
}

function loadLogs(): void {
  void safeSendMessage<{ readonly logs?: readonly ExtensionLogEvent[] }>({
    kind: "vortex.getLogs",
  }).then((resp) => {
    if (resp !== undefined && Array.isArray(resp.logs)) {
      lastLogs = resp.logs;
      renderLogs();
    }
  });
}

setControlsReady(false);
applyLocale(DEFAULT_LOCALE);

void safeSendMessage<{
  readonly rules?: CaptureRules;
  readonly language?: UiLanguage;
  readonly hostPermissionsGranted?: boolean;
}>({ kind: "vortex.getStatus" }).then((r) => {
  if (r?.language !== undefined) {
    applyLocale(normalizeLocale(r.language));
  }
  if (r?.rules !== undefined) {
    populateForm(r.rules);
  }
  if (hostPermCardEl !== null) {
    hostPermCardEl.hidden = r?.hostPermissionsGranted !== false;
  }
  setControlsReady(true);
});
loadLogs();

grantPermBtn?.addEventListener("click", (ev) => {
  if (!ev.isTrusted) return;
  void requestRequiredHostPermissions(undefined, async () => {
    await safeSendMessage({ kind: "vortex.permissionsUpdated" });
  }).then((granted) => {
    if (granted) {
      if (hostPermCardEl !== null) hostPermCardEl.hidden = true;
      setStatus(getMessages(currentLocale).hostPermGrantedFeedback, false);
    }
  });
});

langEl?.addEventListener("change", (ev) => {
  if (!ev.isTrusted || !isHydrated) return;
  const prevLocale = currentLocale;
  const nextLocale = normalizeLocale(langEl.value);
  applyLocale(nextLocale);
  void safeSendMessage<{ readonly ok?: boolean }>({
    kind: "vortex.setLanguage",
    language: nextLocale,
  }).then((res) => {
    if (res?.ok !== true) {
      applyLocale(prevLocale);
    }
  });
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

  void safeSendMessage<{ readonly ok?: boolean; readonly error?: string }>({
    kind: "vortex.updateRules",
    rules: updated,
  }).then((resp) => {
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
  });
});

refreshLogsBtn?.addEventListener("click", (ev) => {
  if (!ev.isTrusted) return;
  loadLogs();
});
