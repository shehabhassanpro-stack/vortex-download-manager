import type { CaptureRules, UiLanguage } from "@vortex/protocol";
import { DEFAULT_CAPTURE_RULES } from "../../lib/capture-engine";
import {
  DEFAULT_LOCALE,
  applyDocumentLocale,
  getMessages,
  normalizeLocale,
  type ExtensionLocale,
} from "../../lib/i18n";
import type { ExtensionLogEvent } from "../../lib/ring-buffer";

let loadedRules: CaptureRules = DEFAULT_CAPTURE_RULES;
let currentLocale: ExtensionLocale = DEFAULT_LOCALE;
let lastLogs: readonly ExtensionLogEvent[] = [];

const langEl = document.getElementById("language-select") as HTMLSelectElement | null;
const minSizeEl = document.getElementById("min-size-mb") as HTMLInputElement | null;
const extEl = document.getElementById("extensions-input") as HTMLTextAreaElement | null;
const hostsEl = document.getElementById("excluded-hosts") as HTMLTextAreaElement | null;
const incogEl = document.getElementById("incognito-toggle") as HTMLInputElement | null;
const formEl = document.getElementById("options-form") as HTMLFormElement | null;
const statusEl = document.getElementById("save-status");
const logsPreEl = document.getElementById("logs-view");
const refreshLogsBtn = document.getElementById("refresh-logs");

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
    minSizeEl.value = String(Math.round(rules.minFileSizeBytes / (1024 * 1024)));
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
  if (logsPreEl === null) {
    return;
  }
  const msg = getMessages(currentLocale);
  logsPreEl.textContent =
    lastLogs.length === 0 ? msg.optionsNoLogs : lastLogs.map((l) => JSON.stringify(l)).join("\n");
}

function loadLogs(): void {
  void chrome.runtime.sendMessage({ kind: "vortex.getLogs" }).then((resp: unknown) => {
    if (typeof resp === "object" && resp !== null && "logs" in resp) {
      lastLogs = (resp as { readonly logs: readonly ExtensionLogEvent[] }).logs;
      renderLogs();
    }
  });
}

applyLocale(DEFAULT_LOCALE);

void chrome.runtime.sendMessage({ kind: "vortex.getStatus" }).then((resp: unknown) => {
  if (typeof resp === "object" && resp !== null) {
    const r = resp as { readonly rules?: CaptureRules; readonly language?: UiLanguage };
    if (r.language !== undefined) {
      applyLocale(normalizeLocale(r.language));
    }
    if (r.rules !== undefined) {
      populateForm(r.rules);
    }
  }
});
loadLogs();

langEl?.addEventListener("change", () => {
  const nextLocale = normalizeLocale(langEl.value);
  applyLocale(nextLocale);
  void chrome.runtime.sendMessage({ kind: "vortex.setLanguage", language: nextLocale });
});

formEl?.addEventListener("submit", (ev) => {
  ev.preventDefault();
  const minMb = Math.max(0, Number(minSizeEl?.value ?? "1"));
  const extensions = (extEl?.value ?? "")
    .split(",")
    .map((s) => s.trim().toLowerCase().replace(/^\./, ""))
    .filter((s) => s.length > 0);
  const excludedHosts = (hostsEl?.value ?? "")
    .split(/\r?\n/)
    .map((s) => s.trim().toLowerCase())
    .filter((s) => s.length > 0);

  const updated: CaptureRules = {
    enabled: loadedRules.enabled,
    minFileSizeBytes: Math.round(minMb * 1024 * 1024),
    extensions,
    mimeTypes: loadedRules.mimeTypes,
    excludedHosts,
    captureInIncognito: incogEl?.checked ?? false,
  };

  void chrome.runtime.sendMessage({ kind: "vortex.updateRules", rules: updated }).then(() => {
    loadedRules = updated;
    if (statusEl !== null) {
      statusEl.textContent = getMessages(currentLocale).optionsSavedStatus;
    }
  });
});

refreshLogsBtn?.addEventListener("click", () => {
  loadLogs();
});
