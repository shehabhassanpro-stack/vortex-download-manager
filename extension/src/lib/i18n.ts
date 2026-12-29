/**
 * Lightweight zero-dependency Bilingual (`en` default LTR + `ar` RTL) dictionary (`P2-T09` / `C4-052`).
 *
 * Syncs with Core `hello.ack` / `settings.changed` (`language: "en" | "ar"`) while defaulting
 * strictly to English (`"en"`, `dir="ltr"`). Localizes all `29 / 29` `@vortex/protocol`
 * `ErrorCode`s, supports 6-form CLDR Arabic plurals, and uses `Object.hasOwn` + `textContent`-only safety.
 */

import type { ErrorCode, UiLanguage } from "@vortex/protocol";

export type ExtensionLocale = UiLanguage;
export const DEFAULT_LOCALE: ExtensionLocale = "en";

const AR_PLURAL_RULES = new Intl.PluralRules("ar");
const VTX_CODE_RE = /\b(VTX-[A-Z]+-\d{3})\b/;

/** Compact 29/29 ErrorCode EN/AR translation table (`[en, ar]`) eliminating duplicate key bloat. */
export const ERROR_CODE_TRANSLATIONS: Readonly<Record<ErrorCode, readonly [string, string]>> =
  Object.freeze({
    "VTX-NET-001": ["DNS lookup failed.", "فشل تحليل DNS."],
    "VTX-NET-002": ["Connection lost or timed out.", "انقطع الاتصال أو انتهت مهلته."],
    "VTX-NET-003": ["TLS certificate invalid.", "شهادة TLS غير صالحة."],
    "VTX-NET-004": ["Rate-limited by server (429).", "تقييد طلبات من الخادم (429)."],
    "VTX-NET-005": ["Malformed HTTP response.", "استجابة HTTP غير صالحة."],
    "VTX-RES-001": ["File not found (404).", "الملف غير موجود (404)."],
    "VTX-RES-002": ["Download link expired.", "انتهت صلاحية الرابط."],
    "VTX-RES-003": ["Remote file changed.", "تغيّر الملف على الخادم."],
    "VTX-RES-004": ["Range resume unsupported.", "استكمال الأجزاء غير مدعوم."],
    "VTX-RES-005": ["Server capped connections.", "قيّد الخادم عدد الاتصالات."],
    "VTX-RES-006": ["CAPTCHA or quota limit hit.", "مطلوب تحقق CAPTCHA أو انتهت الحصة."],
    "VTX-AUTH-001": ["Authentication required.", "مطلوب تسجيل الدخول."],
    "VTX-AUTH-002": ["System clock skew error.", "خطأ اختلاف ساعة النظام."],
    "VTX-DISK-001": ["Insufficient disk space.", "مساحة القرص غير كافية."],
    "VTX-DISK-002": ["Folder write permission denied.", "لا توجد صلاحية كتابة للمجلد."],
    "VTX-DISK-003": ["File locked by another app.", "الملف مقفل بتطبيق آخر."],
    "VTX-DISK-004": ["External drive disconnected.", "انفصل القرص الخارجي."],
    "VTX-DISK-005": ["Exceeds filesystem size limit.", "يتجاوز حد حجم نظام الملفات."],
    "VTX-DISK-006": ["Partial .vortex file missing.", "ملف .vortex الجزئي مفقود."],
    "VTX-INTG-001": ["Checksum verification failed.", "فشل التحقق من بصمة الملف."],
    "VTX-DB-001": ["Database error or newer version.", "خطأ قاعدة البيانات أو إصدار أحدث."],
    "VTX-IPC-001": ["Vortex Desktop disconnected.", "تطبيق Vortex غير متصل."],
    "VTX-IPC-002": ["Protocol mismatch; update Vortex.", "عدم توافق البروتوكول؛ حدّث Vortex."],
    "VTX-IPC-003": ["Invalid or oversized IPC frame.", "طلب IPC غير صالح أو ضخم."],
    "VTX-IPC-004": ["IPC rate limit exceeded.", "تم تجاوز حد طلبات IPC."],
    "VTX-SEC-001": ["Blocked by security policy.", "محظور بسياسة الأمان."],
    "VTX-SEC-002": [
      "DRM-protected stream blocked (VTX-SEC-002).",
      "بث محمي بـ DRM غير مدعوم (VTX-SEC-002).",
    ],
    "VTX-SEC-003": ["Quarantined by Windows Security.", "عزله أمن Windows."],
    "VTX-BUG-001": ["Unexpected internal Vortex error.", "خطأ داخلي غير متوقع في Vortex."],
  });

export function isKnownErrorCode(code: string): code is ErrorCode {
  return Object.hasOwn(ERROR_CODE_TRANSLATIONS, code);
}

export function getLocalizedErrorMessage(code: ErrorCode, locale: ExtensionLocale): string {
  const pair = ERROR_CODE_TRANSLATIONS[code];
  return locale === "ar" ? pair[1] : pair[0];
}

export function formatLocalizedError(
  rawError: string | undefined,
  locale: ExtensionLocale,
): string {
  const msg = getMessages(locale);
  if (rawError === undefined || rawError.trim().length === 0) {
    return msg.coreDisconnectedErr;
  }
  const codeMatch = VTX_CODE_RE.exec(rawError);
  if (codeMatch?.[1] !== undefined && isKnownErrorCode(codeMatch[1])) {
    return getLocalizedErrorMessage(codeMatch[1], locale);
  }
  if (rawError.toLowerCase().includes("not installed yet")) {
    return msg.mediaToolchainMissing;
  }
  if (rawError.toLowerCase().includes("disconnected")) {
    return msg.coreDisconnectedErr;
  }
  return rawError;
}

function formatArGrabPlural(count: number): string {
  const n = Math.max(0, Math.floor(count));
  switch (AR_PLURAL_RULES.select(n)) {
    case "zero":
      return "لم يتم إرسال أي روابط إلى Vortex.";
    case "one":
      return "تم إرسال رابط واحد إلى Vortex.";
    case "two":
      return "تم إرسال رابطين إلى Vortex.";
    case "few":
      return `تم إرسال ${n} روابط إلى Vortex.`;
    case "many":
      return `تم إرسال ${n} رابطاً إلى Vortex.`;
    default:
      return `تم إرسال ${n} رابط إلى Vortex.`;
  }
}

function formatArPlaylistPlural(count: number): string {
  const n = Math.max(0, Math.floor(count));
  switch (AR_PLURAL_RULES.select(n)) {
    case "zero":
      return "قائمة تشغيل فارغة (لا توجد مقاطع). افتح فيديو محدداً للتحميل.";
    case "one":
      return "قائمة تشغيل (مقطع واحد). افتح الفيديو للتحميل.";
    case "two":
      return "قائمة تشغيل (مقطعان). افتح فيديو محدداً للتحميل.";
    case "few":
      return `قائمة تشغيل (${n} مقاطع). افتح فيديو محدداً للتحميل.`;
    case "many":
      return `قائمة تشغيل (${n} مقطعاً). افتح فيديو محدداً للتحميل.`;
    default:
      return `قائمة تشغيل (${n} مقطع). افتح فيديو محدداً للتحميل.`;
  }
}

export interface ExtensionMessages {
  readonly contextMenuTitle: string;
  readonly contextMenuGrabAllTitle: string;
  readonly contextMenuGrabSelectedTitle: string;
  readonly grabPageLinksBtn: string;
  readonly grabScanning: string;
  readonly grabSentFeedback: (count: number) => string;
  readonly grabEmptyFeedback: string;
  readonly grabTruncatedNote: string;
  readonly hostPermHeading: string;
  readonly hostPermHint: string;
  readonly hostPermGrantBtn: string;
  readonly hostPermGrantedFeedback: string;
  readonly linkRefreshHeading: string;
  readonly linkRefreshHint: string;
  readonly linkRefreshCancelBtn: string;
  readonly linkRefreshCancelAria: (name: string) => string;
  readonly popupBrandSub: string;
  readonly statusChecking: string;
  readonly statusConnected: string;
  readonly statusFallback: string;
  readonly captureToggleLabel: string;
  readonly hintBeforeAlt: string;
  readonly hintAfterAlt: string;
  readonly currentSiteLabel: string;
  readonly excludeSiteBtn: string;
  readonly reenableSiteBtn: string;
  readonly siteExcludedFeedback: (host: string) => string;
  readonly siteReenabledFeedback: (host: string) => string;
  readonly mediaSectionTitle: string;
  readonly mediaInspectBtn: string;
  readonly mediaInspecting: string;
  readonly mediaRetryInspectBtn: string;
  readonly mediaFormatSelectAria: string;
  readonly mediaDownloadBtn: string;
  readonly mediaDownloading: string;
  readonly mediaQueued: (title: string, format: string) => string;
  readonly mediaPlaylistNotice: (count: number) => string;
  readonly mediaSubtitlesLabel: string;
  readonly mediaNoSubtitles: string;
  readonly mediaDrmBlocked: string;
  readonly mediaToolchainMissing: string;
  readonly mediaKindHls: string;
  readonly mediaKindDash: string;
  readonly mediaKindYoutube: string;
  readonly mediaKindPlaylist: string;
  readonly mediaKindDirect: string;
  readonly quickUrlAria: string;
  readonly quickSubmitBtn: string;
  readonly quickSending: string;
  readonly quickSentOk: string;
  readonly quickSendFailed: (err: string) => string;
  readonly coreDisconnectedErr: string;
  readonly openOptionsBtn: string;
  readonly langToggleLabel: string;
  readonly langToggleAria: string;
  readonly optionsPageTitle: string;
  readonly optionsHeading: string;
  readonly optionsSubtitle: string;
  readonly optionsLanguageLabel: string;
  readonly optionsLangEnglish: string;
  readonly optionsLangArabic: string;
  readonly optionsMinSizeLabel: string;
  readonly optionsMinSizeInvalid: string;
  readonly optionsExtensionsLabel: string;
  readonly optionsExcludedHostsLabel: string;
  readonly optionsIncognitoLabel: string;
  readonly optionsSaveBtn: string;
  readonly optionsSavedStatus: string;
  readonly optionsSaveError: string;
  readonly optionsLogsHeading: string;
  readonly optionsRefreshLogsBtn: string;
  readonly optionsNoLogs: string;
  readonly pillTriggerLabel: string;
  readonly pillPopoverAria: string;
  readonly pillCloseAria: string;
  readonly pillInspecting: string;
  readonly pillRetryBtn: string;
  readonly pillAddedToast: string;
  readonly pillAudioOnlyBadge: string;
  readonly pillNoFormats: string;
  readonly pillAutoSubTag: string;
  readonly errorMessage: (code: ErrorCode) => string;
}

export const CONTEXT_MENU_LABELS: Record<
  ExtensionLocale,
  {
    readonly contextMenuTitle: string;
    readonly contextMenuGrabAllTitle: string;
    readonly contextMenuGrabSelectedTitle: string;
  }
> = {
  en: {
    contextMenuTitle: "Download with Vortex",
    contextMenuGrabAllTitle: "Download all links with Vortex",
    contextMenuGrabSelectedTitle: "Download selected links with Vortex",
  },
  ar: {
    contextMenuTitle: "تحميل بـ Vortex",
    contextMenuGrabAllTitle: "تحميل كل الروابط بـ Vortex",
    contextMenuGrabSelectedTitle: "تحميل الروابط المحددة بـ Vortex",
  },
};

const EN_MESSAGES: ExtensionMessages = {
  ...CONTEXT_MENU_LABELS.en,
  grabPageLinksBtn: "Grab Page Links",
  grabScanning: "Scanning page links...",
  grabSentFeedback: (count) =>
    count === 1 ? "Sent 1 link to Vortex." : `Sent ${count} links to Vortex.`,
  grabEmptyFeedback: "No downloadable links found on this page.",
  grabTruncatedNote: "(truncated to batch limit)",
  hostPermHeading: "Site access required",
  hostPermHint: "Grant website access so Vortex can capture downloads in Firefox.",
  hostPermGrantBtn: "Grant Site Access",
  hostPermGrantedFeedback: "Website access granted.",
  linkRefreshHeading: "Link Refresh Active",
  linkRefreshHint: "Click the download link on the source page to resume.",
  linkRefreshCancelBtn: "Cancel",
  linkRefreshCancelAria: (name) => `Cancel link refresh for ${name}`,
  popupBrandSub: "Smart capture & ad-burst shield",
  statusChecking: "Checking...",
  statusConnected: "Connected to Vortex",
  statusFallback: "Browser fallback mode",
  captureToggleLabel: "Smart download capture",
  hintBeforeAlt: "Captured links open in Vortex for confirmation. Hold",
  hintAfterAlt: "while clicking to bypass Vortex temporarily.",
  currentSiteLabel: "Current site",
  excludeSiteBtn: "Exclude this site",
  reenableSiteBtn: "Re-enable site",
  siteExcludedFeedback: (host) => `Excluded ${host} from automatic capture`,
  siteReenabledFeedback: (host) => `Re-enabled automatic capture on ${host}`,
  mediaSectionTitle: "Detected media on this tab",
  mediaInspectBtn: "Inspect",
  mediaInspecting: "Inspecting...",
  mediaRetryInspectBtn: "Retry Inspect",
  mediaFormatSelectAria: "Media quality format",
  mediaDownloadBtn: "Download",
  mediaDownloading: "Starting...",
  mediaQueued: (title, format) => `Queued "${title}" (${format}) in Vortex`,
  mediaPlaylistNotice: (count) => `Playlist detected (${count} videos). Open a video to download.`,
  mediaSubtitlesLabel: "Subtitles",
  mediaNoSubtitles: "None",
  mediaDrmBlocked: "DRM-protected stream cannot be downloaded (VTX-SEC-002).",
  mediaToolchainMissing: "Install yt-dlp & FFmpeg in Vortex Settings to inspect this site.",
  mediaKindHls: "HLS",
  mediaKindDash: "DASH",
  mediaKindYoutube: "YouTube",
  mediaKindPlaylist: "Playlist",
  mediaKindDirect: "Stream",
  quickUrlAria: "Download URL",
  quickSubmitBtn: "Send to Vortex",
  quickSending: "Sending link to Vortex confirmation window...",
  quickSentOk: "Link sent to Vortex confirmation window.",
  quickSendFailed: (err) => `Failed to send: ${err}`,
  coreDisconnectedErr: "Vortex Desktop is not connected",
  openOptionsBtn: "Settings & Event Log",
  langToggleLabel: "AR",
  langToggleAria: "Switch language to Arabic",
  optionsPageTitle: "Vortex Extension Settings",
  optionsHeading: "Vortex Browser Capture Settings",
  optionsSubtitle:
    "Control which downloads Vortex intercepts for smart confirmation without breaking active browser connections or single-use tokens.",
  optionsLanguageLabel: "Extension language",
  optionsLangEnglish: "English (LTR)",
  optionsLangArabic: "العربية (RTL)",
  optionsMinSizeLabel: "Minimum file size (MiB)",
  optionsMinSizeInvalid: "Enter a valid number between 0 and 10240 MiB.",
  optionsExtensionsLabel: "Captured file extensions (comma-separated)",
  optionsExcludedHostsLabel: "Excluded hosts (one per line, supports *.domain.com)",
  optionsIncognitoLabel: "Capture downloads in Incognito windows (disabled by default for privacy)",
  optionsSaveBtn: "Save rules",
  optionsSavedStatus: "Settings saved",
  optionsSaveError: "Failed to save settings.",
  optionsLogsHeading: "Redacted Local Event Log (last 500 events)",
  optionsRefreshLogsBtn: "Refresh log",
  optionsNoLogs: "No events recorded yet.",
  pillTriggerLabel: "Download with Vortex",
  pillPopoverAria: "Vortex video quality picker",
  pillCloseAria: "Close quality picker",
  pillInspecting: "Inspecting video qualities...",
  pillRetryBtn: "Retry",
  pillAddedToast: "Added to Vortex ✓",
  pillAudioOnlyBadge: "Audio",
  pillNoFormats: "No downloadable formats found for this video.",
  pillAutoSubTag: "auto",
  errorMessage: (code) => getLocalizedErrorMessage(code, "en"),
};

const AR_MESSAGES: ExtensionMessages = {
  ...CONTEXT_MENU_LABELS.ar,
  grabPageLinksBtn: "التقاط روابط الصفحة",
  grabScanning: "جارٍ فحص روابط الصفحة...",
  grabSentFeedback: formatArGrabPlural,
  grabEmptyFeedback: "لم يتم العثور على روابط قابلة للتحميل في هذه الصفحة.",
  grabTruncatedNote: "(تم اقتصاص الدفعة للحد الأقصى)",
  hostPermHeading: "مطلوب صلاحية الوصول للمواقع",
  hostPermHint: "امنح صلاحية الوصول للمواقع لتمكين الالتقاط في Firefox.",
  hostPermGrantBtn: "منح صلاحية المواقع",
  hostPermGrantedFeedback: "تم منح صلاحية الوصول للمواقع.",
  linkRefreshHeading: "تحديث الرابط نشط",
  linkRefreshHint: "اضغط رابط التحميل في صفحة المصدر للاستكمال.",
  linkRefreshCancelBtn: "إلغاء",
  linkRefreshCancelAria: (name) => `إلغاء تحديث الرابط لـ ${name}`,
  popupBrandSub: "تأكيد ذكي وحماية من الإعلانات",
  statusChecking: "جارٍ الفحص...",
  statusConnected: "متصل بـ Vortex",
  statusFallback: "وضع المتصفح الاحتياطي",
  captureToggleLabel: "الالتقاط الذكي للتحميلات",
  hintBeforeAlt: "كل رابط ملتقَط يُعرض لتأكيدك أولاً. اضغط",
  hintAfterAlt: "أثناء النقر لتجاوز Vortex مؤقتاً.",
  currentSiteLabel: "الموقع الحالي",
  excludeSiteBtn: "استثناء هذا الموقع",
  reenableSiteBtn: "إعادة تفعيل الموقع",
  siteExcludedFeedback: (host) => `تم استثناء ${host} من الالتقاط التلقائي`,
  siteReenabledFeedback: (host) => `تم إعادة تفعيل الالتقاط على ${host}`,
  mediaSectionTitle: "الوسائط المكتشفة في هذا التبويب",
  mediaInspectBtn: "فحص الجودات",
  mediaInspecting: "جارٍ الفحص...",
  mediaRetryInspectBtn: "إعادة الفحص",
  mediaFormatSelectAria: "اختيار جودة الوسائط",
  mediaDownloadBtn: "تحميل",
  mediaDownloading: "جارٍ الإرسال...",
  mediaQueued: (title, format) => `تم إرسال "${title}" (${format}) إلى Vortex`,
  mediaPlaylistNotice: formatArPlaylistPlural,
  mediaSubtitlesLabel: "الترجمة",
  mediaNoSubtitles: "بدون ترجمة",
  mediaDrmBlocked: "الوسائط المحمية بـ DRM غير مدعومة (VTX-SEC-002).",
  mediaToolchainMissing: "ثبّت أدوات yt-dlp وFFmpeg من إعدادات Vortex لفحص هذا الموقع.",
  mediaKindHls: "HLS",
  mediaKindDash: "DASH",
  mediaKindYoutube: "يوتيوب",
  mediaKindPlaylist: "قائمة",
  mediaKindDirect: "بث مباشر",
  quickUrlAria: "رابط التحميل",
  quickSubmitBtn: "إرسال إلى نافذة Vortex",
  quickSending: "جارٍ إرسال الرابط إلى نافذة تأكيد Vortex...",
  quickSentOk: "تم إرسال الرابط إلى نافذة تأكيد Vortex بنجاح.",
  quickSendFailed: (err) => `تعذر الإرسال: ${err}`,
  coreDisconnectedErr: "تطبيق Vortex غير متصل",
  openOptionsBtn: "الإعدادات وسجل الأحداث",
  langToggleLabel: "EN",
  langToggleAria: "التبديل إلى اللغة الإنجليزية",
  optionsPageTitle: "إعدادات إضافة Vortex",
  optionsHeading: "إعدادات التقاط Vortex للمتصفح",
  optionsSubtitle:
    "تتحكم هذه القواعد في التحميلات التي يعرضها Vortex للتأكيد الذكي بدون قطع اتصال المتصفح أو إضاعة روابط التحميل المؤقتة.",
  optionsLanguageLabel: "لغة الإضافة",
  optionsLangEnglish: "English (LTR)",
  optionsLangArabic: "العربية (RTL)",
  optionsMinSizeLabel: "الحد الأدنى لحجم الملف (MiB)",
  optionsMinSizeInvalid: "أدخل رقماً صالحاً بين 0 و10240 ميجابايت.",
  optionsExtensionsLabel: "الامتدادات الملتقطة (مفصولة بفاصلة)",
  optionsExcludedHostsLabel: "النطاقات المستثناة (سطر لكل نطاق، يدعم *.domain.com)",
  optionsIncognitoLabel: "التقاط التحميلات في نوافذ التصفح الخفي (مغلق افتراضياً للخصوصية)",
  optionsSaveBtn: "حفظ القواعد",
  optionsSavedStatus: "تم حفظ الإعدادات بنجاح",
  optionsSaveError: "تعذر حفظ الإعدادات.",
  optionsLogsHeading: "سجل الأحداث المحلي المنظّف (آخر 500 حدث)",
  optionsRefreshLogsBtn: "تحديث السجل",
  optionsNoLogs: "لا توجد أحداث مسجلة بعد.",
  pillTriggerLabel: "تحميل بـ Vortex",
  pillPopoverAria: "اختيار جودة الفيديو في Vortex",
  pillCloseAria: "إغلاق قائمة الجودات",
  pillInspecting: "جارٍ فحص جودات الفيديو...",
  pillRetryBtn: "إعادة المحاولة",
  pillAddedToast: "تمت الإضافة إلى Vortex ✓",
  pillAudioOnlyBadge: "صوت",
  pillNoFormats: "لم يتم العثور على صيغ قابلة للتحميل لهذا الفيديو.",
  pillAutoSubTag: "تلقائي",
  errorMessage: (code) => getLocalizedErrorMessage(code, "ar"),
};

const DICTIONARY: Record<ExtensionLocale, ExtensionMessages> = {
  en: EN_MESSAGES,
  ar: AR_MESSAGES,
};

export function normalizeLocale(raw: unknown): ExtensionLocale {
  return raw === "ar" ? "ar" : "en";
}

export function localeDirection(locale: ExtensionLocale): "ltr" | "rtl" {
  return locale === "ar" ? "rtl" : "ltr";
}

export function getMessages(locale: ExtensionLocale): ExtensionMessages {
  return DICTIONARY[locale];
}

type StringMessageKey = {
  [K in keyof ExtensionMessages]: ExtensionMessages[K] extends string ? K : never;
}[keyof ExtensionMessages];

interface LocaleElementLike {
  readonly dataset?: Readonly<Record<string, string | undefined>>;
  textContent: string | null;
  title?: string;
  setAttribute(name: string, value: string): void;
}

interface LocaleDocumentLike {
  readonly documentElement: { lang: string; dir: string };
  querySelectorAll(selectors: string): ArrayLike<LocaleElementLike>;
}

/**
 * Applies `lang`, `dir` (`ltr` / `rtl`), and static `data-i18n*` text labels to an Extension UI document.
 * Uses `Object.hasOwn` to block `Object.prototype` key lookups (`C4-052`).
 */
export function applyDocumentLocale(
  doc: LocaleDocumentLike,
  locale: ExtensionLocale,
): ExtensionMessages {
  const dict = getMessages(locale);
  doc.documentElement.lang = locale;
  doc.documentElement.dir = localeDirection(locale);

  const lookup = (key: string | null): string | undefined => {
    if (key === null || !Object.hasOwn(dict, key)) {
      return undefined;
    }
    const val = dict[key as StringMessageKey];
    return typeof val === "string" ? val : undefined;
  };

  const textEls = doc.querySelectorAll("[data-i18n]");
  for (let i = 0; i < textEls.length; i += 1) {
    const el = textEls[i];
    if (el === undefined) continue;
    const text = lookup(el.dataset?.["i18n"] ?? null);
    if (text !== undefined) el.textContent = text;
  }
  const ariaEls = doc.querySelectorAll("[data-i18n-aria]");
  for (let i = 0; i < ariaEls.length; i += 1) {
    const el = ariaEls[i];
    if (el === undefined) continue;
    const text = lookup(el.dataset?.["i18nAria"] ?? null);
    if (text !== undefined) el.setAttribute("aria-label", text);
  }
  const titleEls = doc.querySelectorAll("[data-i18n-title]");
  for (let i = 0; i < titleEls.length; i += 1) {
    const el = titleEls[i];
    if (el === undefined) continue;
    const text = lookup(el.dataset?.["i18nTitle"] ?? null);
    if (text !== undefined) el.title = text;
  }
  return dict;
}
