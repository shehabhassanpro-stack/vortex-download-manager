# 🔌 Vortex Download Manager — مواصفة بروتوكول الاتصال الداخلي (IPC & Native Messaging Protocol Spec v1)

> **الإصدار:** `1.1 (Post-Wave-5 Hardened & Phase 2 Core P2-T03..P2-T15 ✅)` — **النمط:** Contract-First (المخطط هو المصدر الوحيد للحقيقة).
> **النطاق:** جميع قنوات الاتصال بين العمليات: `Extension (Chrome/Brave/Edge & Firefox MV3) ↔ vortex-bridge.exe ↔ Vortex Core (vortex-desktop.exe) ↔ Desktop UI` *(إضافةً إلى `vortex-cli` المخطط لـ `Phase 3 / P3-T04`)*.

---

## 1. نظرة عامة على قنوات الاتصال

**القاعدة الأمنية الصارمة:** **لا يُفتح أي منفذ TCP/UDP محلي (`localhost:PORT`) أبداً.** كل اتصال محلي يتم عبر قنوات نظام تشغيل معزولة بصلاحيات المستخدم الحالي فقط.

```mermaid
flowchart LR
    Ext["Browser Extension (Chrome & Firefox MV3)"] <-->|"Channel A: Native Messaging (stdio, 4B LE + JSON)"| Bridge["vortex-bridge.exe (701.50 KiB)"]
    Bridge <-->|"Channel B: Named Pipe / Unix 0600 UDS (u32 LE + Protobuf v3)"| Core["vortex-desktop.exe (Core)"]
    CLI["vortex-cli (Phase 3)"] <-->|"Channel B: Named Pipe / Unix 0600 UDS (u32 LE + Protobuf v3)"| Core
    UI["Desktop UI (WebView2 + React 19)"] <-->|"Channel C: Tauri IPC (tauri-specta typed JSON)"| Core
```

| القناة | النقل الفيزيائي | التشفير / التغليف | حد حجم الرسالة | آلية الأمان |
|---|---|---|---|---|
| **A: Ext ↔ Bridge** | `stdin` / `stdout` (Native Messaging) | 4-byte Little-Endian `u32` + UTF-8 JSON (`camelCase` عبر `JsonObj` codecs الخفيفة في `vortex-ipc/src/json_bridge/*`) | Host→Ext: **1 MiB** (قيد المتصفح) / Ext→Host: **4 MiB** (ودفعات `download.batch` محصورة تحت `900 KiB`) | `allowed_origins` لمتصفحات Chromium (`com.vortex.bridge.json`) + `allowed_extensions` (`["vortex@vortex-dm.org"]`) لمتصفح Firefox MV3 (`com.vortex.bridge.firefox.json` — `P2-T12`). |
| **B: Bridge / CLI (Phase 3) ↔ Core** | Windows Named Pipe `\\.\pipe\vortex-core-<USER_SID>` *(وعلى Unix/Linux/macOS: عميل `SyncPipeClient` يدعم `UnixStream` بصلاحيات `0600` حصراً مع رفض `(mode & 0o077) != 0` في `crates/vortex-ipc/src/client.rs`؛ خادم `spawn_ipc_server` للـ UDS يُستكمل مع دعم سطح المكتب في `Phase 4`)* | 4-byte Little-Endian `u32` + **Protobuf v3** | **4 MiB** كحد أقصى لكل إطار | Windows SDDL DACL يقيّد الوصول بالـ **Owner SID الحالي فقط** (`D:P(A;;GA;;;<USER_SID>)`) + `PIPE_REJECT_REMOTE_CLIENTS` + التحقق من Owner SID بجانب العميل (`SECURITY_SQOS_PRESENT \| SECURITY_IDENTIFICATION` + `GetSecurityInfo`/`EqualSid`) + سقف `16` عميلاً متزامناً + محدد معدل `100 msg/s` (`burst 40`) لكل عميل و`400 msg/s` (`burst 120`) إجمالياً + حد `8` طلبات RPC متزامنة لكل اتصال. |
| **C: UI ↔ Core** | Tauri IPC الداخلي (نافذتا `main` و`confirm` بصلاحيات منفصلة) | JSON مكتوب الأنواع ومولّد آلياً عبر `tauri-specta` (`SafeJsUint`/`SafeJsInt` بحد `2^53 - 1` + `ApiError` بـ `camelCase` و`Recoverability` موحد داخلي الوسم) | مقيد بالذاكرة | صلاحيات مقسمة `capabilities/{main,confirm}.json` + `authorize_window` لكل أمر + Strict CSP (`style-src 'self'` بلا أنماط مضمّنة) + حارس `on_navigation` صارم (`http://tauri.localhost` و`tauri://localhost` فقط بلا منافذ مخصصة) + بوابة `AssertExact` وقت الترجمة و`generated.ts` في CI. |

---

## 2. صيغة الإطارات والظرف الموحّد (Framing & Envelope)

### 2.1 التغليف الثنائي (Binary Framing)
لكل من القناة A (JSON) والقناة B (Protobuf):

```text
+-----------------------------------+------------------------------------------+
|  length: uint32 (Little-Endian)   |  payload: byte[length]                   |
|  (4 bytes, 1 <= length <= MAX)    |  (JSON UTF-8 on Ch.A / Protobuf on Ch.B) |
+-----------------------------------+------------------------------------------+
```

- أي إطار بطول `0` أو يتجاوز `MAX_FRAME_BYTES` يُرفض فوراً مع إغلاق الاتصال وتسجيل `WARN (VTX-IPC-003)` — حماية من هجمات استنفاد الذاكرة (DoS).

### 2.2 مخطط Protobuf المرجعي (`proto/vortex_ipc.proto` — v1)

```protobuf
syntax = "proto3";
package vortex.ipc.v1;

// Unified IPC Envelope over Named Pipe / UDS (Protocol-Spec.md §2.2, ADR-010).
// Binary framing: 4-byte Little-Endian uint32 length prefix + serialized Envelope (max 4 MiB).
message Envelope {
  uint32 protocol_version = 1;       // Current: 1
  string message_id       = 2;       // UUIDv7 unique per message (request/reply correlation)
  string reply_to         = 3;       // Empty for requests; holds request message_id for replies
  string trace_id         = 4;       // UUIDv7 for end-to-end tracing across all 4 processes
  int64  timestamp_ms     = 5;       // Unix epoch milliseconds

  oneof body {
    HelloRequest          hello                = 10;
    HelloAck              hello_ack            = 11;
    Ping                  ping                 = 12;
    Pong                  pong                 = 13;
    DownloadHandoff       download_handoff     = 14;
    DownloadHandoffAck    download_handoff_ack = 15;
    DownloadBatch         download_batch       = 16;
    MediaDetected         media_detected       = 17;
    MediaDownloadRequest  media_download       = 18;
    LinkRefreshBegin      link_refresh_begin   = 19;
    LinkRefreshCandidate  link_refresh_cand    = 20;
    SettingsChanged       settings_changed     = 21;
    DiagnosticsDumpReq    diagnostics_req      = 22;
    DiagnosticsDumpResp   diagnostics_resp     = 23;
    HealthCheckReq        health_req           = 24;
    HealthCheckResp       health_resp          = 25;
    BringToFront          bring_to_front       = 26;
    MediaInspectRequest   media_inspect        = 27;
    MediaInspectResp      media_inspect_resp   = 28;
    MediaDownloadAck      media_download_ack   = 29;
    ApiError              error                = 99;
  }
}

message HelloRequest {
  string client_kind     = 1;        // "extension-brave" | "extension-chrome" | "extension-firefox" | "cli"
  string client_version  = 2;        // SemVer e.g. "0.1.0"
  uint32 min_supported_v = 3;        // Oldest protocol version supported by client
  uint32 max_supported_v = 4;        // Newest protocol version supported by client
  repeated string capabilities = 5;  // e.g. ["handoff", "media", "link-refresh", "diag-dump"]
}

message HelloAck {
  uint32 negotiated_version = 1;
  string core_version       = 2;
  repeated string capabilities = 3;
  CaptureRules capture_rules = 4;    // Latest capture rules pushed to extension
  optional string language   = 5;    // Synced UI language ("en" | "ar", default "en")
}

message CaptureRules {
  bool enabled                    = 1;
  uint64 min_file_size_bytes      = 2; // Default: 1_048_576 (1 MiB)
  repeated string extensions      = 3;
  repeated string mime_types      = 4;
  repeated string excluded_hosts  = 5;
  bool capture_in_incognito       = 6; // Default: false
}

message DownloadHandoff {
  string url            = 1;         // <= 8192 bytes, http/https only
  string final_url      = 2;
  string referrer       = 3;
  string suggested_name = 4;         // <= 512 bytes, no NUL
  string mime_type      = 5;
  optional uint64 size_bytes = 6;
  string user_agent     = 7;
  string cookies        = 8;         // Sensitive (regular + CHIPS) — wrap in SecretString immediately
  map<string, string> headers = 9;   // <= 64 headers, each value <= 8 KiB
  bool incognito        = 10;
  string source         = 11;        // "determining-filename" | "context-menu" | "video-button" | "cli"
  bool auto_start       = 12;
  string top_level_site = 13;        // e.g. "https://example.com" (CHIPS partitionKey context)
}

message DownloadHandoffAck {
  string download_id         = 1;    // UUIDv7 of accepted download
  bool accepted              = 2;    // true ONLY after first Probe succeeds
  bool duplicate_found       = 3;
  bool fallback_to_browser   = 4;    // true on 403/410 (Cloudflare JA4 or single-use token)
  string fallback_reason     = 5;    // e.g. "waf_tls_bound" | "single_use_token"
}

message Ping {
  int64 sent_at_ms = 1;
}

message Pong {
  int64 echo_sent_at_ms = 1;
}

message DownloadBatch {
  repeated DownloadHandoff items = 1;
}

message MediaStreamOption {
  string format_id     = 1;          // e.g. "2160p60-av1", "1080p60-vp9", "mp3-320"
  string label         = 2;
  string container     = 3;          // "mp4" | "mkv" | "mp3" | "m4a" | "webm" | "opus"
  optional uint64 approx_size_bytes = 4;
  bool audio_only      = 5;
  optional uint32 height = 6;        // Vertical resolution in pixels (e.g. 2160, 1440, 1080, 720)
  optional uint32 fps    = 7;        // Rounded frame rate (e.g. 60, 30)
}

message MediaSubtitleOption {
  string language        = 1;        // BCP-47/ISO language tag (e.g. "en", "ar")
  string label           = 2;        // Human-readable display label
  bool is_auto_generated = 3;
}

message MediaDetected {
  string page_url      = 1;
  string media_url     = 2;
  string title         = 3;
  string mime_type     = 4;
  repeated MediaStreamOption options = 5;
  optional string media_kind = 6;    // "hls" | "dash" | "youtube" | "playlist" | "direct"
  optional uint64 size_bytes = 7;    // Known direct stream size in bytes
  optional int32 tab_id      = 8;    // Originating browser tab identifier
}

message MediaInspectRequest {
  string page_url       = 1;         // <= 8192 bytes, http/https or empty
  string media_url      = 2;         // <= 8192 bytes, http/https
  string referrer       = 3;         // <= 8192 bytes, http/https or empty
  string user_agent     = 4;
  string cookies        = 5;         // Sensitive (normal + CHIPS) — wrap in SecretString immediately
  string top_level_site = 6;         // CHIPS partitionKey context
  bool is_playlist      = 7;
  optional string media_kind = 8;    // Hint: "hls" | "dash" | "youtube" | "playlist" | "direct"
}

message MediaInspectResp {
  string page_url                        = 1;
  string media_url                       = 2;
  string title                           = 3;
  optional uint64 duration_secs          = 4;
  optional string uploader               = 5;
  optional string thumbnail_url          = 6;
  bool is_playlist                       = 7;
  uint32 playlist_count                  = 8;
  repeated MediaStreamOption options     = 9;
  repeated MediaSubtitleOption subtitles = 10;
  string resolved_kind                   = 11; // "hls" | "dash" | "youtube" | "playlist" | "direct"
}

message MediaDownloadRequest {
  string page_url      = 1;
  string media_url     = 2;
  string format_id     = 3;
  repeated string subtitle_langs = 4; // e.g. ["ar", "en"]
  string user_agent    = 5;
  string cookies       = 6;          // Sensitive — wrap in SecretString immediately
  string top_level_site = 7;
  bool is_playlist     = 8;
  optional string referrer    = 9;   // Sanitized Referer URL
  optional string title       = 10;  // Preferred sanitized output title
  optional string media_kind  = 11;  // Hint: "hls" | "dash" | "youtube" | "playlist" | "direct"
}

message MediaDownloadAck {
  string job_id               = 1;   // UUIDv7 tracking ID for dispatched media job
  bool accepted               = 2;
  string format_id            = 3;
  string title                = 4;
  optional string target_path = 5;   // Predicted sanitized output path, if available
}

message LinkRefreshBegin {
  string download_id   = 1;
  string referrer_url  = 2;
  string expected_name = 3;
  string expected_mime = 4;
  optional uint64 expected_size_bytes = 5;
}

message LinkRefreshCandidate {
  string download_id   = 1;
  DownloadHandoff candidate = 2;
}

message SettingsChanged {
  CaptureRules capture_rules = 1;
  optional string language   = 2;    // Synced UI language ("en" | "ar", default "en")
}

message DiagnosticsDumpReq {
  uint32 max_entries   = 1;          // Default: 500
}

message DiagnosticsDumpResp {
  string extension_logs_jsonl = 1;   // Scrubbed of all secrets
}

message HealthCheckReq {}

message HealthCheckResp {
  bool core_ok         = 1;
  bool db_ok           = 2;
  bool pipe_ok         = 3;
  uint64 free_disk_bytes = 4;
}

message BringToFront {
  optional string open_url = 1;      // Optional URL forwarded from second instance
}

message ApiError {
  string code              = 1;      // Stable: e.g. "VTX-IPC-001"
  string category          = 2;      // "Network" | "Resource" | "Auth" | "Disk" | "Integrity" | "Database" | "Ipc" | "Security" | "Internal"
  string recoverability    = 3;      // "Transient" | "UserActionRequired" | "Permanent" | "SelfHealed" | "IsolatedBug"
  optional uint64 retry_after_ms = 4; // Populated for Transient when available
  string user_message_key  = 5;      // i18n key
  map<string, string> message_params = 6;
  repeated string suggested_actions  = 7;
  string technical_detail  = 8;      // 100% sanitized of secrets
  string trace_id          = 9;
}
```

> **تطابق JSON القياسي الموحّد عبر القناتين A وC (`Canonical camelCase Wire Contract`):**
> 1. تستخدم القناة A (Native Messaging في `packages/protocol/src/index.ts` و`crates/vortex-ipc/src/json_bridge/*` عبر `JsonObj` codecs الخفيفة) أسماء الحقول بصيغة `camelCase` مع `v`, `id`, `replyTo`, `traceId`, `timestampMs`, `type`, `payload`، وتُحذف جميع الحقول الاختيارية الغائبة (`skip_serializing_if = "Option::is_none"` — صفر قيم `null` للحقول غير القابلة للإلغاء).
> 2. على القناتين A وC معاً (`Extension ↔ Bridge` و`Desktop UI ↔ Core` عبر `crates/vortex-error/src/api_error.rs` و`apps/desktop/ui/src/bindings/generated.ts`)، يُسلسل `ApiError` بعقد JSON واحد متطابق **100%** بـ `camelCase`:
>    `{ code, category, recoverability, userMessageKey, messageParams, suggestedActions, technicalDetail, traceId }`
>    حيث `recoverability` كائن داخلي الوسم (`{ "kind": "Transient", "retryAfterMs"?: number }` | `{ "kind": "UserActionRequired" }` | `{ "kind": "Permanent" }` | `{ "kind": "SelfHealed" }` | `{ "kind": "IsolatedBug" }`) بدون حقل `retryAfterMs` علوي منفصل، وبحدود صارمة (`technicalDetail <= 2,048 B` UTF-8، و`messageParams <= 16`، و`suggestedActions <= 8`)، مع أعداد صحيحة آمنة (`SafeJsUint`/`SafeJsInt` بحد `2^53 - 1`) وبوابة تطابق وقت الترجمة `AssertExact` في `apps/desktop/ui/src/bindings/errors.ts` وفحص `generated.ts` في CI (انظر [Host-Resilience-And-Contract-Integrity-Spec.md](./Host-Resilience-And-Contract-Integrity-Spec.md) و[Vortex-Architecture-Design.md](./Vortex-Architecture-Design.md) §23.2).
> 3. **معالجة RPC الفعلية:** يدعم خادم `vortex-ipc` (`crates/vortex-ipc/src/server/rpc.rs`) جميع الرسائل المعلن عنها عبر `CORE_CAPABILITIES` (`handoff`, `media`, `link-refresh`, `batch-grabber`, `diag-dump`, `health-check`, `bring-to-front`, `settings-sync`) بما فيها **`DownloadBatch`** (`1..=500` عنصر بفرض `auto_start = false`) و**`DiagnosticsDumpReq`/`DiagnosticsDumpResp`** (بحد أقصى `2,000` سجل و`900 KiB` JSONL منظّف من الأسرار)، وتُرفض أي رسالة لـ capability غير متفاوض عليها أو variant غير مدعوم بخطأ **`VTX-IPC-003` (`IpcFrameInvalid`)**.

---

## 3. المصافحة وتفاوض القدرات (Handshake & Capability Negotiation)

1. فور اتصال `vortex-bridge` بـ `Core` (أو الإضافة بـ `Bridge`)، يرسل العميل `HelloRequest` ضمن مهلة **2 ثانية**.
2. يحسب `Core` النسخة المتفاوض عليها:
   `negotiated = min(client.max_supported_v, core.max_supported_v)`
   إذا كان `negotiated < max(client.min_supported_v, core.min_supported_v)` ← يرد `Core` بخطأ `VTX-IPC-002` (عدم توافق إصدار) مع إجراء مقترح `UpdateVortex`.
3. يحسب تقاطع القدرات (`client.capabilities ∩ core.capabilities`) ويرد بـ `HelloAck` شاملاً أحدث `CaptureRules`.
4. يبدأ بعدها تبادل `Ping`/`Pong` كل **30 ثانية** لاكتشاف الاتصالات الميتة (Dead Peers).

---

## 4. تسلسل التشغيل التلقائي وآلية Fallback الآمنة (Zero-Lost-Download)

المشكلة الكلاسيكية في مديري التحميل: المستخدم يضغط رابطاً، الإضافة تلغي تحميل المتصفح، ثم يفشل البرنامج في الرد — **فيضيع التحميل!**
نمنع ذلك عبر آلة حالات وميزانية زمنية صارمة:

```mermaid
sequenceDiagram
    autonumber
    participant B as Browser (Brave / Chromium)
    participant E as Extension SW
    participant BR as vortex-bridge
    participant C as Vortex Core
    participant S as Remote Server

    B->>E: downloads.onDeterminingFilename (item) [live TCP stream stays open!]
    E->>E: generate trace_id (UUIDv7) + merge cookies + CHIPS partitionKey
    E->>E: should_capture(item)? YES -> return true (hold suggest() inside 2.0s SafeSuggestGuard + 1700ms shared AbortController)
    E->>BR: DownloadHandoff (shared deadline = 1700ms across Hello + Probe)
    BR->>C: Connect Named Pipe (launch vortex-desktop.exe --background if missing)
    C->>S: Probe GET Range bytes=0- (budget = 1400ms)
    alt Probe 206/200 OK AND browser received < 80% of file
        C-->>BR: DownloadHandoffAck (accepted = true, fallback_to_browser = false)
        BR-->>E: DownloadHandoffAck (accepted = true)
        E->>B: beginTakeover() -> downloads.cancel(item.id) -> commitTakeover() + erase()
    else Probe 403/410 WAF JA4 / Single-Use Token OR Timeout OR file >= 80% done
        C-->>BR: DownloadHandoffAck (accepted = false, fallback_to_browser = true)
        BR-->>E: fallback_to_browser = true
        E->>E: log WARN (VTX-IPC-001 / VTX-RES-002, trace_id) to Ring Buffer
        E->>B: suggest() -> Browser continues seamlessly on ORIGINAL open TCP stream!
    end
```

> [!IMPORTANT] **لماذا لا نستدعي `downloads.pause()` أبداً؟**
> في نواة Chromium الداخلية (`DownloadItemImpl::Pause`)، استدعاء `pause()` يغلق مقبس الـ TCP/HTTP الفعلي، واستدعاء `resume()` يفتح طلب `Range` جديداً فيفشل مع الروابط أحادية الاستخدام (Single-Use Tokens) والخوادم التي لا تدعم `Range`!
> بدلاً من ذلك:
> - **على Chromium (Brave / Chrome / Edge):** نرجع `true` من `onDeterminingFilename` ونؤخر استدعاء `suggest()` داخل حارس `SafeSuggestGuard` (`SAFE_SUGGEST_GUARD_TIMEOUT_MS = 2000ms` مع مهلة `AbortController` مشتركة `HANDOFF_SHARED_DEADLINE_MS = 1700ms` تغطي `hello` + `download.handoff` معاً وتضمن استدعاء `suggest()` دائماً قبل أي callback خطأ، مع نافذة استحواذ قابلة للتراجع `beginTakeover()` -> `cancel()` -> `commitTakeover()`). يظل الاتصال الأصلي حياً؛ فإذا قبل الـ Core ننفّذ `cancel + erase`، وإذا رفض (أو كان الملف صغيراً اكتمل ≥ 80% منه بالفعل) نستدعي `suggest()` فيكمل المتصفح على **نفس مقبس الـ TCP المفتوح** بصفر طلبات إضافية!
> - **على Firefox MV3 (`extension/src/lib/firefox-capture.ts`):** نستخدم `browser.webRequest.onHeadersReceived` الحاجب (`["blocking", "responseHeaders"]`) بـ Promise محدود المهلة (`2.0s`) ينتظر نتيجة الـ Probe؛ يعيد `{ cancel: true }` عند القبول، أو `{}` عند الـ Fallback ليكمل Firefox على نفس الاتصال المفتوح!

---

## 5. قواعد التحقق ومكافحة إساءة الاستخدام (Input Validation & Anti-DoS)

قبل تمرير أي رسالة من `vortex-ipc` (`crates/vortex-ipc/src/validation/*`) إلى `vortex-application` (مع تطبيق قيود مكافئة في `@vortex/protocol/src/validators.ts` باستخدام طول البايتات UTF-8 لا UTF-16) يتم فحص:

| الحقل | الحد الصارم | الإجراء عند المخالفة |
|---|---|---|
| طول الإطار الكلي | `≤ 4 MiB` (`MAX_PIPE_FRAME_BYTES`) على القناة B وExt→Host، و`≤ 1 MiB` (`MAX_NATIVE_HOST_TO_EXT_BYTES`) باتجاه الإضافة | إغلاق الاتصال + `WARN (VTX-IPC-003)` (ورفض رؤوس `1..=3` بايت المبتورة) |
| طول `url` و`final_url` و`referrer` و`top_level_site` | `≤ 8,192` **بايت UTF-8** (`MAX_URL_BYTES`), خالٍ من محارف التحكم (`CTL`) والشرطة المائلة العكسية `\` و`userinfo@` والمنفذ `0` | رفض فوري **`VTX-SEC-001`** (دون تضمين النص الخام للرابط في `technical_detail`) |
| بروتوكول `url` | على قناة IPC (`DownloadHandoff`): **`http://` و`https://` حصراً** (`is_allowed_http_url_strict`)؛ وفي طبقة النطاق والتوجيه المباشر (`vortex-domain::CanonicalUrl` و`ProtocolRouterByteSource`): **`http://` / `https://` / `ftp://` / `ftps://`** (`P2-T06`؛ و`sftp://` في `Phase 3`) | رفض فوري لـ `file://`, `javascript:`, `data:`, `blob:`, `smb://`, ومسارات `\\UNC` (`VTX-SEC-001`) |
| طول `suggested_name` و`mime_type` | `suggested_name ≤ 512` **بايت UTF-8** (`MAX_SUGGESTED_NAME_BYTES`) و`mime_type ≤ 256` **بايت UTF-8**، خاليان من محارف التحكم و`\0` | رفض **`VTX-SEC-001`** ثم تنظيف `suggested_name` عبر `FilenameSanitizer` |
| عدد وأحجام `headers` و`user_agent` | `≤ 64` ترويسة (`MAX_HEADER_COUNT`)، اسم الترويسة `≤ 256` بايت وفق RFC 9110 `tchar`، وكل قيمة / `user_agent` `≤ 8 KiB` UTF-8 خالية من `CTL` | رفض **`VTX-SEC-001`** + نقل `Cookie`/`Authorization`/`Proxy-Authorization` إلى `SecretString` مصفَّر فوراً |
| طول `cookies` | `≤ 64 KiB` **بايت UTF-8** (`MAX_COOKIES_BYTES`) وخالٍ من محارف التحكم (`CTL`) | **رفض صارم بكود `VTX-SEC-001`** وتصفير فوري بالذاكرة (`zeroize`) دون تسجيلها أبداً |
| دفعات الروابط (`DownloadBatch.items`) | `1..=500` رابط (`MAX_BATCH_LINKS = 500` — `TH-14`) وإطار `≤ 900 KiB` (`MAX_BATCH_ENVELOPE_BYTES`)، مع فحص كل عنصر عبر `validate_download_handoff` وفرض `auto_start = false` | رفض الدفعة بكود **`VTX-SEC-001`** وتصفير أسرار جميع العناصر |
| طلب تفريغ السجلات (`DiagnosticsDumpReq`) | `max_entries` مقيدة ضمن `1..=2,000`، والمخرجات المنظّفة من الأسرار محصورة بـ `≤ 900 KiB` | حصر العدد والحجم لحماية قيد `1 MiB` على Native Messaging |
| الاتصالات المتزامنة، المصافحة والـ RPC | `≤ 16` عميلاً متزامناً (`MAX_CONCURRENT_PIPE_CLIENTS = 16`) + مهلة `2.0s` لرسالة `HelloRequest` + `≤ 8` طلبات RPC متزامنة لكل اتصال (`MAX_INFLIGHT_RPCS_PER_CONN = 8`) | رفض/فصل فوري لحماية مقابض النظام (`TH-32`) أو رد `VTX-IPC-004` |
| معدل الرسائل (Rate Limit) | `≤ 100` رسالة/ثانية لكل عميل (`burst = 40`) + ميزانية إجمالية `400` رسالة/ثانية (`burst = 120`, `GlobalPipeFloodBudget`) — **تُفحص قبل التحقق من ترويسة الظرف** | رفض **`VTX-IPC-004`** وتصفير الأسرار وفصل المهاجم المتكرر بعد بلوغ عتبة المخالفات المتناقصة |
| صلاحية UTF-8 والقدرات | UTF-8 صارم + التحقق من تفاوض القدرة (`CORE_CAPABILITIES`) ومطابقة `protocol_version` | رفض **`VTX-IPC-003`** (`IpcFrameInvalid`) |

---

## 6. قواعد التطور والتوافق الخلفي (Protocol Evolution & Compatibility)

نتّبع قواعد **Google Protobuf Compatibility Rules** حرفياً:

1. **التوافق المضمون:** `Core` يدعم دائماً الإضافات من الإصدار الحالي والإصدارين السابقين (**`N`, `N-1`, `N-2`**)، والعكس صحيح عبر Capability Negotiation.
2. **مسموح دون رفع `protocol_version`:**
   - إضافة حقول `optional` جديدة بأرقام Tags غير مستخدمة.
   - إضافة أنواع رسائل جديدة في `oneof body` (الطرف الأقدم أو غير المتفاوض على القدرة يرفضها بأمان ويرد بـ `ApiError` بكود **`VTX-IPC-003` (`IpcFrameInvalid`)**).
3. **ممنوع منعاً باتاً داخل نفس `protocol_version`:**
   - إعادة استخدام رقم Tag قديم (يُعلَّم بـ `reserved`).
   - تغيير نوع حقل أو معناه الدلالي.
   - حذف حقل مستخدم من عملاء `N-1` أو `N-2`.
4. **اختبار التوافق الآلي (Golden Wire Tests):** نحتفظ في `crates/vortex-ipc/tests/golden/` بعينات ثنائية (`.bin` و`.json`) من كل إصدار سابق، ويثبت CI في كل PR أن الكود الجديد يفك تشفيرها بنجاح 100%.

---

## 7. ربط التتبع الموزّع (Trace Context Propagation)

- كل عملية تبدأ من الإضافة تولّد `trace_id` (UUIDv7) وتضعه في `Envelope.trace_id`.
- `vortex-bridge` ينشئ Span: `tracing::info_span!("bridge.forward", trace_id = %env.trace_id, msg_id = %env.message_id)`.
- `Vortex Core` يستخرج `env.trace_id` ويربطه بـ `DownloadActor` و`Worker` و`ApiError`.
- عند حدوث خطأ في أي نقطة، يُعاد `ApiError` حاملاً نفس `trace_id` ليظهر للمستخدم في الواجهة أو الإشعار — مما يمكّن من ربط سجلات العمليات الأربع (`extension` + `bridge` + `core` + `ui`) في ثوانٍ.
