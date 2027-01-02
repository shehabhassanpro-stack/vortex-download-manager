# 🔐🛡️ Vortex Download Manager — مواصفة الطبقات الأمنية المتعمقة ومنع أخطاء وسوء الاستخدام
**(Defense-in-Depth Cybersecurity Architecture & Proactive User-Misuse Prevention Spec)**

> **الإصدار:** `2.0 (Post-Wave-5 Hardened & Phase 2 Core P2-T03..P2-T15 ✅)` — **الحالة:** **مُنفّذة ومُحصّنة بالكامل عبر `Phase 1.6` + `Phase 1.7–1.8` + `Phase 1.9 Waves 0–5` ✅**
> **المرجعية الأمنية:** **Microsoft Security Development Lifecycle (SDL)** · **OWASP ASVS / Desktop Security** · **NIST Zero-Trust Architecture** · **Chromium Safe Browsing & Download Protection Architecture**.
> **نطاق التطبيق الكامل:** تغطي هذه الوثيقة كامل الـ `14` حزمة إنتاجية في المستودع (`vortex-error`, `vortex-observability`, `vortex-domain`, `vortex-application`, `vortex-engine`, `vortex-net`, `vortex-io`, `vortex-storage`, `vortex-ipc`, `vortex-platform`, **`vortex-proto-ftp`**, **`vortex-media`**, `apps/bridge`, `apps/desktop`) وإضافة المتصفح الثنائية (`chrome-mv3` & `firefox-mv3`).
> **المراجع المرتبطة:** [Threat-Model.md](./Threat-Model.md) (`TH-01` → `TH-33`) · [Host-Resilience-And-Contract-Integrity-Spec.md](./Host-Resilience-And-Contract-Integrity-Spec.md) · [Ultra-High-Throughput-Engine-Spec.md](./Ultra-High-Throughput-Engine-Spec.md) · [Steady-Line-Rate-And-Zero-Stall-Spec.md](./Steady-Line-Rate-And-Zero-Stall-Spec.md) · [Smart-Capture-And-Anti-Abuse-Spec.md](./Smart-Capture-And-Anti-Abuse-Spec.md) · [Vortex-Architecture-Design.md](./Vortex-Architecture-Design.md) (§12, §17, §23)

---

## الجزء الأول: معمارية الدفاع المتعمق ذات الطبقات الخمس (5-Layer Defense-in-Depth)

برامج إدارة التحميل هي من أكثر التطبيقات المكتبية تعرضاً للهجمات عالمياً لأنها تستقبل **روابط، ترويسات، أسماء ملفات، خوادم FTP/FTPS، مانيفستات وسائط، وتدفقات بايتات غير موثوقة 100% من الإنترنت المفتوح** وتكتبها مباشرةً على نظام ملفات المستخدم. نُحصّن معمارية Vortex بخمس حلقات دفاعية متتالية (إذا تجاوز هجوم طبقة، أوقفته الطبقة التي تليها حتمياً):

```mermaid
flowchart TB
    subgraph L5["Layer 5: UI & Dual-Browser MV3 Boundary Shield (apps/desktop + extension — TH-12, TH-33)"]
        Nav["WebView2 Exact-Origin/Port Lock (webview_policy.rs) + Split main/confirm Capabilities + Zero Inline Styles"]
        ExtSnd["MV3 Sender Auth (chrome-extension:// + moz-extension://) + Confused-Deputy SOP Guard (sender-guard.ts)"]
    end

    subgraph L4["Layer 4: Local IPC Anti-Hijack & Flood Shield (vortex-ipc + apps/bridge — TH-05, TH-32)"]
        PipeACL["Owner-SID Named Pipe DACL + PIPE_REJECT_REMOTE_CLIENTS + ValidatedSid + Zero TCP Ports"]
        PipeRL["Semaphore Cap (<=16 Clients) + 2s Hello Deadline + Pre-Validation Rate Limit (100/client, 400/global)"]
    end

    subgraph L1["Layer 1: Zero-Trust Network, FTP & DNS Shield (vortex-net + vortex-proto-ftp + vortex-media — TH-03, TH-04, TH-17, TH-26..TH-28)"]
        DNS["Socket-Level SSRF & Anti-DNS-Rebinding Guard (TransportPool + vortex-proto-ftp PASV 227 via is_forbidden_ssrf_ip)"]
        HTTP["64KiB/100 Header & Trailer Caps + HyperBodyStream Ceiling + 8KiB Decompress Cap + TLS 1.2/1.3 Platform Verifier"]
        Cred["Origin-Pinned Secret Vault (OriginPinnedCredentials + OriginAuthPolicy cross-origin stripping)"]
    end

    subgraph L2["Layer 2: Domain Content, Sidecar & NTFS Anti-TOCTOU Shield (vortex-domain + vortex-io + vortex-media — TH-01, TH-07, TH-19, TH-21, TH-23, TH-29, TH-30)"]
        Sniff["512B Magic-Byte + 56 High-Risk Extensions (extensions.rs / executable-policy.ts) + RTLO/Bidi Sanitizer + Ed25519 Toolchains"]
        NTFS["Handle-Anchored fs_guard (FILE_FLAG_OPEN_REPARSE_POINT + GetFinalPathNameByHandleW + rename_verified_no_overwrite)"]
        MotW["Pre-Rename Mark-of-the-Web (:Zone.Identifier) + IAttachmentExecute (Defender AV Scan) + Win32 Job Objects"]
    end

    subgraph L3["Layer 3: Persistence, Memory & Log Hygiene Shield (vortex-storage + vortex-observability + vortex-platform — TH-08, TH-09, TH-31)"]
        ACL["Current-User-Only NTFS Directory ACLs (%LOCALAPPDATA%\\Vortex) + DPAPI Secrets + 3-Format Clipboard Privacy Gate"]
        Zero["Active Staged-Probe TTL Zeroizer + Secret-Free .vortex.meta + Zeroizing AES-128 Keys + RedactedUrl JSONL"]
    end

    L5 --> L4 --> L1 --> L2 --> L3
```

---

### 1.1 الطبقة الأولى: درع الشبكة وFTP والـ DNS صفري الثقة (`vortex-net` & `vortex-proto-ftp` — `TH-26`, `TH-27`, `TH-28`)

#### أ) الحماية الشاملة على مستوى المقبس ضد `DNS Rebinding` و`SSRF` المباشر و`FTP-Bounce` (`TH-26` — `TransportPool` & `vortex-proto-ftp`)
- **الثغرة الدقيقة التي نغلقها:**
  في التصميم التقليدي، فحص `SSRF` عند التحويلات (`302 Redirect`) فقط يترك ثلاث ثغرات خطيرة:
  1. **الاستهداف المباشر (`Direct Local/Metadata SSRF`):** صفحة ويب خبيثة تمرر رابطاً مباشراً إلى `http://169.254.169.254/latest/meta-data` أو `http://192.168.1.1/backup.cfg` أو عنوان IPv6 انتقالي (`::ffff:127.0.0.1`, `64:ff9b::169.254.169.254`).
  2. **هجوم `DNS Rebinding (TOCTOU)` بين العمال:** خادم DNS خبيث يملك النطاق `evil.example` يردّ أثناء طلب `probe_and_stream` بعنوان IP عام شرعي (`93.184.216.34` بـ `TTL = 0`)، وبعد `500ms` عندما يفتح `Worker #2` طلب `open_range` يردّ بـ `127.0.0.1` أو `192.168.1.1`!
  3. **هجوم ارتداد `FTP PASV 227` (`FTP-Bounce`):** خادم FTP خبيث يرد على أمر `PASV` بعنوان داخلي (`127,0,0,1,...`) لتوجيه مقبس البيانات نحو خدمة داخلية.
- **الضابط الهندسي الصارم:**
  1. دمج المصنّف النقي الموحّد **`vortex_domain::is_forbidden_ssrf_ip`** (`crates/vortex-domain/src/sanitization/ssrf.rs`: كامل نطاقات RFC 6890 + Loopback + Link-Local/IMDS + Private RFC1918 + ULA `fc00::/7` + CGNAT `100.64.0.0/10` + IPv4-mapped `::ffff:0:0/96` + SIIT `::ffff:0:0:0/96` + NAT64 `64:ff9b::/96` & `64:ff9b:1::/48` + 6to4 `2002::/16` + Teredo `2001::/23`) **داخل `TransportPool` (`crates/vortex-net/src/connector/dial.rs`) قبل كل `TcpStream::connect` بدون استثناء** (مع فصل دلاء الـ Pool حسب `enforce_public_ip`)، وكذلك في **`crates/vortex-proto-ftp/src/ssrf/`** لقنوات التحكم وردود `PASV 227`!
  2. في بيئة الإنتاج، تكون عناوين الشبكة الداخلية محظورة افتراضياً (`allow_private_network: false` في `AppConfig`، مع إتاحة خيار متقدم صريح لمستخدمي الشبكات المنزلية `NAS` وتفعيله حصراً في اختبارات `tools/test-lab` المحلية).
  3. إذا بدأ التحميل على عنوان **عام (Public IP)** أثناء `probe`، يُحظر قطعياً على أي اتصال لاحق (`open_range` أو `Resume` أو `Redirect`) لنفس التحميل أن يتصل بعنوان **خاص أو محلي** حتى لو تغير سجل DNS (`VTX-SEC-001`)، ويُحظر `HTTP 305 Use Proxy` قطعياً!

#### ب) سقف الترويسات/الملاحق الصارم وحارس الفيضان الزائد للبايتات (`TH-27` — `Header/Trailer-Bomb & HyperBodyStream`)
- فرض سقف صارم لمجموع أحجام ترويسات HTTP (**`≤ 64 KiB`** عبر `.max_header_size(64 * 1024)` و`.max_headers(100)` في HTTP/1.1 و`max_header_list_size(64 * 1024)` في HTTP/2) مفصول تماماً عن مخزن قراءة جسم البيانات (`512 KiB` في `crates/vortex-net/src/connector/dial.rs`)، مع حصر فك ضغط أجسام الأخطاء (`gzip`/`deflate`) بحد أقصى `8 KiB` (`crates/vortex-net/src/error_classify.rs`)!
- تغليف كل تدفق قادم من الشبكة بمغلّف **`HyperBodyStream`** (`crates/vortex-net/src/streams.rs`): يفحص أيضاً **Chunked Trailers** ضد نفس السقف (`≤ 64 KiB` / `≤ 100` trailers)، وإذا طُلب مدى بطول $L$ بايت (`Range: bytes=a-(a+L-1)`) أو أعلن الخادم `Content-Length = S`، يقطع القارئ فوراً عند أي تجاوز (`VTX-NET-005`)، فلا يستطيع خادم خبيث إرسال تيار لا نهائي لملء القرص أو الكتابة فوق أجزاء مجاورة!

#### ج) ربط الأسرار بالأصل المسجّل (`TH-28` — `Origin-Pinned Secret Vault`)
- ربط كل سر مخزن في **Windows DPAPI** (`crates/vortex-application/src/origin_credentials.rs`, `crates/vortex-storage/src/secrets.rs`) بزوج **`(DownloadId, OriginKey)`** (`scheme://normalized_host:port` بدون نقاط DNS طرفية).
- عند أي `Resume` أو `open_range` أو `Redirect`، تتحقق سياسة `OriginAuthPolicy` (`crates/vortex-engine/src/worker/mod.rs`) برمجياً من تطابق الأصل قبل فك تشفير وحقن `Cookie` أو `Authorization`، وتجرّد تلقائياً `Cookie` و`Authorization` و`Referer` والترويسات المخصصة عند أي عبور أصل!

---

### 1.2 الطبقة الثانية: درع فحص المحتوى، الأدوات الجانبية، ونواة ملفات Windows NTFS (`vortex-domain`, `vortex-io`, `vortex-media` — `TH-19`, `TH-23`, `TH-29`, `TH-30`)

#### أ) الحماية النووية ضد سباق الروابط الرمزية ونقاط الوصل (`TH-29` — `Handle-Anchored fs_guard & Pre-Rename MotW`)
- **الثغرة الكلاسيكية الخطيرة في برامج التحميل:**
  التحقق النصي من المسار قبل فتح الملف عرضة لهجوم سباق التوقيت (**TOCTOU Symlink / NTFS Junction Attack**): عملية محلية منخفضة الصلاحية تزرع رابطاً رمزياً أو `NTFS Directory Junction` مكان `file.zip.vortex` أو مجلده الفرعي ليشير إلى ملف حساس داخل ملف تعريف المستخدم (`Startup` أو `.ssh\authorized_keys` أو `AppData`).
- **الضابط الهندسي على مستوى Win32 Kernel (`crates/vortex-io/src/fs_guard.rs`, `crates/vortex-media/src/fs_guard.rs`):**
  1. فتح ملفات `.vortex` و`.vortex.meta` عبر `open_verified_regular_file` مع **`FILE_FLAG_OPEN_REPARSE_POINT`** + `FILE_FLAG_OVERLAPPED` (المرتبط بـ `IocpDispatcher`) ورفض أي مقبض يحمل `FILE_ATTRIBUTE_REPARSE_POINT`.
  2. استدعاء **`GetFinalPathNameByHandleW`** على المقبض المفتوح فعلياً والتحقق من احتوائه الصارم داخل `anchor_dir`.
  3. كتابة **Mark-of-the-Web** (`:Zone.Identifier`) وتشغيل فحص `IAttachmentExecute` **قبل** التسمية الذرية (`pre-rename`), ثم تنفيذ `rename_verified_no_overwrite` (بدون `MOVEFILE_REPLACE_EXISTING` افتراضياً ما لم يطلب المستخدم الاستبدال صراحةً).
  4. التحقق من توقيع `Ed25519` (`VORTEX_TOOLCHAIN_ED25519_PUBKEY`) وبصمة `SHA-256` قبل تشغيل أي عملية جانبية (`yt-dlp.exe`/`ffmpeg.exe`) مقيدة داخل **Win32 `KILL_ON_JOB_CLOSE` Job Object** (`crates/vortex-platform/src/job_object.rs`) بدون أي Shell (`TH-19`).

#### ب) الدرع الأمني ضد امتدادات الاختراق الحديثة وسموم Unicode (`TH-23`, `TH-30` — `56`-Extension Registry & Bidi Shield)
نفرض في `crates/vortex-domain/src/security/extensions.rs` وبمرآة متطابقة 1:1 في `apps/desktop/ui/src/shared/security/executable-policy.ts`:
1. **تطهير محارف التزوير الاتجاهي والـ Zero-Width (`Anti-RTLO & Bidi Spoofing`):**
   - تجريد كافة محارف التحكم الاتجاهي والـ Zero-Width (`U+00AD`, `U+034F`, `U+061C`, `U+180E`, `U+200B..U+200F`, `U+202A..U+202E`, `U+2060..U+2069`, `U+FE00..U+FE0F`, `U+FEFF`, `U+E0000..U+E007F`)، وحذف لواحق NTFS ADS (`:stream`) والنقاط/المسافات الطرفية في `FilenameSanitizer` مع رفع تحذير أمني حرج.
2. **السجل الموحّد لـ `56` امتداداً تنفيذياً عالي الخطورة (`HIGH_RISK_EXECUTABLE_EXTENSIONS`):**
   - يشمل ملفات التشغيل والمثبتات (`.exe`, `.msi`, `.msix`, `.msixbundle`, `.msp`, `.msu`, `.appx`, `.appxbundle`, `.appinstaller`, `.com`, `.dll`, `.sys`, `.cab`, `.pif`, `.scr`, `.jar`)، والاختصارات وحاويات الصدفة والنقرة الواحدة (`.lnk` ببصمة `4C 00 00 00 01 14 02 00`, `.scf`, `.url`, `.website`, `.library-ms`, `.search-ms`, `.application`, `.appref-ms`, `.settingcontent-ms`, `.deskthemepack`, `.diagcab`, `.one`)، والسكربتات والماكرو (`.bat`, `.cmd`, `.chm` ببصمة `ITSF`, `.hta`, `.inf`, `.js`, `.jse`, `.msc`, `.ps1`, `.psd1`, `.psm1`, `.reg`, `.cpl`, `.sct`, `.vbe`, `.vbs`, `.wsc`, `.wsf`, `.wsh`, `.docm`, `.dotm`, `.pptm`, `.xlsm`, `.xll`)، وحاويات الأقراص القابلة للتركيب (`.iso`, `.img`, `.vhd`, `.vhdx`)، مع كشف سكربتات `.svg` والامتدادات المزدوجة الخادعة (`movie.mp4.exe`)، وفرض تأكيد صريح في الواجهة والخلفية (`confirm_high_risk: true` في `cmd_open_downloaded_file` — `TH-23`).

---

### 1.3 الطبقة الثالثة: تحصين التخزين المحلي، صلاحيات الملفات، وتصفير الذاكرة النشط (`vortex-storage`, `vortex-observability`, `vortex-platform` — `TH-09`, `TH-31`)

1. **صلاحيات مجلد البيانات الحصرية للمستخدم الحالي (`Restrictive Local State NTFS ACL`):**
   - عند تهيئة `%LOCALAPPDATA%\Vortex` (و`webview2` و`toolchains/`)، تطبّق `crates/vortex-platform/src/win32/acl.rs` قائمة تحكم وصول (`DACL`) تقصر القراءة والكتابة على **المستخدم الحالي (`Owner SID`) والنظام (`SYSTEM`) فقط**.
2. **نقاء ملفات `.vortex.meta` وذاكرة الوسائط والحافظة:**
   - تخلو `.vortex.meta` تماماً من الكوكيز والمعاملات السرية؛ وتُحفظ مفاتيح `HLS AES-128` بالذاكرة فقط داخل `Zeroizing<[u8; 16]>`؛ ويطبّق مراقب الحافظة (`P2-T15`) بوابة Win32 ثلاثية الصيغ (`ExcludeClipboardContentFromMonitorProcessing`, `ClipboardViewerIgnore`, `CanIncludeInClipboardHistory`) + `blake3::keyed_hash` بدون حفظ أو تسجيل النص الخام.
3. **الحاصد الدوري للدفعات المعلقة في الذاكرة (`Active Staged-Probe Zeroizing Reaper`):**
   - تشغيل مهمة تنظيف دورية كل `15 ثانية` تغلق تلقائياً أي إدخال منتهي الصلاحية (`> 120s`) من `staged_probes` وتُصفّر كوكيزه عبر `zeroize` فوراً.

---

### 1.4 الطبقة الرابعة: درع حماية قناة الاتصال المحلي من الإغراق (`vortex-ipc` & `apps/bridge` — `TH-32`)

تنفيذ الضوابط الكمية الصارمة في `crates/vortex-ipc/src/server/*` و`rate_limit.rs`:
1. **سقف الاتصالات المتزامنة (`MAX_CONCURRENT_PIPE_CLIENTS = 16`):** حماية مقابض نواة Windows من الاستنزاف.
2. **مهلة المصافحة الصارمة (`2.0s Handshake Deadline`) وسقف RPC متزامن (`8` لكل عميل):** فصل أي عميل لا يكمل `HelloRequest` صالحة خلال `2.0s`.
3. **محدد معدل مسبق قبل التحقق من الإطار (`100 msg/s, burst 40` لكل عميل + `400 msg/s, burst 120` إجمالياً عبر `GlobalPipeFloodBudget`):** يُردّ على التجاوز بـ `ApiError(VTX-IPC-004)` مع تصفير الأسرار، ويُفصل المهاجم المتكرر عند بلوغ عتبة المخالفات المتناقصة.

---

### 1.5 الطبقة الخامسة: عزل نافذة `WebView2` وتوثيق مرسل الإضافة (`apps/desktop` & `extension` — `TH-33`)

1. **قفل التصفح الصارم بالأصل والمنفذ (`apps/desktop/src-tauri/src/webview_policy.rs`):**
   - تفعيل `is_allowed_webview_navigation` على نافذتي `main` و`confirm` بحيث يسمح **حصراً** بـ `about:blank` و`http://tauri.localhost` و`tauri://localhost` (بلا منافذ مخصصة وبلا بيانات اعتماد، مع رفض `https://tauri.localhost*` و`ipc.localhost` وأي منفذ عشوائي؛ وخادم Vite `localhost:5173`/`127.0.0.1:5173` في `#[cfg(debug_assertions)]` فقط) + `on_new_window => NewWindowResponse::Deny`.
   - تعطيل `general_autofill` و`drag_drop_handler` و`zoom_hotkeys` و`browser_extensions` و`DevTools` في نسخ `Release`، مع صلاحيات Tauri مقسمة (`capabilities/{main,confirm}.json`) وفحص `authorize_window` في كل أمر.
2. **التحقق الصارم من هوية المرسل داخل إضافة Chromium وFirefox (`extension/src/lib/sender-guard.ts` & `background-router/*`):**
   - التحقق من `sender.id === runtimeId` وأصل صفحات الإضافة الداخلية على كلتا المنصتين (**`chrome-extension://<id>/`** على Brave/Chrome/Edge و**`moz-extension://<uuid>/`** على Firefox MV3) قبل قبول أي أمر إعدادات/تحميل مميز، مع فرض حارس **Confused-Deputy SOP** (`authorizeContentScriptMediaTarget`) على طلبات الكبسولة العائمة القادمة من Content Script بحيث لا تُمرَّر كوكيز لأي رابط خارج سياق التبويب الموثَّق!

---

## الجزء الثاني: منظومة منع أخطاء المستخدم الشائعة والإصلاح والتنبيه الاستباقي (`UX-M01` → `UX-M12`)

| المعرّف | الخطأ الشائع / حالة سوء الاستخدام الواقعية | السلوك الفعلي المُنفّذ في Vortex (Post-Wave-5 Live Ground Truth) |
|---|---|---|
| **`UX-M01`** | **لصق رابط صفحة مشاهدة بدلاً من رابط الملف المباشر** (مثل لصق `https://pixeldrain.com/u/8nHKszgt` أو `github.com/.../blob/...` أو صفحة عرض `MediaFire` / `Google Drive` في `[+ رابط جديد]`). | 1) **محوّل ذكي آمن (`UrlCanonicalizer`):** يحوّل `pixeldrain.com/u/<id>` إلى `https://pixeldrain.com/api/file/<id>?download` وروابط `github.com/.../blob/...` إلى `raw.githubusercontent.com/...`.<br>2) لصفحات العرض التفاعلية التي تعيد `text/html`: يكتشف `ContentSecurityInspector` فخ `HtmlTrap` قبل الكتابة، ويعرض تحذيراً واضحاً مع زر فتح الصفحة في المتصفح. |
| **`UX-M02`** | **محاولة حفظ ملف أكبر من `4 GB` على فلاشة بنظام `FAT32`**. | فحص نوع نظام الملفات مسبقاً عبر `GetVolumeInformationW` قبل بدء التحميل؛ إذا كان القرص **`FAT32`** وحجم الملف **`> 4,294,967,295` بايت (`4 GiB - 1`)**، يُمنع البدء فوراً بكود **`VTX-DISK-005`** مع إجراء `ChangeFolder`. |
| **`UX-M03`** | **حذف المستخدم للملف المؤقت `.vortex` يدوياً من المجلد بينما التحميل متوقف مؤقتاً ثم الضغط على `[استئناف]`**. | فحص إلزامي لوجود وسلامة ملف `.vortex` لحظة `Resume` وعند إقلاع التطبيق (`worker/retry.rs`, `link_refresh/`): إذا كان `.vortex` مفقوداً بينما `completed` غير فارغة، **يُمنع الاستكمال على ملف فارغ** ويُبلَّغ المستخدم بكود **`VTX-DISK-006`** (`UserActionRequired`: `RestartFromBeginning` / `ChangeFolder`). |
| **`UX-M04`** | **مسح امتداد الملف بالخطأ أثناء تعديل الاسم في نافذة التأكيد**. | في `ConfirmPathControls.tsx` (باستخدام `extractCompoundDisplayExtension` / `replaceDisplayExtension`): عند التركيز يُظلَّل جذر الاسم بدون الامتداد (شاملاً الامتدادات المركّبة `.tar.gz`/`.tar.zst`)، وإذا غيّر/حذف المستخدم الامتداد يظهر شريط استعادة فوري بنقرة واحدة. |
| **`UX-M05`** | **انقطاع جلسة Wi-Fi العامة (`Captive Portal`) أو رد `200 OK` / `HTML` مفاجئ أثناء التحميل**. | على طلبات `Range` الجزئية (`open_range` في `crates/vortex-net/src/client/mod.rs`)، **يُرفض أي رد `200 OK` فوراً دون لمس ملف `.vortex` إطلاقاً** (`VTX-RES-004` أو `VTX-RES-003` عند تغيّر الـ Validators)؛ وعند الاستكشاف الأولي (`probe`) يلتقط `ContentSecurityInspector` صفحات `text/html` / `<!DOCTYPE html>` كـ `HtmlTrap` قبل الكتابة على القرص. |
| **`UX-M06`** | **التباس حجر مضاد الفيروسات (`Windows Defender Quarantine`) مع خطأ صلاحيات المجلد**. | التمييز الدقيق لأكواد Win32 `ERROR_VIRUS_INFECTED (225)` و`ERROR_VIRUS_DELETED (226)` وتصنيفها كـ **`VTX-SEC-003`** (`OpenWindowsSecurity`, `CopyDiagnostics`) وتنفيذ فحص `MotW`/`IAttachmentExecute` قبل التسمية الذرية. |
| **`UX-M07`** | **خلل ساعة نظام Windows يسبب فشل `403` متكرر على الروابط الموقّعة (`S3` / `Cloudflare R2` / `CDN`)**. | مقارنة ترويسة `Date` من الخادم مع ساعة الجهاز عند حدوث `403` أو مطابقة XML `<Code>RequestTimeTooSkewed</Code>` (`error_classify.rs`) ← تشخيص مباشر **`VTX-AUTH-002`** (`SyncSystemClock`, `Retry`). |
| **`UX-M08`** | **النقر المزدوج أو تكرار إضافة نفس الرابط الجاري تحميله حالياً**. | إبراز تنبيه التكرار داخل `ConfirmPathControls.tsx` مع زر **[عرض التحميل الجاري]** (`onJumpToExisting`) وخيار الاستبدال الصريح. |
| **`UX-M09`** | **الحيرة من فرق الحجم المعروض بين المواقع (`1.12 GB` عشري) والنظام (`1.04 GiB` ثنائي)**. | عرض الوحدات بدقة غير مضللة (`shared/lib/format.ts`) مع إظهار القيمة الدقيقة في المفتش ونافذة التأكيد. |
| **`UX-M10`** | **تغيير شبكة الـ VPN أو انقطاع الراوتر المؤقت يستهلك كل محاولات إعادة المحاولة (`max_retries`)**. | تجميد عداد المحاولات قانونياً عبر آلة الحالات (`worker/retry.rs`) عند انقطاع الإنترنت الكلي (`Offline`) واستئناف تلقائي فور عودة الاتصال + إعادة ضبط العداد عند تحقيق تقدم فعلي بالبايتات. |
| **`UX-M11`** | **الخشية من حذف الملف المكتمل من القرص عند الضغط على `Delete` لتنظيف القائمة**. | **`Delete`** يحذف السجل من القائمة فقط (`deleteCompletedFile: false`) مع مكدس **`UndoToastStack`** (حتى `5` فتحات، يتوقف المؤقت عند التحويم أو التركيز)؛ بينما **`Shift+Delete`** (`useWorkspaceShortcuts.ts`) معزول بنافذة تأكيد حمراء صريحة **`PermanentDeleteDialog`** (`role="alertdialog"`, `WorkspaceDialogs.tsx`) تعرض اسم الملف أو عدد العناصر قبل تمرير `deleteCompletedFile: true`! |
| **`UX-M12`** | **قلق المستخدم عند إغلاق النافذة الرئيسية أثناء تحميل ملف ضخم**. | إغلاق `"main"` يُبقي المحرك نشطاً بأمان في الـ System Tray (مع تدمير `WebView2` لبقاء الذاكرة الخاملة `< 45 MB` ما لم يُفعّل `warm_instant_webview`)، ويُحدَّث تلميح أيقونة الـ Tray كل ثانية بعدد التحميلات النشطة والسرعة الإجمالية (`events.rs::format_tray_tooltip`) مع إشعار OS Toast عند الاكتمال باسم الملف النظيف *(إشعار التذكير الإضافي عند أول إغلاق مخطط ضمن صقل `Stage PR-2 / P2-T17`)*. |

---

## الجزء الثالث: الأكواد التشخيصية المضافة لسجل `vortex-error` (`Phase 1.6` — مطابقة 1:1 مع `crates/vortex-error/src/codes.rs`)

| الكود | الفئة | القابلية للاستعادة (`Recoverability`) | المعنى الدقيق | الإجراء المقترح (`SuggestedAction`) |
|---|---|---|---|---|
| **`VTX-RES-005`** | `Resource` | `SelfHealed` | الخادم يقيّد عدد الاتصالات المتزامنة — تم خفض التوازي تلقائياً وإكمال التحميل | لا يلزم إجراء (`[]` — إشعار تشخيصي هادئ فقط) |
| **`VTX-RES-006`** | `Resource` | `UserActionRequired` | الموقع يطلب تحققاً بشرياً (`CAPTCHA`) أو استُنفدت الحصة المجانية المؤقتة | `OpenReferrerInBrowser`, `Retry` |
| **`VTX-AUTH-002`** | `Auth` | `UserActionRequired` | انحراف كبير في ساعة نظام Windows أبطل صلاحية الرابط الموقّع (`Clock Skew`) | `SyncSystemClock`, `Retry` |
| **`VTX-DISK-005`** | `Disk` | `UserActionRequired` | حجم الملف (`> 4 GiB - 1`) يتجاوز الحد الأقصى لنظام ملفات القرص (`FAT32`) | `ChangeFolder` |
| **`VTX-DISK-006`** | `Disk` | `UserActionRequired` | الملف المؤقت `.vortex` حُذف أو نُقل خارجياً قبل الاستئناف | `RestartFromBeginning`, `ChangeFolder` |
| **`VTX-SEC-003`** | `Security` | `Permanent` | قام مضاد الفيروسات (`Windows Defender`) بحجر الملف أو حذفه لوجود تهديد محتمل | `OpenWindowsSecurity`, `CopyDiagnostics` |

---

## الجزء الرابع: مصفوفة الاختبارات الأمنية واختبارات منع سوء الاستخدام (`Security & Misuse Test Suite`)

جميع الاختبارات الآلية التالية مفعّلة وخضراء بنسبة **100%** في `cargo nextest` و`pnpm test`:
1. **اختبار `DNS Rebinding & Direct SSRF` و`FTP-Bounce` (`TH-26`):** إثبات رفض الاتصال بـ `127.0.0.1` و`169.254.169.254` و`192.168.1.1` و`::ffff:127.0.0.1` و`64:ff9b::169.254.169.254` سواء عبر رابط مباشر أو تبديل سجل DNS بين `probe` و`open_range` أو رد `PASV 227` في `vortex-proto-ftp`.
2. **اختبار `HyperBodyStream & Header/Trailer Cap` (`TH-27`):** خادم خبيث في `test-lab` (`/header-bomb`, `/over-deliver`) يرسل `> 64 KiB` ترويسات أو Chunked Trailers أو يضخ بايتات تتجاوز مدى `Range` المطلوب ← يُرفض ويُغلق الاتصال فوراً دون كتابة بايت زائد واحد!
3. **اختبار `Origin-Pinned Credentials` (`TH-28`):** إثبات استحالة استرجاع أو إرسال كوكيز/ترويسات مخزنة لـ `origin-a.example` عند طلب اتصال بـ `origin-b.example`.
4. **اختبار `NTFS Symlink / Junction TOCTOU` (`TH-29`):** زرع رابط رمزي / نقطة وصل `Junction` مكان ملف `.vortex` على Windows والتأكد أن `vortex-io` و`vortex-media` يرفضان الفتح/التسمية بكود `VTX-SEC-001` دون المساس بالملف الهدف!
5. **اختبار `RTLO & 56-Extension Weaponized Signatures` (`TH-23`, `TH-30`):** تمرير أسماء تحتوي `\u{202E}` وبصمات `.lnk` و`.chm` و`.svg` يحوي `<script>` وامتدادات مزدوجة والتأكد من تطهير الاسم وفرض تأكيد `ExecutableLaunchDialog` + `confirm_high_risk` الخادمي.
6. **اختبار `IPC Flood & Connection Cap` (`TH-32`):** فتح `> 16` اتصال أنبوب متزامن وإرسال `> 100` رسالة/ثانية والتحقق من رد `VTX-IPC-004` وحماية استقرار المحرك.
7. **اختبارات منع أخطاء الاستخدام (`UX-M01`..`UX-M11`):** تحويل `pixeldrain.com/u/<id>` تلقائياً، كشف صفحات العرض `text/html`، منع ملف `5 GiB` على `FAT32` مسبقاً، اكتشاف حذف `.vortex` قبل الاستئناف (`VTX-DISK-006`)، وحوار `Shift+Delete` (`PermanentDeleteDialog` في `telemetryIsolation.test.tsx`)!
