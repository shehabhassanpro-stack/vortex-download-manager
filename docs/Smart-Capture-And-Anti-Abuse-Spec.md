# 🛡️ Vortex Download Manager — مواصفة تأكيد الالتقاط الذكي والحماية الاستباقية من المواقع الإعلانية وسوء الاستخدام
**(Smart Capture Confirmation, Anti-Ad-Trap Shield & Proactive Reliability Spec)**

> **الإصدار:** `2.0 (Post-Wave-5 Hardened)` — **الحالة:** **مكتملة ومُنفّذة بالكامل في `Phase 1.5` ✅ ومُعزّزة بطبقات `TH-26` → `TH-33` و`UX-M01` → `UX-M12` ودرع الـ `56` امتداداً (`TH-23`) عبر `Phase 1.6` و`Waves 1–5` ✅**
> **المراجع المرتبطة:** [Vortex-Architecture-Design.md](./Vortex-Architecture-Design.md) (§8.2, §13.4, §15.4) · [Protocol-Spec.md](./Protocol-Spec.md) (§4) · [Threat-Model.md](./Threat-Model.md) · [Creative-UI-And-Brand-Overhaul-Spec.md](./Creative-UI-And-Brand-Overhaul-Spec.md) · [Cybersecurity-Layers-And-Misuse-Prevention-Spec.md](./Cybersecurity-Layers-And-Misuse-Prevention-Spec.md)

---

## 1. السياق التاريخي: التشخيص الجنائي لمسار الـ MVP الأولي (ما قبل `Phase 1.5` — تم إصلاحه بالكامل ✅)

عند تجربة النسخة الأولية (MVP قبل `Phase 1.5`) عملياً على متصفح **Brave**، كان النقر على أي رابط تحميل يبدأ التنزيل والكتابة على القرص فوراً بصمت دون سؤال المستخدم. كشف الفحص الجنائي آنذاك **سلسلة من 4 أسباب تقنية مترابطة** تم حلّها جذرياً ومُحكمة حالياً في الوحدات المفكّكة بعد `Wave 5`:

### 1.1 الأسباب التاريخية التي عُولجت بالكامل
1. **تثبيت `autoStart: true` سابقاً في إضافة المتصفح (عُولج في `extension/src/lib/live-handoff/filename-hook.ts` و`firefox-capture.ts`):**
   - كانت `handleDeterminingFilename` ترسل `autoStart: true` داخل `download.handoff`، متجاوزة إعداد `cfg.auto_start_handoff == false`. أصبحت الآن ترسل **`autoStart: false`** دائماً في المسار التلقائي، بينما يطبّق `crates/vortex-application/src/use_cases/handoff.rs` قاعدة أمان تمنع البدء التلقائي الصامت لأي ملف تنفيذي أو مشبوه.
2. **تجاهل رابط التجهيز `vortex://staged/<id>` سابقاً في الواجهة (عُولج في `apps/desktop/src-tauri/src/events.rs` و`apps/desktop/ui/src/features/capture/`):**
   - أصبح `events.rs` يفتح نافذة التأكيد المدمجة `confirm` (`580×520`, `?mode=confirm`) أو يفعّل `SmartConfirmModal` فوق النافذة الرئيسية فور استقبال `AppEvent::StagedDownloadsChanged` أو `vortex://staged/<id>`.
3. **سباق التوقيت عند الاستيقاظ من شريط المهام (`Tray Cold-Boot Event Race` — عُولج عبر `cmd_list_staged_downloads` و`PendingOpenUrlBuffer` في `apps/desktop/src-tauri/src/command_helpers.rs`):**
   - بدلاً من إطلاق حدث واحد يضيع قبل تهيئة شجرة React داخل `WebView2`، تعتمد الواجهة سحب طابور التأكيد (`cmd_list_staged_downloads` و`cmd_take_pending_open_urls`) فور الإقلاع.
4. **غياب أمر التخلص الفوري من الدفق المؤقت سابقاً (عُولج عبر `cmd_discard_staged_download` و`cmd_discard_all_staged_downloads` في `apps/desktop/src-tauri/src/commands/capture.rs`):**
   - أصبح الرفض (`Esc` / `تجاهل`) يغلق مقبس الشبكة فوراً ويحرر مخزن الـ `16 MiB` ويُصفّر الكوكيز بالذاكرة في `0ms`.

---

## 2. معمارية تأكيد الالتقاط الذكي بصفر إهدار للوقت (`Zero-Waste Smart Confirmation Flow`)

الهدف الهندسي: **منح المستخدم تحكماً كاملاً وواضحاً قبل كتابة بايت واحد على القرص، مع الحفاظ على سرعة بدء `0ms` فور ضغط `Enter`!**

```mermaid
sequenceDiagram
    participant U as User in Brave/Firefox
    participant Ext as Vortex MV3 Extension
    participant Core as Vortex Core (Rust)
    participant Win as Confirmation Dialog (Tauri)

    U->>Ext: Clicks download link (or ad redirect fires)
    Ext->>Core: download.handoff (autoStart: false)
    Core->>Core: probe_and_stream (1.4s budget) + Peek first 512B Magic Bytes
    Core->>Core: Check 4s Burst Guard & Inspect Masquerade/HTML Trap
    Core-->>Ext: DownloadHandoffAck (accepted: true) -> Cancel browser duplicate
    Core->>Core: Push entry into StagedConfirmationQueue (16 MiB RAM warm stream)
    Core->>Win: Spawn/Focus Compact Confirmation Modal (or Tray Popup 580x520)
    Win->>Core: Pull cmd_list_staged_downloads() (Zero Cold-Boot Race!)
    alt User presses Enter / [ابدأ التحميل]
        Win->>Core: cmd_add_download({ stagedId, url, saveDir, fileName, autoStart: true })
        Core->>Core: Promote warm 16 MiB stream to Worker #1 (0ms wasted latency!)
    else User presses Esc / [تجاهل]
        Win->>Core: cmd_discard_staged_download(stagedId)
        Core->>Core: Drop ByteStream socket + Zeroize cookies in 0ms!
    else User clicks [حظر هذا الموقع دائماً]
        Win->>Core: cmd_block_capture_host(stagedId, host)
        Core-->>Ext: Push settings.changed (ReversedLabelRadixTrie updated live!)
    end
```

### 2.1 المتطلبات التقنية المنفّذة والتحقق منها
1. **الإعداد الافتراضي الآمن (`Ask Before Download by Default`):**
   - ترسل الإضافة (`extension/src/lib/live-handoff/filename-hook.ts` و`firefox-capture.ts`) `autoStart: false` دائماً في المسار التلقائي.
   - يبقى `AppConfig::auto_start_handoff = false` كقيمة افتراضية في `crates/vortex-application/src/config.rs` (مع خيار صريح للمستخدمين المتقدمين لبدء التحميل تلقائياً للملفات غير التنفيذية السليمة).
   - **قاعدة أمان غير قابلة للتجاوز:** حتى عند تفعيل `auto_start_handoff = true`، **يُمنع منعاً باتاً البدء التلقائي الصامت لأي ملف ينتمي لسجل الـ `56` امتداداً عالي الخطورة (`crates/vortex-domain/src/security/extensions.rs`) أو عند اكتشاف امتداد مزدوج خادع أو `RTLO` أو `HtmlTrap` أو عدم تطابق البصمة السحرية (`Magic Bytes`)!**
2. **طابور التأكيد المقاوم لسباق التوقيت (`Pull-Based StagedQueue`):**
   - يحمل كل عنصر في `staged_probes` (`crates/vortex-application/src/use_cases/staging.rs`) نموذج القراءة `StagedDownloadDto` شاملاً `staged_id`, `display_url`, `suggested_file_name`, `category_id`, `suggested_save_dir`, `total_size`, `supports_range`, `free_disk_bytes`, `security: ContentSecurityAssessment`, `duplicate`, `source`, `burst_quarantined`, `created_at_ms`, `expires_at_ms`, و`server_checksum`.
   - أوامر `tauri-specta` الفعليّة (في `apps/desktop/src-tauri/src/commands/{capture,downloads}.rs` مع فرض `authorize_window` بصلاحية `WindowRole::MainOrConfirm`):
     - `cmd_list_staged_downloads() -> Vec<StagedDownloadDto>` (تستدعيها الواجهة فور إقلاعها وعند `vortex://staged-changed`).
     - `cmd_add_download(req: AddDownloadRequestDto) -> DownloadSummaryDto` (يُقرّ الدفعة الدافئة عبر `staged_id`؛ وتُقيَّد نافذة `confirm` بتأكيد `staged_id` نشط التُقط من المتصفح حصراً — `C4-006`).
     - `cmd_discard_staged_download(staged_id: String) -> bool` (تغلق مقبس الـ HTTP فوراً وتُصفّر `SecretCredentials` بـ `zeroize` وتحرر الـ RAM).
     - `cmd_discard_all_staged_downloads() -> u32` (زر **"رفض وإغلاق الكل"** عند التعرض لعاصفة إعلانات).
     - `cmd_block_capture_host(staged_id: String, host: String) -> AppConfig` (يضيف النطاق إلى `excluded_hosts` ويدفعه حياً للإضافة عبر `settings.changed` ويتخلص من الدفعة `staged_id`).
3. **وضع النافذة الذكي عند الخمول في الـ Tray (`Compact Confirmation Mode`):**
   - إذا كانت النافذة الرئيسية مفتوحة: تفتح نافذة التأكيد كـ `SmartConfirmModal` أنيق فوقها مع التركيز الفوري على زر البدء (ما لم يكن الملف خطراً).
   - إذا كانت النافذة الرئيسية مغلقة في الـ Tray: يفتح Vortex نافذة تأكيد مدمجة ومحصنة (**`580×520`** بمسار `?mode=confirm` في `apps/desktop/src-tauri/src/webview_policy.rs` وصلاحية مقيدة مستقلة في `apps/desktop/src-tauri/capabilities/confirm.json`) وبمجرد اتخاذ القرار تعود للخلفية بهدوء!

---

## 3. الدرع الاستباقي ضد المواقع الإعلانية، الخداع، والملفات الملغمة (`TH-20` → `TH-25`)

المستخدم العادي يزور يومياً مواقع تحميل أفلام، برامج، ألعاب، أو مواقع رفع ملفات مجانية مليئة بالنوافذ الإعلانية المنبثقة (Pop-unders / Fake Download Buttons). يتفوق Vortex على IDM وكل مديري التحميل التقليديين عبر **5 طبقات حماية ذكية تعمل في `0ms` قبل الحفظ**:

### 3.1 الفحص السحري لأول 512 بايت في الذاكرة (`Zero-Cost Magic-Byte & HTML-Trap Sniffer` — `TH-21`)
بما أن `probe_and_stream` يقرأ أول شريحة من الاستجابة في مخزن الذاكرة (`16 MiB` RAM ring buffer)، يقوم المحرك بمعاينة أول `512` بايت (`peek_header_bytes` **دون استهلاكها من الدفق!**) ومقارنتها مع الامتداد المعلن و`Content-Type`:

| الحالة المكتشفة | كيف نكتشفها برمجياً | ما يراه المستخدم في نافذة التأكيد |
|---|---|---|
| **1. فخ صفحة ويب متنكرة كملف (`Fake HTML Ad/Countdown Page`)** | الامتداد `.zip`/`.rar`/`.mp4`/`.apk`/`.pdf` لكن أول بايتات غير فارغة تبدأ بـ `<!DOCTYPE html` أو `<html` أو `<script` (أو `Content-Type: text/html`) | 🟠 **تحذير واضح:** *"تنبيه: الخادم أرسل صفحة ويب (HTML) وليس ملفاً حقيقياً! غالباً هذا إعلان أو صفحة انتظار خادعة."* (مع إبراز زر **[تجاهل]** كخيار مُوصى به). |
| **2. برمجية تنفيذية متنكرة كفيديو/مستند/أرشيف (`Masquerading Executable — Malware Trap`)** | الاسم ينتهي بـ `.mp4`/`.mkv`/`.pdf`/`.jpg`/`.zip` أو امتداد مزدوج خادع مثل `Movie.1080p.mp4.exe` أو محارف عكس الاتجاه `RTLO`، أو البصمة الثنائية تبدأ بـ **`4D 5A` (`MZ` — Windows PE/EXE/DLL/SCR)** أو **`4D 53 43 46` (`MSCF` — Cabinet)** أو **`D0 CF 11 E0` (`MSI`)** | 🔴 **درع خطر حرج:** *"خطر أمني: هذا الملف برنامج تنفيذي لنظام Windows متنكّر في هيئة ملف آخر!"* — **يُعطَّل زر `Enter` السريع تلقائياً** لمنع الموافقة بالخطأ، ويصبح زر **[✕ إلغاء وحظر المصدر]** هو الزر الأساسي! |
| **3. ملف تنفيذي صريح من موقع عابر للأصول (`Cross-Origin Ad Executable`)** | الامتداد تنفيذي (`.exe`/`.msi`/`.bat`/`.ps1`...) وكان نطاق صفحة المصدر (`referrer_host` مثل `watch-movie.example`) مختلفاً تماماً عن نطاق التحميل النهائي (`origin_host` مثل `ad-cdn-xyz.biz`) | 🟡 **شريط تنبيه المصدر:** يعرض بوضوح: `بدأت النقرة من: watch-movie.example ➔ التحميل الفعلي من: ad-cdn-xyz.biz` مع شارة **"برنامج قابل للتشغيل"**. |
| **4. ملف سليم متطابق البصمة (`Verified Signature Match`)** | البصمة السحرية تطابق الامتداد (`50 4B 03 04` لـ `ZIP`، `52 61 72 21` لـ `RAR`، `37 7A BC AF` لـ `7z`، `25 50 44 46` لـ `PDF`، `ftyp` لـ `MP4`، `1A 45 DF A3` لـ `MKV/WebM`) | 🟢 **شارة موثوقية هادئة:** `✓ نوع الملف الحقيقي مطابق (أرشيف ZIP / فيديو MP4)`. |

### 3.2 حارس عواصف الإعلانات والتحميلات المتتالية (`Ad-Burst Storm Quarantine` — `TH-20`)
- **المشكلة الواقعية:** في مواقع الإعلانات، ضغطة واحدة قد تفتح 4 تبويبات إعلانية ترسل 4 طلبات تحميل خلال ثانيتين، فيرتبك المستخدم من تعدد النوافذ أو يضغط `Enter` على النافذة الخاطئة!
- **الحل الهندسي:**
  1. **منع سرقة التركيز أثناء الكتابة (`Anti-Focus-Stealing / Clickjacking Delay`):** عندما تظهر نافذة تأكيد جديدة لم يكن المستخدم يتوقعها، لا يُقبَل ضغط `Enter` أو النقر على زر **[ابدأ التحميل]** خلال أول **`350ms`** من ظهور النافذة (`Input Grace Lock` مثل متصفحات Chrome/Firefox عند ظهور مربعات حوار الأمان!)، حتى لو ضغط المستخدم بالصدفة في نفس لحظة انبثاق الإعلان فلن يبدأ التحميل بالخطأ أبداً!
  2. **تجميع الدفعات المتلاحقة (`Stacked Queue Header`):** إذا وصل أكثر من طلب التقاط بينما نافذة التأكيد مفتوحة (أو وصلت طلبات متلاحقة ضمن نافذة **`4 ثوانٍ`** = `BURST_WINDOW_NS = 4_000_000_000` في `crates/vortex-application/src/use_cases/mod.rs`)، **لا نفتح نوافذ متراكبة مبعثرة!** بل تُجمع في شريط علوي أنيق داخل نفس نافذة التأكيد:
     `🔔 يوجد 3 طلبات تحميل معلّقة للمراجعة (1 من 3) — [رفض الكل ✕]`
  3. **حد أقصى للدفعات المعلقة في الذاكرة (`Max 8 Staged Streams`):** لمنع موقع خبيث من فتح 100 اتصال `staged_probes` لاستنزاف الذاكرة (`100 × 16 MiB` — DoS `TH-14`)، نضع سقفاً صارماً: **أقصى عدد للدفعات المعلقة في آنٍ واحد = `8` دفعات (`MAX_STAGED_PROBES = 8`)** مع مهلة بقاء `120s` (`STAGED_PROBE_TTL_MS = 120_000`) وحاصد دوري كل `15s` يصفّر الأسرار ويغلق المقابس المنتهية.

### 3.3 التحكم السريع في المواقع المزعجة (`One-Click Site Exclusion & Alt-Key Bypass`)
- داخل نافذة التأكيد، بجانب اسم نطاق الموقع (`referrer_host` أو `origin_host`)، توجد قائمة مصغّرة سريعة:
  - **[🚫 عدم التقاط أي تحميل من `<domain>` مجدداً]**: يستدعي `cmd_block_capture_host(staged_id, host)` الذي يحدّث `excluded_hosts` فوراً في `config.toml` ويرسل التحديث للإضافة لحظياً.
- تذكير لطيف أسفل النافذة للمستخدم الجديد: *"💡 نصيحة: اضغط باستمرار على مفتاح `Alt` أثناء النقر في المتصفح لتجاوز Vortex مؤقتاً."*

### 3.4 أمان فتح الملفات المكتملة في الواجهة والخلفية (`Safe Post-Download Open Policy` — `TH-23`)
- في جدول التحميلات الرئيسي (`VirtualizedDownloadsTable.tsx` + `DownloadGridRow.tsx`):
  - النقر المزدوج (أو `Enter` على صف غير مكتمل) يفتح **لوحة التقدم وتفاصيل الأجزاء (`LiveInspectorDrawer.tsx`)**.
  - للملفات المكتملة ذات الامتدادات التنفيذية عالية الخطورة (السجل الموحّد لـ **`56` امتداداً** في `crates/vortex-domain/src/security/extensions.rs` و`apps/desktop/ui/src/shared/security/executable-policy.ts` مع تطهير ADS والـ RTLO والنقاط الطرفية)، الإجراء الأساسي هو **[📂 عرض في المجلد]** (`SHOpenFolderAndSelectItems`)، بينما يتطلب تشغيلها المباشر من داخل Vortex تأكيداً صريحاً عبر **`ExecutableLaunchDialog.tsx`** يُمرِّر **`confirm_high_risk: true`** إلى `cmd_open_downloaded_file` (`apps/desktop/src-tauri/src/commands/system.rs` و`authz.rs::validate_open_downloaded_file_policy` — يرفض الخادم الفتح بـ `VTX-SEC-001` دون هذا التأكيد!)، مع المرور حصراً عبر `ShellExecuteW` لتفعيل فحص Windows SmartScreen عبر وسم `:Zone.Identifier` (`TH-07`).

---

## 4. إصلاحات الأداء والاعتمادية وتجربة الاستخدام المُنجَزة (`Phase 1.5` → `Wave 5` ✅)

تم إنجاز كافة التحسينات التالية والتحقق منها في الكود الحي:

1. **إصلاح الإيقاف/الاستئناف المباشر بالمعرّف (`togglePauseResumeById`):**
   - استبدال السلوك القديم المعتمد على `selectedId` بدالة مباشرة `togglePauseResumeById(id: string)` تعمل على الصف المستهدف بدقة 100% دون تبديل التحديد (`apps/desktop/ui/src/features/downloads/store.ts`).
2. **إزالة القيم التوضيحية الثابتة واستبدال اللوحات الأولية بـ `LiveInspectorDrawer.tsx` و`SmartConfirmModal.tsx`:**
   - إزالة النصوص والأرقام الوهمية الاحتياطية واستبدال اللوحات الأولية بـ **`LiveInspectorDrawer.tsx`** و**`SmartConfirmModal.tsx`** / **`ConfirmPathControls.tsx`** التي تقرأ المسار الافتراضي الحقيقي من `cmd_get_settings()` وتعرض حالة فارغة نظيفة عند عدم تحديد أي عنصر.
3. **منتقي مجلدات Windows الأصلي + فتح الملف/المجلد (`Native Win32 Shell Integration`):**
   - تنفيذ 3 قدرات أصلية خفيفة جداً في `crates/vortex-platform/src/win32/` (عبر `windows-sys` COM STA بدون أي مكتبات خارجية ثقيلة):
     - `cmd_pick_folder(initial_dir: Option<String>) -> Option<String>`: يفتح نافذة اختيار المجلدات الحديثة لنظام Windows 11 (`IFileOpenDialog` مع `FOS_PICKFOLDERS` و`FolderPickerGate` لمنع التداخل).
     - `cmd_reveal_in_folder(id: String) -> ()`: يفتح Windows Explorer مع تحديد الملف المحمّل مباشرةً (`SHOpenFolderAndSelectItems`).
     - `cmd_open_downloaded_file(id: String, confirm_high_risk: Option<bool>) -> ()`: يفتح الملف المكتمل بأمان عبر `ShellExecuteW("open", ...)` بعد التحقق من وجوده وتفويض `TH-23`.
4. **تحجيم ديناميكي كامل لجدول الـ Virtualization (`VirtualizedDownloadsTable.tsx`):**
   - استخدام حاوية مرنة (`flex: 1`) وارتفاع صف موحّد **`DOWNLOAD_ROW_HEIGHT_PX = 56`** مع WAI-ARIA `role="grid"` واختيار متعدد وحفاظ على `60 FPS`.
5. **فحص المساحة الفورية داخل نافذة التأكيد قبل البدء (`ConfirmPathControls.tsx`):**
   - استدعاء `cmd_free_disk_bytes` وعرض المساحة الحرة الفعلية على القرص المختار داخل نافذة التأكيد لحظياً قبل الضغط على **[ابدأ التحميل]**.

---

## 5. مصفوفة الاختبارات الإلزامية لهذه المواصفة (Verification Matrix)

لا تُعتمد هذه المواصفة كمكتملة إلا باجتياز الاختبارات الآلية التالية:
1. **اختبار البصمة السحرية (`Magic-Byte Sniffer Unit + Integration Tests`):**
   - كشف ملف `.zip` يبدأ بـ `<!DOCTYPE html>` كـ `HtmlTrap`.
   - كشف ملف `movie.mp4` يبدأ بـ `MZ` (`0x4D, 0x5A`) أو امتداد مزدوج `video.mp4.exe` كـ `ExecutableMasquerade`.
   - التأكد بنسبة **100%** أن معاينة أول `512` بايت **لا تستهلك أو تُسقط أي بايت** من الدفق الدافئ (`SHA-256` مطابق تماماً عند بدء التحميل!).
2. **اختبار عاصفة الإعلانات وسقف الذاكرة (`Burst & Staged Cap Test`):**
   - إرسال `12` طلب `handoff_from_browser` متتالية خلال ثانية واحدة والتحقق من تطبيق سقف الـ `8` دفعات وتفريغ المرفوض فوراً بلا تسريب ذاكرة أو مقابس مفتوحة.
3. **اختبار E2E على متصفح Brave الحقيقي (`Confirmation & Discard Flow`):**
   - النقر على رابط في Brave ← التأكد أن التحميل **يتوقف في طابور التأكيد الدافئ (`staged`) ولا يكتب على القرص** حتى يوافق المستخدم ← ضغط **[تجاهل]** يغلق الاتصال فوراً ويبقى مجلد التحميل فارغاً ← ضغط **[ابدأ التحميل]** يكمل بـ `0ms` إهدار ويطابق `SHA-256`!
