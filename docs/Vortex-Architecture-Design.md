# 🌀 Vortex Download Manager — وثيقة التصميم المعماري الشاملة

> **Software Architecture & Technical Design Document (SADD)**
> الإصدار: `0.9 (Post-Wave-5 Hardened Architecture + Phase 2 Core P2-T03..P2-T15 ✅)` — التاريخ: يناير 2027
> الحالة: **`Phase 0` → `Phase 1.8` + `Phase 1.9` (`Waves 0–5` Remediation) + `Phase 2 Core (P2-T03..P2-T15)` مكتملة ومحققة ✅ (`v0.1.1`) — المتبقي للإطلاق العام `v1.0`: `Stage PR-1..PR-4` (`P2-T16..P2-T23`)** — الترخيص الرسمي: **`GPL-3.0-or-later`**.
> النطاق: محرك التحميل فائق السرعة (Core Engine) + محرك وسائط YouTube/HLS/DASH + بروتوكول FTP/FTPS + تطبيق سطح المكتب (Desktop App) + إضافة المتصفح (Chromium & Firefox MV3) + معالجة الأخطاء والمراقبة ودورة الحياة + أدوات التوزيع والتحديث.
> **الوثائق الهندسية المكملة:**
> - [Tasks.md](./Tasks.md) — خطة التنفيذ التفصيلية المحدثة (`Phase 0` → `Phase 1.9` → `Phase 2..4`)
> - [Engineering-Standards.md](./Engineering-Standards.md) — دستور الكود ومعايير Rust / TypeScript / بوابة العقود / ميثاق `unsafe` الضيق / الأداء / Review
> - [Protocol-Spec.md](./Protocol-Spec.md) — مواصفة بروتوكول الاتصال الداخلي v1 (Contract-First + Probe-Before-Commit + Specta Channel C)
> - [Threat-Model.md](./Threat-Model.md) — نموذج التهديدات الأمني الكامل (`TH-01` → `TH-33`)
> - [Design-System.md](./Design-System.md) — نظام التصميم المريح للعين (OKLCH + Calm UI) وRTL وWCAG
> - [Smart-Capture-And-Anti-Abuse-Spec.md](./Smart-Capture-And-Anti-Abuse-Spec.md) & [Creative-UI-And-Brand-Overhaul-Spec.md](./Creative-UI-And-Brand-Overhaul-Spec.md) — مواصفاتي `Phase 1.5` المنفذتين ✅
> - [Host-Resilience-And-Contract-Integrity-Spec.md](./Host-Resilience-And-Contract-Integrity-Spec.md) & [Cybersecurity-Layers-And-Misuse-Prevention-Spec.md](./Cybersecurity-Layers-And-Misuse-Prevention-Spec.md) — مواصفاتي `Phase 1.6` المنفذتين ✅
> - [Ultra-High-Throughput-Engine-Spec.md](./Ultra-High-Throughput-Engine-Spec.md) — مواصفة `Phase 1.7` المنفذة والمحققة ✅ لمحرك السرعة القصوى (`Per-Worker IOCP` + `High-BDP HTTP/2` + `BBR/Gradient2 Auto-Scaling` + `Multi-IP Striping` + `End-Game`)
> - [Steady-Line-Rate-And-Zero-Stall-Spec.md](./Steady-Line-Rate-And-Zero-Stall-Spec.md) — مواصفة `Phase 1.8` (`v0.1.1`) المنفذة والمحققة ✅ لاستقرار السرعة القصوى ومنع التذبذب (`Non-Blocking Epoch Checkpointer` + `Double-Buffered Async Write Pipeline` + `12s/25s H2 Prefetch` + `BBRv3 PROBE_CRUISE` + `2.5s SlidingWindowSpeed`)
> - [adr/README.md](./adr/README.md) — سجل القرارات المعمارية الرسمية (`ADR-001` → `ADR-022`)

---

## 📑 الفهرس

1. [الملخص التنفيذي](#1-الملخص-التنفيذي)
2. [الرؤية والأهداف ومؤشرات النجاح](#2-الرؤية-والأهداف-ومؤشرات-النجاح)
3. [تحليل المنافسين: ماذا نتعلم من IDM وغيره؟](#3-تحليل-المنافسين)
4. [المبادئ الهندسية الحاكمة](#4-المبادئ-الهندسية-الحاكمة)
5. [المعمارية العامة (C4 Model)](#5-المعمارية-العامة-c4-model)
6. [المعمارية الطبقية الداخلية (Layered + Hexagonal)](#6-المعمارية-الطبقية-الداخلية)
7. [نموذج النطاق (Domain Model — DDD)](#7-نموذج-النطاق-domain-model)
8. [قلب المشروع: محرك التحميل، النماذج الرياضية، والخوارزميات](#8-قلب-المشروع-محرك-التحميل-النماذج-الرياضية-والخوارزميات)
9. [هياكل البيانات المستخدمة ولماذا](#9-هياكل-البيانات-المستخدمة-ولماذا)
10. [نموذج التزامن (Concurrency Model)](#10-نموذج-التزامن-concurrency-model)
11. [طبقة الشبكة والبروتوكولات](#11-طبقة-الشبكة-والبروتوكولات)
12. [طبقة القرص والتخزين (Disk I/O & Persistence)](#12-طبقة-القرص-والتخزين)
13. [إضافة المتصفح (Browser Extension)](#13-إضافة-المتصفح-browser-extension)
14. [الاتصال بين المكونات (IPC & Protocols)](#14-الاتصال-بين-المكونات-ipc)
15. [الواجهة وتجربة المستخدم (UI/UX)](#15-الواجهة-وتجربة-المستخدم-uiux)
16. [حزمة التقنيات (Tech Stack) ومبررات الاختيار](#16-حزمة-التقنيات-tech-stack)
17. [الأمان (Security) والخصوصية](#17-الأمان-والخصوصية)
18. [الأداء (Performance Budgets)](#18-الأداء-performance-budgets)
19. [استراتيجية الاختبار والجودة](#19-استراتيجية-الاختبار-والجودة)
20. [هيكل المستودع وأسلوب العمل الهندسي](#20-هيكل-المستودع-وأسلوب-العمل-الهندسي)
21. [البناء والتوزيع والتحديث (CI/CD & Release)](#21-البناء-والتوزيع-والتحديث)
22. [المراقبة والسجلات والتشخيص (Observability, Logging & Diagnostics)](#22-المراقبة-والسجلات-والتشخيص)
23. [هندسة معالجة الأخطاء والمرونة (Error Handling & Fault Tolerance)](#23-هندسة-معالجة-الأخطاء-والمرونة)
24. [دورة حياة التطبيق، الإعدادات، والتعافي الذاتي (Lifecycle, Config & Self-Healing)](#24-دورة-حياة-التطبيق-الإعدادات-والتعافي-الذاتي)
25. [نظام الإضافات (Plugin System)](#25-نظام-الإضافات-plugin-system)
26. [قائمة الميزات الكاملة: Vortex مقابل IDM](#26-قائمة-الميزات-الكاملة)
27. [خارطة الطريق (Roadmap)](#27-خارطة-الطريق-roadmap)
28. [المخاطر وخطط التخفيف](#28-المخاطر-وخطط-التخفيف)
29. [سجل القرارات المعمارية (ADRs)](#29-سجل-القرارات-المعمارية-adrs)
30. [الملاحق](#30-الملاحق)

---

## 1. الملخص التنفيذي

**Vortex** هو مدير تحميل مجاني بالكامل ومفتوح المصدر، هدفه أن يقدّم تجربة **IDM** نفسها (البساطة، الالتقاط التلقائي من المتصفح، التحميل متعدد الاتصالات، الاستكمال) مع **تفوّق واضح** في:

| المحور | IDM | Vortex (المستهدف) |
|---|---|---|
| السعر | مدفوع (ترخيص سنوي/دائم) | **مجاني 100% + مفتوح المصدر** |
| المحرك | C++ قديم، Windows فقط | **Rust حديث، آمن ذاكرياً، متعدد المنصات** |
| البروتوكولات | HTTP/1.1, FTP | **HTTP/1.1, HTTP/2, HTTP/3 (QUIC), FTP/FTPS, SFTP, HLS, DASH, Metalink, BitTorrent** |
| مرحلة "التجميع" (Assembling) | موجودة (بعد انتهاء التحميل يجمع الأجزاء) | **غير موجودة** — الكتابة مباشرة في مكانها النهائي |
| التحقق من سلامة الملف | محدود | **SHA-256 / BLAKE3 / MD5 تلقائي ويدوي** |
| الخصوصية | — | **صفر Telemetry افتراضياً** |
| الواجهة | تقليدية (Win32) | **حديثة (Fluent-inspired)، داكنة/فاتحة، عربي RTL كامل** |
| الإضافات | لا يوجد | **نظام Plugins آمن عبر WebAssembly** |

**القرارات الكبرى باختصار:**

- **المحرك (Core Engine):** مكتوب بـ **Rust** فوق **Tokio** (async runtime) — نفس الاتجاه الذي تتبناه Microsoft وGoogle وMeta وAWS للأنظمة الحساسة للأداء والأمان.
- **تطبيق سطح المكتب:** **Tauri 2** (غلاف Rust أصلي + واجهة Web عبر WebView2) مع **React + TypeScript**. أخف بكثير من Electron (≈ عُشر الحجم والذاكرة).
- **إضافة المتصفح:** **Manifest V3** بـ **TypeScript** وإطار **WXT**، تدعم Chrome وEdge وBrave وOpera وVivaldi وFirefox.
- **الربط بين الإضافة والبرنامج:** بروتوكول **Native Messaging** الرسمي من المتصفحات (آمن ولا يفتح منافذ شبكة).
- **المعمارية:** **Hexagonal (Ports & Adapters) + Layered + DDD + Actor Model + Event-Driven**.
- **التخزين:** **SQLite (WAL mode)** للحالة والسجل، مع ضمان **Crash-Safety** للاستكمال.

---

## 2. الرؤية والأهداف ومؤشرات النجاح

### 2.1 الرؤية (Vision)
> "أسرع وأبسط وأأمن مدير تحميل في العالم — مجاناً للأبد."

### 2.2 الأهداف (Goals)

| # | الهدف | الوصف |
|---|---|---|
| G1 | **السرعة القصوى** | استغلال كامل لعرض النطاق (حتى 10 Gbps) عبر تقسيم ديناميكي ذكي. |
| G2 | **البساطة المطلقة** | مستخدم جديد يحمّل أول ملف خلال أقل من 60 ثانية من التثبيت، بدون أي إعدادات. |
| G3 | **الموثوقية** | استكمال 100% من التحميلات القابلة للاستكمال حتى بعد انقطاع الكهرباء أو تعطل النظام. |
| G4 | **الخفة** | استهلاك ذاكرة < 45 MB نموذجياً في الخلفية (سقف < 60 MB)، وبدء تشغيل للـ Tray في < 300ms (< 450ms للنافذة الباردة). |
| G5 | **الأمان** | عدم وجود أي ثغرة ذاكرية (Memory Safety)، توقيع رقمي لكل الملفات، تحديثات موقّعة. |
| G6 | **التكامل الكامل مع المتصفحات** | التقاط التحميلات والفيديوهات تلقائياً من كل المتصفحات الرئيسية. |

### 2.3 خارج النطاق (Non-Goals) — مهم جداً
- ❌ **كسر حماية DRM** (مثل Widevine في Netflix/Shahid) — غير قانوني وغير أخلاقي، ولن يُدعم أبداً.
- ❌ تجاوز أنظمة الحماية من الروبوتات أو CAPTCHA.
- ❌ أن يكون Vortex "متصفحاً" أو "مشغل وسائط" كاملاً.
- ❌ دعم Windows 7/8 (المنصة المستهدفة: Windows 10 1809+ و Windows 11 ثم macOS وLinux لاحقاً).

### 2.4 مؤشرات النجاح (KPIs / SLOs)

| المؤشر | المستهدف |
|---|---|
| استغلال عرض النطاق على خادم يدعم Range | ≥ 95% من سرعة الخط (حتى 10 Gbps) |
| نسبة الجلسات الخالية من الأعطال (Crash-free sessions) | ≥ 99.9% |
| زمن بدء التطبيق في الخلفية (Cold start to Tray) | < 300ms |
| زمن بدء دفق البيانات الفعلي بعد النقرة (Effective Stream Start) | **0ms إهدار** (الـ Probe يبدأ الضخ في RAM بالتوازي مع فتح النافذة) |
| زمن ظهور نافذة الإضافة | **< 80ms (Warm)** / **< 450ms (Cold WebView2 spawn)** |
| الذاكرة في الخلفية (Idle, النافذة مغلقة وWebView2 مدمَّر) | < 45 MB نموذجياً (سقف صارم < 60 MB) |
| الذاكرة أثناء 10 تحميلات نشطة | < 150 MB |
| استهلاك المعالج أثناء تحميل 1 Gbps | < 5% على معالج حديث |
| سلاسة قائمة فيها 10,000 تحميل | 60 FPS ثابتة |
| حجم المُثبّت | < 15 MB |

---

## 3. تحليل المنافسين

| البرنامج | نقاط القوة (نأخذها) | نقاط الضعف (نتجنبها) |
|---|---|---|
| **IDM** | التقاط ممتاز من المتصفح، التقسيم الديناميكي، زر "تحميل هذا الفيديو"، بساطة شديدة، تحديث رابط التحميل المنتهي | مدفوع، Windows فقط، مرحلة تجميع بطيئة للملفات الضخمة، واجهة قديمة، لا HTTP/2/3 |
| **FDM (Free Download Manager)** | مجاني، دعم Torrent | ثقيل نسبياً، التقاط أضعف من IDM |
| **XDM (Xtreme Download Manager)** | مفتوح المصدر، التقاط فيديو | مبني على Java/.NET، أداء وذاكرة أضعف، تطوير متقطع |
| **aria2** | محرك قوي جداً، Metalink، Torrent | سطر أوامر فقط، صعب على المستخدم العادي |
| **Motrix** | واجهة جميلة | Electron ثقيل، يعتمد على aria2، لا التقاط فيديو قوي |
| **JDownloader** | دعم مواقع ضخم | Java ثقيل، واجهة معقدة، إعلانات |

**الخلاصة الاستراتيجية:** لا يوجد منتج يجمع (**بساطة IDM** + **قوة aria2** + **حداثة الواجهة** + **خفة Rust** + **مجانية كاملة**). هذه هي الفجوة التي يملؤها Vortex.

---

## 4. المبادئ الهندسية الحاكمة

هذه المبادئ "دستور" المشروع — أي قرار يخالفها يحتاج ADR موثّق يبرر الاستثناء.

### 4.1 مبادئ التصميم الأساسية

| المبدأ | التطبيق في Vortex |
|---|---|
| **SOLID** | كل مكوّن له مسؤولية واحدة (SRP)، المحرك مفتوح للإضافة عبر Traits مغلق للتعديل (OCP)، الاعتماد على التجريدات (DIP) عبر Ports. |
| **Separation of Concerns** | المحرك لا يعرف شيئاً عن الواجهة، والواجهة لا تعرف شيئاً عن HTTP. |
| **Dependency Rule (Clean Architecture)** | الاعتماديات تتجه للداخل فقط: Infrastructure → Application → Domain. الـ Domain لا يعتمد على أي مكتبة خارجية. |
| **KISS / YAGNI** | لا نبني شيئاً "ربما نحتاجه". كل ميزة مرتبطة بحالة استخدام حقيقية. |
| **Fail-Fast + Graceful Degradation** | الخطأ يُكتشف مبكراً، لكن التحميل لا يفشل كله بسبب اتصال واحد. |
| **Defense in Depth** | طبقات حماية متعددة: تحقق من المدخلات + صلاحيات دنيا + توقيع + Sandbox. |
| **Principle of Least Privilege** | البرنامج لا يطلب صلاحيات Administrator أبداً أثناء التشغيل. الإضافة تطلب أقل صلاحيات ممكنة. |
| **Idempotency** | تنفيذ أمر "إيقاف" أو "استئناف" مرتين لا يسبب ضرراً. |
| **Immutability by Default** | البيانات المشتركة بين الـ Threads غير قابلة للتعديل (Rust يفرض هذا عبر Ownership). |
| **Design by Contract** | كل واجهة (Port) لها شروط مسبقة/لاحقة موثقة ومختبرة. |
| **Backward Compatibility** | بروتوكول الاتصال مع الإضافة له إصدارات (Versioned) ولا يُكسر أبداً بين الإصدارات. |
| **Observability First** | كل عملية مهمة لها Log منظم و Metrics منذ اليوم الأول. |
| **Privacy by Design** | لا جمع بيانات إلا بموافقة صريحة (Opt-in). |

### 4.2 الأنماط المعمارية المعتمدة (Architectural Patterns)

1. **Hexagonal Architecture (Ports & Adapters)** — Alistair Cockburn: القلب (Domain + Application) معزول، والعالم الخارجي (HTTP، القرص، الواجهة، المتصفح) يتصل عبر "منافذ" (Traits) و"محولات" (Implementations). هذا يجعل اختبار المحرك ممكناً بدون شبكة حقيقية.
2. **Layered Architecture** — تقسيم صارم لطبقات (Presentation / Application / Domain / Infrastructure).
3. **Domain-Driven Design (DDD)** — لغة موحّدة (Ubiquitous Language)، Aggregates، Value Objects، Domain Events.
4. **Actor Model** — كل تحميل "ممثل" (Actor) مستقل يتواصل برسائل، بدون أقفال مشتركة (Lock-free by design) — النمط المستخدم في Erlang/WhatsApp وAkka.
5. **Event-Driven Architecture** — تغيّرات الحالة تُنشر كأحداث (Events) يستمع لها: الواجهة، قاعدة البيانات، الإشعارات، أيقونة الـ Tray.
6. **CQRS-lite** — فصل الأوامر (Commands: Add/Pause/Resume) عن الاستعلامات (Queries: List/Search) لتبسيط الكود وتحسين الأداء.
7. **State Machine** — دورة حياة التحميل مُنمذجة كآلة حالات صريحة (Explicit FSM) تمنع الحالات المستحيلة على مستوى الـ Type System.
8. **Supervision Trees** — مشرف يعيد تشغيل أي مكوّن فاشل (مستوحى من Erlang/OTP).
9. **Contract-First APIs** — تعريف الرسائل أولاً (Schema) ثم توليد الأنواع لـ Rust وTypeScript تلقائياً.

### 4.3 ممارسات كبرى الشركات التي سنتبناها

| الممارسة | المصدر | التطبيق |
|---|---|---|
| **Design Docs + ADRs** | Google, Uber | هذه الوثيقة + سجل قرارات في `docs/adr/`. |
| **Code Review إلزامي** | Google, Meta | لا دمج بدون مراجعة واحدة على الأقل + CI أخضر. |
| **Trunk-Based Development** | Google, Meta | فرع رئيسي واحد، فروع قصيرة العمر، Feature Flags. |
| **Monorepo** | Google, Meta, Microsoft | كل المكونات في مستودع واحد بإصدار موحّد. |
| **Test Pyramid** | Google Testing Blog | الكثير من Unit tests، أقل Integration، قليل E2E. |
| **SLOs & Error Budgets** | Google SRE | Crash-free ≥ 99.9% كمعيار للإصدار. |
| **Threat Modeling (STRIDE)** | Microsoft SDL | لكل ميزة تتعامل مع مدخلات خارجية. |
| **Secure Supply Chain (SLSA, SBOM)** | Google, OpenSSF | بناء قابل للتحقق، فحص الاعتماديات. |
| **Fuzzing** | Google OSS-Fuzz | لكل محلل (Parser): HTTP headers، m3u8، Content-Disposition. |
| **Conventional Commits + SemVer** | الصناعة | سجل تغييرات تلقائي وإصدارات واضحة. |

---

## 5. المعمارية العامة (C4 Model)

نستخدم **C4 Model** (Simon Brown) لعرض النظام على مستويات تكبير متتالية.

### 5.1 المستوى الأول — System Context

```mermaid
flowchart LR
    User(["User"])
    Browser["Web Browser (Chrome, Edge, Firefox...)"]
    Vortex["Vortex Download Manager"]
    Servers[("Internet Servers: HTTP/FTP/CDN/Media")]
    UpdateSrv[("Vortex Update Server (signed releases)")]
    OS["Operating System (Files, Notifications, Tray, Credentials)"]

    User -->|"uses"| Browser
    User -->|"manages downloads"| Vortex
    Browser -->|"hands off downloads via Extension"| Vortex
    Vortex -->|"downloads files"| Servers
    Vortex -->|"checks updates"| UpdateSrv
    Vortex -->|"writes files, notifies"| OS
```

### 5.2 المستوى الثاني — Containers (العمليات Processes)

قرار جوهري: **فصل المكونات في عمليات (Processes) مستقلة** لعزل الأعطال وتقليل الذاكرة.

```mermaid
flowchart TB
    subgraph BrowserProc["Browser Process"]
        Ext["Vortex Extension (MV3, TypeScript)"]
    end

    subgraph VortexSystem["Vortex on User Machine"]
        Bridge["vortex-bridge.exe (Native Messaging Host, 718 KB Rust binary)"]
        Core["vortex-desktop.exe - Core Engine + Tray (Rust, Tokio)"]
        UI["Main Window (Tauri WebView2 + React 19) - created on demand"]
        CLI["vortex-cli (Phase 3, optional)"]
        DB[("SQLite DB (WAL)")]
        Files[("Downloaded Files")]
    end

    Ext <-->|"Native Messaging (stdio, JSON)"| Bridge
    Bridge <-->|"Local IPC: Named Pipe (Protobuf frames)"| Core
    CLI <-->|"Local IPC: Named Pipe"| Core
    UI <-->|"Tauri IPC (typed commands + events)"| Core
    Core --> DB
    Core --> Files
```

| الحاوية (Container) | المسؤولية | التقنية |
|---|---|---|
| **vortex-desktop.exe (Core)** | المحرك، الجدولة، التخزين، أيقونة Tray، يعمل دائماً في الخلفية | Rust + Tokio + Tauri 2 runtime |
| **Main Window** | الواجهة الرسومية — **تُنشأ عند الطلب وتُدمَّر عند الإغلاق** لتوفير الذاكرة (WebView يستهلك 50-80MB) | React 19 + TypeScript داخل WebView2 |
| **vortex-bridge.exe** | وسيط Native Messaging — يشغّله المتصفح، ينقل الرسائل للـ Core، ويشغّل الـ Core إن لم يكن يعمل | Rust (`701.50 KiB` / `718 KB < 1 MB`) |
| **Extension** | التقاط التحميلات والفيديوهات من المتصفح (Chromium & Firefox MV3) | TypeScript + WXT (MV3) |
| **vortex-cli** *(Phase 3)* | التحكم من سطر الأوامر والسكربتات | Rust + `clap` *(Phase 3)* |
| **SQLite** | الحالة الدائمة: التحميلات، الأجزاء، الإعدادات، السجل | SQLite 3 (WAL) |

> [!NOTE] لماذا عملية Bridge منفصلة؟ لأن المتصفح يشغّل الـ Native Host كعملية فرعية خاصة به ويغلقها عند إغلاقه. لو كان الـ Core هو الـ Host مباشرة، سيموت التحميل بإغلاق المتصفح. الـ Bridge الصغير يحل هذه المشكلة بأناقة — وهو بالضبط ما يفعله IDM عبر `IDMan.exe` و`IEMonitor.exe`.

### 5.3 المستوى الثالث — Components (داخل الـ Core)

```mermaid
flowchart TB
    subgraph Presentation["Presentation / Adapters-In"]
        TauriAdp["Tauri Command Adapter"]
        IpcAdp["Named-Pipe IPC Server"]
        TrayAdp["Tray & Notifications"]
        ClipAdp["Clipboard Monitor"]
    end

    subgraph Application["Application Layer (Use Cases)"]
        Cmd["Command Handlers: Add, Pause, Resume, Remove, Refresh-Link"]
        Qry["Query Handlers: List, Search, Stats"]
        Sched["Queue Scheduler"]
        Bus["Event Bus"]
    end

    subgraph Domain["Domain Layer (Pure Rust, no I/O)"]
        DL["Download Aggregate + FSM"]
        Seg["Segmentation Policy"]
        Cat["Categorization Rules"]
        Evt["Domain Events"]
    end

    subgraph Engine["Engine (Runtime)"]
        DActor["Download Actors"]
        Workers["Connection Workers"]
        Limiter["Hierarchical Rate Limiter"]
        Writer["Disk Writer Actors"]
        Concurrency["Adaptive Concurrency Controller"]
    end

    subgraph Infra["Infrastructure / Adapters-Out"]
        Http["HTTP/1.1-2-3 Client"]
        Ftp["FTP/SFTP Client"]
        Media["HLS/DASH Engine"]
        Repo["SQLite Repositories"]
        FS["File System (Win32/POSIX)"]
        Keyring["OS Credential Store"]
        Platform["OS Integration (shutdown, sleep-prevent, AV scan)"]
    end

    Presentation --> Application
    Application --> Domain
    Application --> Engine
    Engine --> Domain
    Engine --> Infra
    Application --> Infra
```

---

## 6. المعمارية الطبقية الداخلية

### 6.1 الطبقات وقاعدة الاعتمادية

```mermaid
flowchart TB
    P["Presentation Layer - UI, Tray, IPC, CLI"] --> A
    A["Application Layer - Use Cases, Commands, Queries, Scheduler"] --> D
    I["Infrastructure Layer - HTTP, SQLite, FileSystem, OS APIs"] -.->|"implements Ports defined in"| A
    I -.->|"implements Ports defined in"| D
    D["Domain Layer - Entities, Value Objects, FSM, Policies (zero dependencies)"]
```

| الطبقة | ماذا تحتوي | ممنوع عليها |
|---|---|---|
| **Domain** | `Download`, `Segment`, `ByteRange`, `DownloadState`, سياسات التقسيم والتصنيف، الأحداث | أي I/O، أي مكتبة شبكة/قاعدة بيانات، أي `async` |
| **Application** | حالات الاستخدام (Use Cases)، تعريف الـ Ports (Traits)، الجدولة، التنسيق | معرفة تفاصيل HTTP أو SQLite |
| **Infrastructure** | تنفيذ الـ Ports: عميل HTTP، مستودعات SQLite، نظام الملفات، APIs النظام | احتواء منطق أعمال (Business Logic) |
| **Presentation** | محولات الإدخال: أوامر Tauri، خادم IPC، Tray، CLI | استدعاء Infrastructure مباشرة |

### 6.2 أمثلة على الـ Ports (العقود)

```rust
// Application layer defines WHAT it needs — Infrastructure decides HOW.
pub trait ByteSource: Send + Sync {
    async fn probe(&self, req: &ResourceRequest) -> Result<ResourceInfo, ProbeError>;
    async fn open_range(&self, req: &ResourceRequest, range: ByteRange)
        -> Result<Box<dyn ByteStream>, FetchError>;
}

pub trait DownloadRepository: Send + Sync {
    async fn save(&self, d: &Download) -> Result<(), RepoError>;
    async fn checkpoint(&self, id: DownloadId, map: &SegmentMap) -> Result<(), RepoError>;
    async fn find(&self, id: DownloadId) -> Result<Option<Download>, RepoError>;
}

pub trait FileSink: Send + Sync {
    async fn preallocate(&self, size: u64) -> Result<(), IoError>;
    async fn write_at(&self, offset: u64, data: Bytes) -> Result<(), IoError>;
    async fn flush_durable(&self) -> Result<(), IoError>;
}
```

> [!TIP] بفضل هذا التصميم: كل بروتوكول جديد (FTP، SFTP، Torrent، HLS) هو مجرد **Adapter جديد** ينفّذ `ByteSource` — بدون لمس سطر واحد في المحرك (Open/Closed Principle).

### 6.3 تقسيم الكود إلى Crates (وحدات Rust)

```
crates/
├── vortex-error         # Single-source 29-code VTX-* registry (define_error_codes!), validated private-field camelCase ApiError (<= 2,048 B L0-scrubbed technicalDetail), SafeJsUint, TraceId (UUIDv7).
├── vortex-observability # Structured tracing, < 2 MiB FlightRecorder, dynamic reload, zero-leak redaction engine, SizeRotatingFile & async sink_worker, cache-line-padded LocalMetrics.
├── vortex-domain        # Pure domain (#![forbid(unsafe_code)]): Download (312 B boxed), FSM, RangeSet, BBRv3, Queue/Schedule, ClipboardUrlClassifier, canonical TH-26 SSRF IP policy, HTTP(S)/FTP(S) URL sanitization, 56-ext TH-23 & Magic-Byte/RTLO/LNK security, Clock port.
├── vortex-application   # ISP hexagonal ports, boxed AppEvent (48 B), CQRS-lite use cases (use_cases/*), ProtocolRouterByteSource, LinkRefreshCoordinator, ClipboardMonitor, staged pull queue, burst quarantine, AppConfig.
├── vortex-engine        # Actors, modular worker/ & supervisor/ & scheduler/ subsystems, HierarchicalRateLimiter, SmartHostProfileCache, BBRv3/Gradient2 Auto-Scaler, End-Game Hedging, AbortOnDrop CheckpointCoordinator.
├── vortex-net           # HTTP/1.1 + High-BDP HTTP/2 (hyper, adaptive_window(false) on 16/64 MiB windows, rustls+ring), RFC 9530 Repr-Digest/Digest/Content-MD5 (digest.rs), Multi-IP Striping, TransportPool (TH-26 SSRF/anti-DNS-rebinding) & HyperBodyStream/BufferedProbeStream (TH-27).
├── vortex-proto-ftp     # Passive FTP & Explicit/Implicit FTPS ByteSource (#![forbid(unsafe_code)], RFC 959/2428/3659/4217 over tokio + tokio-rustls + rustls-platform-verifier, TH-26 control + PASV Anti-FTP-Bounce guard, zero extra crates).
├── vortex-media         # Completed (P2-T07 ✅ + P2-T08a/b ✅ + Wave 3/5 hardened, #![forbid(unsafe_code)]): On-demand Ed25519+SHA-256 MediaToolchainManager (toolchain/*), YouTube & Sites 3-stage hybrid pipeline (models/catalog/cookies/ytdlp/muxer/track_transfer/orchestrator: 9 MiB cap, dynamic 2x disk guard, RAII EphemeralCookieFile, sandboxed FFmpeg -c copy / libmp3lame / libopus muxer), and native HLS .m3u8 & multi-period DASH .mpd streaming engine (AES-128-CBC Zeroizing<[u8;16]>, VTX-SEC-002 DRM guard).
├── vortex-storage       # SQLite WAL repositories (repos/*), versioned v1->v2 migrations, origin-pinned Win32 DPAPI secrets (secrets.rs), atomic config.
├── vortex-io            # Sparse disk writer (sink.rs), dedicated Win32 IocpDispatcher (iocp.rs), 4KiB-aligned AlignedSlabPool (slab.rs), IntegrityVerifier (integrity.rs: #![forbid(unsafe_code)], 4MiB BLAKE3 rayon + SHA-256/SHA-1/MD5), anti-TOCTOU guard, FAT32.
├── vortex-ipc           # Local IPC (Protobuf v3, client/server feature split), Owner-SID Named Pipe + Unix 0600 UDS, non-generic JsonObj codecs (json_bridge/*), connection cap & 100 msg/s token-bucket limiter.
├── vortex-platform      # OS integration: modular win32/* (SID/DACLs, STA COM shell, unified 4-browser Native Host registry, power/metered network), hidden top-level WS_POPUP shutdown_window.rs/lifecycle.rs, clipboard/*, motw/*, diagnostics/*.
└── vortex-plugin-host   # (Phase 3) WASM plugin runtime (wasmtime), capability-based sandbox.
```

الأداة `cargo-deny` + قواعد مخصصة في CI (`tools/arch-check` — token-lexed, `0`-entry `GOD_FILE_ALLOWLIST`, `<= 650` Prod LOC hard cap) **تمنع** أي Crate من الاعتماد على طبقة أعلى منه (Architecture Fitness Functions).

### 6.4 شجرة الاعتماديات وترتيب البناء الصارم (Strict 5-Level Topological Crate DAG)

تُبنى الوحدات بترتيب طوبولوجي صارم من الأسفل للأعلى (صفر دورات أو اعتماديات أمامية):

```mermaid
flowchart BT
    L0["Level 0: vortex-error (zero internal deps)"]
    L1A["Level 1: vortex-observability"]
    L1B["Level 1: vortex-domain (pure Rust, zero I/O)"]
    L2["Level 2: vortex-application (Ports/Traits & Use Cases)"]
    L3E["Level 3: vortex-engine (Actors & Math)"]
    L3I["Level 3 Adapters: vortex-storage · vortex-io · vortex-net · vortex-platform · vortex-media · vortex-proto-ftp · vortex-plugin-host (Phase 3)"]
    L3P["Level 3 Transport: vortex-ipc (feature 'client' for thin binaries, 'server' for Core)"]
    L4B["Level 4 Thin Apps: vortex-bridge (718 KB < 1 MB) · vortex-cli (Phase 3)"]
    L4D["Level 4 Composition Root: apps/desktop/src-tauri (vortex-desktop.exe)"]

    L0 --> L1A & L1B & L3P
    L1A --> L2 & L3P
    L1B --> L2
    L2 --> L3E & L3I
    L3P --> L4B & L4D
    L3E & L3I --> L4D
```

> [!TIP] لاحظ أن `vortex-ipc` مقسّم بميزة (`client` مقابل `server`) بدون الاعتماد على `vortex-engine` أو `SQLite`، بحيث يعتمد `vortex-bridge.exe` و`vortex-cli` على الجزء الخفيف فقط فيظل حجم `vortex-bridge.exe` **أقل من 1 MB** ويُبنى في ثوانٍ!

---

## 7. نموذج النطاق (Domain Model)

### 7.1 اللغة الموحّدة (Ubiquitous Language)

| المصطلح | التعريف |
|---|---|
| **Download** | الكيان الرئيسي (Aggregate Root): طلب تحميل مورد واحد إلى ملف واحد. |
| **Resource** | المورد البعيد: URL + Headers + Cookies + Referrer + بيانات التحقق (ETag, Last-Modified). |
| **Segment** | جزء متصل من الملف `[start, end)` يحمّله اتصال واحد. |
| **SegmentMap** | خريطة كل الأجزاء وحالتها — أساس الاستكمال. |
| **Connection / Worker** | اتصال شبكي فعلي يحمّل Segment. |
| **Queue** | طابور تحميلات له حد أقصى للتحميلات المتزامنة وجدول زمني. |
| **Category** | تصنيف (فيديو، برامج، مضغوطات...) يحدد مجلد الحفظ. |
| **Probe** | الطلب الاستكشافي الأول لمعرفة الحجم ودعم الاستكمال. |
| **Handoff** | تسليم تحميل من المتصفح إلى Vortex. |
| **Link Refresh** | تحديث رابط منتهي الصلاحية مع الحفاظ على التقدم. |

### 7.2 مخطط الكيانات

```mermaid
classDiagram
    class Download {
        +DownloadId id
        +Resource resource
        +FilePath target
        +Option~u64~ total_size
        +DownloadState state
        +SegmentMap segments
        +Priority priority
        +CategoryId category
        +QueueId queue
        +Option~Checksum~ expected_hash
        +Timestamps times
        +apply(cmd) Result~Vec~DomainEvent~~
    }
    class Resource {
        +Url url
        +Option~Url~ referrer
        +Headers headers
        +CookieJarRef cookies
        +Validators validators
    }
    class Validators {
        +Option~String~ etag
        +Option~DateTime~ last_modified
        +Option~u64~ content_length
    }
    class SegmentMap {
        +RangeSet completed
        +Vec~ActiveSegment~ active
        +remaining() u64
        +split_largest() Option~ByteRange~
    }
    class ActiveSegment {
        +ByteRange range
        +u64 cursor
        +WorkerId worker
        +SpeedEstimator speed
    }
    class Queue {
        +QueueId id
        +String name
        +u8 max_parallel
        +Option~Schedule~ schedule
        +PostAction on_complete
    }
    class Category {
        +CategoryId id
        +String name
        +Set~String~ extensions
        +FilePath folder
    }
    Download *-- Resource
    Resource *-- Validators
    Download *-- SegmentMap
    SegmentMap *-- ActiveSegment
    Download --> Queue
    Download --> Category
```

### 7.3 آلة حالات التحميل (State Machine)

```mermaid
stateDiagram-v2
    [*] --> Pending: Add
    Pending --> Probing: Start
    Probing --> Queued: probe ok and queue full
    Probing --> Downloading: probe ok
    Probing --> Failed: fatal error
    Queued --> Downloading: slot available
    Downloading --> Paused: Pause
    Paused --> Probing: Resume (re-validate)
    Downloading --> Retrying: transient error
    Retrying --> Downloading: backoff elapsed
    Retrying --> Failed: retries exhausted
    Downloading --> NeedsAttention: link expired or resource changed
    NeedsAttention --> Probing: Link refreshed
    Downloading --> PostProcessing: all bytes received
    PostProcessing --> Verifying: mux or extract done
    Verifying --> Completed: hash ok
    Verifying --> Failed: hash mismatch
    Completed --> [*]
    Failed --> Probing: Retry manually
```

> [!IMPORTANT] الحالات مُنمذجة كـ `enum` في Rust مع بيانات خاصة بكل حالة (Type-State)، فيستحيل مثلاً الوصول لـ "سرعة التحميل" في حالة `Completed` — الـ Compiler يمنع ذلك. هذا يقضي على فئة كاملة من الأخطاء.

### 7.4 الأحداث (Domain Events)

`DownloadAdded`, `ProbeCompleted`, `SegmentStarted`, `SegmentSplit`, `ProgressTick`, `DownloadPaused`, `DownloadResumed`, `RetryScheduled`, `LinkExpired`, `LinkRefreshed`, `DownloadCompleted`, `DownloadFailed`, `VerificationPassed`, `VerificationFailed`.

كل حدث **غير قابل للتعديل** ويحمل `event_id` و`timestamp` و`download_id` — مما يسهل التتبع وإعادة بناء الحالة عند التشخيص.

---

## 8. قلب المشروع: محرك التحميل، النماذج الرياضية، والخوارزميات

هذا القسم هو "السر العلمي" الذي يجعل Vortex يتفوّق على IDM وaria2 سرعةً وذكاءً واستقراراً.

### 8.1 الأساس الفيزيائي والرياضي: لماذا التحميل متعدد الاتصالات أسرع؟

1. **تجاوز قيد حاصل ضرب النطاق في التأخير (Bandwidth-Delay Product — Little's Law):**
   لكي يشبع اتصال شبكي خطاً بسعة $B_{\text{link}}$ وزمن استجابة ذهاب وإياب $\text{RTT}$، يجب أن تكون البيانات الطائرة في الشبكة (In-Flight Bytes) أكبر من أو تساوي:
   $$\text{BDP} = B_{\text{link}} \times \text{RTT}$$
   على سبيل المثال، خط بسرعة $1\text{ Gbps}$ ($125\text{ MB/s}$) مع $\text{RTT} = 80\text{ ms}$ يتطلب $\text{BDP} = 10\text{ MiB}$ في الطيران مستمراً. اتصال TCP واحد يتعثر عند أول فقد حزمة (Packet Loss $p$) وفق معادلة Mathis الشهيرة لسقف سرعة TCP:
   $$V_{\text{TCP-single}} \le \frac{\text{MSS}}{\text{RTT}\cdot \sqrt{p}}$$
   عند فتح $N$ اتصالات متوازية، يتحقق الشرط الكلي بسهولة وتُضرب السعة الفعّالة:
   $$\sum_{i=1}^{N} W_{\text{cwnd}, i} \ge B_{\text{link}} \times \text{RTT}$$
2. **تخطي تحديد السرعة لكل اتصال (Per-Socket Policing):** كثير من الخوادم (ومنها YouTube وبعض الـ CDNs) تحدد سرعة كل طلب/اتصال منفرد، فتقسيم الملف عبر $N$ اتصالات يضاعف السرعة خطياً حتى الوصول لسعة خط المستخدم.
3. **العزل والمرونة:** تعثّر اتصال واحد لا يوقف تدفق البايتات في باقي الاتصالات.

### 8.2 الاستكشاف الذكي قبل الالتزام (Probe-Before-Commit & WAF Auto-Fallback)

بدلاً من إرسال `HEAD` (الذي ترفضه أو تسيء تنفيذه خوادم كثيرة) ثم `GET`، نرسل **طلب `GET` واحد** مع:

```http
GET /file.zip HTTP/1.1
Range: bytes=0-
Accept-Encoding: identity        ← إلزامي! الضغط يفسد حسابات الإزاحة (offsets)
User-Agent: <نفس المتصفح الأصلي>
Referer: <الصفحة الأصلية>
Cookie: <كوكيز المتصفح العادية + المقسّمة CHIPS>
```

| الاستجابة | المعنى | القرار |
|---|---|---|
| `206 Partial Content` + `Content-Range: bytes 0-N/Total` | الخادم يدعم الاستكمال والتقسيم | **وضع متعدد الاتصالات** + رد `accepted: true` للإضافة |
| `200 OK` + `Accept-Ranges: bytes` + `Content-Length` | يدعم غالباً | نتحقق بطلب Range محدود ثانٍ |
| `200 OK` بدون Range | لا يدعم | **اتصال واحد**، ونحذّر المستخدم أن الاستكمال غير مدعوم |
| بدون `Content-Length` (Chunked) | حجم مجهول | اتصال واحد، شريط تقدم غير محدد |
| **`403` / `410` / `503` WAF Challenge** على رابط طازج من المتصفح | قفل بصمة TLS (**JA3/JA4** مثل Cloudflare `cf_clearance`) أو **توكن أحادي الاستخدام** استهلكه طلب المتصفح الأول | **Auto-Fallback فوري للمتصفح!** يرد الـ Core بـ `fallback_to_browser: true` فتستدعي الإضافة `suggest()` (أو تمرّر `onHeadersReceived` في Firefox) ويكمل المتصفح التحميل على **نفس مقبس الـ TCP المفتوح أصلاً** بدون `pause()` وبدون فقدان الملف أو إزعاج المستخدم! |

**الأهم:** عند نجاح الاستكشاف، اتصال الـ Probe **لا يُغلق** — تُعايَن أول `512` بايت عبر `PrependByteStream` (بدون فقد بايت واحد) لكشف فخاخ الـ HTML والبرمجيات التنفيذية المتنكرة (`TH-21` / `TH-30`)، ويستمر الضخ من البايت `0` إلى مخزن RAM دائري (حتى `16 MiB`) ريثما يضغط المستخدم "ابدأ"، فيكون زمن البدء الفعلي **`0ms`**.

### 8.3 التقسيم الديناميكي الهجين، التدرج البطيء الموزون، والخفض غير القاتل للتوازي
**(Hybrid Lease-Based Segmentation + Paced Slow-Start + Non-Fatal Concurrency Step-Down)**

**الفخّان البرمجيان القاتلان في مديري التحميل التقليديين على HTTP/1.1:**
1. **خسارة Keep-Alive بالتنصيف المفتوح:** لو أرسل كل Worker طلباً مفتوحاً `Range: bytes=start-` ثم قلّصنا نهايته إلى `mid` عند التقسيم، فإن بروتوكول **HTTP/1.1 (RFC 9112)** لا يسمح بإيقاف استجابة جارية في منتصفها مع إبقاء الـ Socket حياً؛ الحل الوحيد هو إغلاق مقبس TCP وخسارة **Keep-Alive** وإعادة دفع تكلفة TCP + TLS Handshake!
2. **هجوم القطيع المفاجئ (`N-Socket Burst`) وموت التحميل بسبب رفض اتصال فرعي واحد:** على مواقع استضافة الملفات الشهيرة (مثل `Pixeldrain`، `MediaFire`، `GoFile`، `1Fichier`، وبوابات `Cloudflare`)، فتح `8` اتصالات باردة في نفس الميلي ثانية يمنع استئناف تذكرة `TLS 1.3` ويفعّل حظر التوازي (`HTTP 403` أو `429`) على الاتصال الرابع أو الخامس؛ ولو عومل فشل هذا الاتصال الإضافي كخطأ قاتل على مستوى التحميل فسيقتل الاتصال الأول السليم ويُفشل الملف بالكامل!

**حل Vortex المتفوق (انظر التفاصيل الكاملة في [Host-Resilience-And-Contract-Integrity-Spec.md](./Host-Resilience-And-Contract-Integrity-Spec.md) و[Ultra-High-Throughput-Engine-Spec.md](./Ultra-High-Throughput-Engine-Spec.md) و[Steady-Line-Rate-And-Zero-Stall-Spec.md](./Steady-Line-Rate-And-Zero-Stall-Spec.md)):**

1. **الإطلاق الذكي وتذخير تذاكر الجلسة (`Smart Staggered Launch` + `SmartHostProfileCache`):**
   - يشترك `probe_and_stream` وجميع العمال في مخزن جلسات `TLS 1.3` واحد مع تفاوض **`ALPN: ["h2", "http/1.1"]`** (`Phase 1.7`).
   - للمضيف الجديد غير المعروف: يبدأ `Worker #1` في `0ms` من الدفق الدافئ (مع حد علوي ذري `stop_at_offset` يمنع إهدار بايتات بعد نقطة التقسيم)، وبعد أول `16 KiB` ينطلق `Worker #2` كحارس استطلاع؛ وفور استلامه `206 Partial Content` تنطلق الدفعة المتوازية **`3..8` دفعة واحدة** (بدلاً من التسلسل البطيء). أما للمضيف السريع المثبت في `SmartHostProfileCache` (`proven_optimal_workers`) فينطلق التوازي الكامل فوراً في `t = 0ms`!
2. **الخفض السلس غير القاتل للتوازي واسترداد العقود (`Non-Fatal Concurrency Step-Down & Lease Reclamation`):**
   - **البديهية الذهبية:** طالما يوجد اتصال نشط واحد على الأقل يحقق تقدماً فعلياً في كتابة البايتات، لا يُلغى التحميل أبداً إذا واجه اتصال ثانوي (`worker_id > 1`) رد رفض صريحاً (`403` / `429` / `503`)! *(مع استبعاد الأخطاء العابرة `NetConnectionLost` في `Phase 1.7` حتى لا يتسمم الكاش بسبب تذبذب شبكة عابر).*
   - يسترد `SegmentMap::abort_and_reclaim_worker` المدى غير المكتوب $[\text{cursor}, \text{end})$ ذرياً، ويُقفل سقف التوازي عند العدد السليم مع حفظه في **`SmartHostProfileCache`** (LRU `512` نطاقاً، `TTL = 30 min` مع `Half-Open Probe` بعد `5 min`) وتسجيل حدث `SelfHealed (VTX-RES-005)`، فيكتمل التحميل بنسبة `100%` بلا انقطاع!
3. **في HTTP/1.1 — العقود الطويلة مُزاحة الطور (`Desynchronized 12s Bounded Chunk Leases` — `ADR-022`):**
   كل Worker إضافي يحجز "قطعة عمل" من أكبر فجوة متبقية، ويطلب عبر الشبكة **نافذة محددة الطول $C$** (`Range: bytes=a-(a+C-1)`) تتكيّف فوراً بعد أول `250–500ms` بحيث يستغرق كل طلب نحو $\tau_{\text{chunk}} = 12\text{ s}$ (مرفوعة من `3s` في `Phase 1.8` لخفض هبوطات التجديد بنسبة `75%` إلى `< 0.3%`!) مع معامل إزاحة طور حتمي $\phi(w) = 0.72 + 0.08\cdot((w-1)\bmod 8)$ على العقد الأول حتى لا يصطدم العمال بنهاية عقودهم في نفس الميلي ثانية:
   $$C = \text{clamp}\!\Big(\text{align}_{64\text{KiB}}\big(\hat{v}_{\text{worker}} \cdot \tau_{\text{chunk}} \cdot \phi(w)\big),\; 2\text{ MiB},\; 64\text{ MiB}\Big)$$
   - ينتهي الطلب نظيفاً عند حدود $C$ ← **يبقى اتصال HTTP/1.1 Keep-Alive حياً 100%** ويطلب الـ Chunk التالي فوراً بصفر مصافحات TLS إضافية!
   - **سرقة العمل (Work Stealing) تصبح مجانية تماماً:** الفجوات غير المحجوزة بعد $a+C$ متاحة فوراً لأي Worker سريع ينهي قطعته، وإذا تبقى جزء واحد كبير لدى Worker بطيء نقسّم الجزء غير المحجوز منه بالتنصيف!
4. **في HTTP/2 وHTTP/3 — العقود الطويلة (`25s`) مع الاستباق التنبؤي عند `85%` والإلغاء النظيف (`RST_STREAM`):**
   تصل مدة العقد على `HTTP/2` إلى **$\tau_{\text{h2}} = 25\text{ s}$** (`4–64 MiB`)، وعند عبور **`85%`** من العقد الحالي يفتح العامل تيار العقد التالي مسبقاً على **نفس اتصال H2 المُضاعَف** (`85% Lookahead Stream Prefetch`) لتحقيق فجوة تجديد **`0.0 ms`**، وعند تقليص أي ذيل نرسل إطار `RST_STREAM` (في HTTP/2) أو `STOP_SENDING` (في QUIC/HTTP/3) **دون إغلاق الاتصال الأساسي**!
5. **معادلة جدوى التقسيم (Split Worthiness Inequality):**
   لا نقسم جزءاً متبقياً بحجم $B_{\text{rem}}$ لدى اتصال سرعته $\hat{v}_{\text{slow}}$ لصالح عامل سرعته المتوقعة $\hat{v}_{\text{new}}$ إلا إذا كان الوفر الزمني أكبر من زمن التأسيس $T_{\text{overhead}}$ بهامش أمان:
   $$\frac{B_{\text{rem}}}{\hat{v}_{\text{slow}}} - \left(T_{\text{overhead}} + \frac{B_{\text{rem}}}{\hat{v}_{\text{slow}} + \hat{v}_{\text{new}}}\right) > \Delta t_{\min} \quad (\Delta t_{\min} = 0.5\text{ s},\; B_{\text{rem}} \ge 2\text{ MiB})$$
   حيث $T_{\text{overhead}} = 1.0\cdot\text{RTT}$ لاتصال Keep-Alive/H2 دافئ، و$2.5\cdot\text{RTT}$ لاتصال بارد (TCP + TLS 1.3 1-RTT).

```mermaid
flowchart LR
    subgraph T0["t0: Probe streams from 0"]
        A0["W1: 0 ............................ 100MB"]
    end
    subgraph T1["t1: Bounded Chunk Leases (Keep-Alive intact)"]
        A1["W1: 0-25"] --- B1["W2: 25-50 (8MB leases)"] --- C1["W3: 50-75 (8MB leases)"] --- D1["W4: 75-100"]
    end
    subgraph T2["t2: Fast W2 finishes & steals unleased tail of slowest"]
        A2["W1: done"] --- B2["W2: done"] --- C2["W3: 60-78"] --- E2["W2: 78-89 (stolen)"] --- D2["W4: 89-100"]
    end
    T0 --> T1 --> T2
```

### 8.4 وضع النهاية (End-Game Mode — Hedged Requests)

للقضاء نهائياً على مشكلة "التعليق عند 99%" (مستوحى من BitTorrent End-Game وورقة Google *"The Tail at Scale"*):
- يُفعَّل وضع النهاية عندما تتحقق المتباينة المركّبة:
  $$B_{\text{total\_rem}} \le \min(0.02 \cdot S,\; 16\text{ MiB}) \;\land\; \hat{v}_i < 0.30 \cdot \operatorname{median}_j(\hat{v}_j) \;\land\; \frac{B_{\text{rem}, i}}{\hat{v}_i} > 3 \cdot \text{RTT}_{\text{ewma}}$$
- نُطلق **طلباً مكرراً مُحاطاً (Hedged Request)** لنفس المدى المتبقي على أسرع اتصال متاح؛ أول Worker يسلّم البايتات يفوز، والآخر يُلغى فوراً عبر `CancellationToken` (مع تجاهل أي بايتات مكررة بفضل مطابقة الإزاحة الذرية).

### 8.5 التحكم التكيّفي في التوازي المضاد للـ Bufferbloat (BBR / Gradient2 + AIMD)

التحكم الساذج (زيادة الاتصالات طالما السرعة تزيد) يتسبب في ظاهرة **Bufferbloat**: امتلاء طوابير الراوتر وارتفاع الـ Ping من `20ms` إلى `400ms` مقابل زيادة 2% فقط في السرعة!
يستخدم Vortex خوارزمية هجينة مستوحاة من **Google BBR** و**Netflix Gradient2** توازن بين **السرعة الكلية $\hat{V}$** و**تدرّج تأخير الطابور (Queueing Delay Gradient $g$)**:

$$g_t = \frac{\text{RTT}_{\min}}{\text{RTT}_{\text{ewma}, t}} \in (0, 1], \qquad U(N) = \frac{\hat{V}(N)}{\big(1 / g_t\big)^{0.5}}$$

**كيف نقيس $\text{RTT}$ و$\text{RTT}_{\min}$ بدقة ميكروثانية بدون ضوضاء السيرفر؟**
قياس HTTP TTFB وحده يتلوث بوقت معالجة السيرفر الخلفي؛ لذا يسحب `vortex-net` القياس مباشرة من طبقة النقل عبر سمة `TransportMetrics`:
- **الاتصالات المباشرة على Windows 10/11:** استدعاء **`WSAIoctl(SIO_TCP_INFO)`** لقراءة `RttUs` و`MinRtt` مباشرة من نواة TCP بالميكروثانية (`TCP_INFO_v1` على Windows 10 2004+/11، مع رجوع تلقائي لـ `TCP_INFO_v0` + مرشّح `Windowed Min-Filter` بنافذة 60 ثانية على الإصدارات الأقدم؛ وعلى Linux/macOS لاحقاً عبر `getsockopt(TCP_INFO)`).
- **اتصالات HTTP/3 (QUIC):** مباشرة من `quinn::Connection::rtt()`.
- **الاتصالات خلف بروكسي محلي/خارجي:** لأن مقبس TCP يقيس المسافة للبروكسي فقط (`127.0.0.1`)، ننتقل تلقائياً لقياس زمن `HTTP/2 PING` أو زمن مصافحة الاستجابة عبر **Windowed Min-Filter** (أسلوب BBR لعزل قفزات معالجة الخادم).

يعمل المتحكم كل `1.5s` مستنداً إلى **مسح حي كل `500ms`** لـ `WSAIoctl(SIO_TCP_INFO)` عبر العمال ملسّى بـ **`RttEwma` ($\alpha = 0.25$)** وسرعة **`2.5s SlidingWindowSpeed`** (`ADR-022` — نمط **Google BBRv3 `PROBE_CRUISE`**):
1. **نقصان ضربي عند الإشباع القسري (AIMD Multiplicative Decrease):** عند ظهور `429` أو `503` أو ارتفاع مفاجئ في قطع الاتصالات:
   $$N_{t+1} = \max\!\big(1,\; \lfloor 0.5 \cdot N_t \rfloor\big)$$
2. **حماية ضد Bufferbloat:** إذا تدهور التدرّج $g_t < 0.72$ (مع عتبة ضوضاء جدولة `5 ms` للخطوط المحلية/الألياف) دون مكسب سرعة يبرره:
   $$N_{t+1} = \max(1,\; N_t - 1)$$
3. **استكشاف توسّعي مضبوط مع تراجع فوري عند الإشباع (`BBRv3 Saturation Rollback & SteadyCruise`):** بعد أي `ScaleUp` (`N_prev → N_new`)، يمنح المتحكم دورة تسخين واحدة (`1.5s`) ثم يقيّم النتيجة: إذا حقق التوسع مكسباً حقيقياً $\ge +5\%$ مع منفعة صحية يثبته ويسمح بمواصلة التوسع حتى `32`؛ أما إذا كان خط الإنترنت مُشبعاً فعلاً (`مكسب < +5%`) فيتراجع فوراً إلى `N_prev` (`ProbeSaturationRollback`) ويدخل **`SteadyCruise` لمدة `30 ثانية`** بلا مطاردة اتصالات (مع خروج مبكر فقط عند هبوط `> 18%` أو Bufferbloat أو `429`), بالإضافة إلى **عزل عناوين CDN Edge البطيئة (`< 25%` من الوسيط لمدة `≥ 4s`) لمدة `60s`**!

### 8.6 التقدير الرياضي للسرعة والـ ETA، إعادة المحاولة، وقاعدة `If-Range` الصارمة

1. **مقدّر السرعة الهجين (`2.5s SlidingWindowSpeed` للعرض المستقر + `Dual-Horizon EWMA` للـ ETA — `ADR-022`):**
   - **عرض السرعة الحية وإشارة BBR:** مصفوفة حلقية صفرية التخصيص **`SlidingWindowSpeed`** (`50` دلو × `50ms` = **`2.5 ثانية`**، تعقيد `O(1)`) تمنع ارتجاف الأرقام اللحظي وتعطي قراءة ناعمة وصادقة كـ IDM.
   - **حساب الوقت المتبقي (ETA) عبر `Dual-Horizon Time-Continuous EWMA`:**
   $$\alpha(\Delta t, \tau) = 1 - e^{-\Delta t / \tau}, \qquad \hat{v}_t = \alpha(\Delta t, \tau)\cdot \frac{\Delta B}{\Delta t} + \big(1 - \alpha(\Delta t, \tau)\big)\cdot \hat{v}_{t-1}$$
   - **أفق مستقر لحساب الوقت المتبقي (ETA):** $\tau_{\text{slow}} = 8.0\text{ s}$ لمنع تذبذب الوقت المتبقي:
     $$\text{ETA} = \frac{B_{\text{remaining}}}{\max(\hat{v}_{\text{slow}},\; 1\text{ B/s})}$$

2. **Exponential Backoff مع Decorrelated Full Jitter (معادلة AWS المرجعية):**
   $$d_k = \operatorname{Uniform}\!\Big(0,\; \min\big(d_{\max},\; d_{\text{base}} \cdot 2^{k}\big)\Big), \qquad d_{\text{base}} = 500\text{ ms},\; d_{\max} = 300\text{ s}$$
   مع أولوية مطلقة لترويسة `Retry-After` إن أرسلها الخادم، و**Circuit Breaker** لكل خادم (`Closed → Open → Half-Open`)، و**Watchdog** يقطع الاتصالات الخاملة بعد 30 ثانية.

3. **خوارزمية اختيار مُحقّق الاستكمال الصارمة وفق RFC 9110 §13.1.5 (تجنب فخ Weak ETag):**
   ينص المعيار RFC 9110 على أن ترويسة `If-Range` **تمنع منعاً باتاً استخدام Weak ETags** (التي تبدأ بـ `W/"..."`، وهي شائعة جداً في Nginx وCloudflare)؛ إرسال `If-Range: W/"..."` يجعل الخادم يتجاهل `Range` ويعيد الملف كاملاً بـ `200 OK`! لذا نتبع الترتيب الرياضي الصارم:
   - **الحالة أ (Strong ETag):** إذا وُجد `ETag` **لا يبدأ** بـ `W/` ← نرسل `If-Range: "<etag>"`.
   - **الحالة ب (Strong Last-Modified):** إذا كان الـ ETag ضعيفاً أو غائباً، ووُجدت `Last-Modified` تحقق شرط القوة $\text{Date} - \text{Last-Modified} \ge 1\text{ s}$ (RFC 9110 §8.8.2.2) ← نرسل `If-Range: <Last-Modified>`.
   - **الحالة ج (Weak Validators Only):** لا نرسل `If-Range`، بل نرسل `Range` مباشرةً ونتحقق برمجياً فور وصول ترويسات `206` من تطابق الحجم الكلي في `Content-Range` وتطابق الـ Weak ETag / `Last-Modified` قبل كتابة بايت واحد؛ وإذا اختلفا نوقف الكتابة فوراً وننتقل إلى `NeedsAttention (VTX-RES-003)`.

### 8.7 تحديث الرابط المنتهي (`Link Refresh` — `P2-T14` ✅) — ميزة IDM الشهيرة، لكن أذكى

روابط كثيرة (Google Drive، Mega، CDNs الموقّعة) تنتهي صلاحيتها. عند استقبال `403/410` بعد تحميل جزء من الملف:
1. تنتقل الحالة إلى `NeedsAttention` (`VTX-RES-002`) ويظهر زر **"[Refresh Link]"** (`VirtualizedDownloadsTable` + `VtxErrorCard` + `LinkRefreshPanel.tsx` ثنائي اللغة مع خيار لصق الرابط يدوياً).
2. يستدعي Core دالة `begin_link_refresh` (`crates/vortex-application/src/{link_refresh,link_refresh_session}.rs`): يسجّل جلسة بـ TTL `10` دقائق (`LinkRefreshCoordinator`)، يدفع `linkRefresh.begin` عبر خادم IPC (`crates/vortex-ipc/src/{server,link_refresh_rpc,json_bridge_link_refresh}.rs`) لجميع إضافات المتصفح المتصلة، ويفتح صفحة المصدر (`Referrer`) المحقَّقة بصرامة وفق `TH-03` (`http(s)://` فقط) في المتصفح.
3. عند وصول مرشح جديد (`linkRefresh.candidate` ضمن ميزانية `1.5s` داخل حارس `SafeSuggestGuard` `2.0s` أو لصق يدوي عبر `cmd_apply_manual_link_refresh`)، يتحقق Core من وجود `.vortex` (`VTX-DISK-006`)، دعم `206 Partial Content` (`VTX-RES-004`)، تطابق `total_size`، ثم ينفّذ **فحص تطابق بايت-ببايت ثابت الزمن لأول `64 KiB`** (`link_refresh_prefix_window`: `[0, min(64 KiB, contiguous_end))` أو `[s, s + min(64 KiB, e - s))` عند إزاحة غير صفرية) مقابل `.vortex` عبر `FileSink::read_at`! أي اختلاف ولو لبايت واحد يرفض المرشح بـ `VTX-RES-003` (مع `fallback_to_browser: true` في IPC) دون المساس بـ `.vortex` أو SQLite.
4. عند التطابق التام: يُدوّر Core الأسرار المرتبطة بالأصل (`TH-28` بحذف أسرار الأصل القديم وتثبيت الجديدة على الأصل الجديد فقط)، يطبّق `Download::apply_link_refresh` مع إبقاء `SegmentMap::completed` سليماً 100% وتحديث `ResumeValidators` وإصدار `DomainEvent::LinkRefreshed`، ويستأنف التحميل تلقائياً من آخر بايت محفوظ!

### 8.8 محرك تحميل الفيديوهات ويوتيوب المتكامل (First-Class YouTube & Streaming Media Engine)

> **هدف صريح في الإصدار العام `v1.0`:** يجب أن يعمل Vortex في تحميل الفيديوهات من **YouTube** ومنصات الفيديو العامة (Vimeo، Dailymotion، X/Twitter، Twitch Clips، Facebook، TikTok... إلخ) **بسهولة IDM وبكفاءة وسرعة وجودة أعلى منه بمراحل**، مع التزام قانوني قاطع بعدم كسر أي حماية DRM.

**لماذا يتفوق Vortex على IDM في يوتيوب؟**
IDM غالباً يعرض جودة `360p` المدمجة فقط أو يفشل عند تحديث يوتيوب لتوقيعاته أو يعجز عن دمج تدفقات `4K/8K AV1/VP9` المنفصلة والترجمات والفصول. Vortex يحل ذلك بمعمارية ثنائية المحرك (Dual-Engine Media Pipeline):

```mermaid
flowchart LR
    YT["YouTube / Video Page in Brave"] -->|"Closed Shadow DOM Floating Pill"| Ext["Vortex Extension"]
    Ext -->|"URL + Cookies (incl. CHIPS) + UA"| Core["Vortex Media Orchestrator"]
    Core -->|"1. Resolve JSON metadata & signed stream URLs"| YtDlp["Managed yt-dlp Engine (verified sidecar)"]
    YtDlp -->|"Video URL + Audio URL + Subs + Chapters"| Turbo["2. Vortex Native Rust Range-Chunk Engine"]
    Turbo -->|"Parallel 8-10 MiB Range chunks (bypasses throttle!)"| Mux["3. FFmpeg Sidecar (-c copy, zero re-encode)"]
    Mux --> Out["Final MP4 / MKV / MP3 with Chapters, Subs & Thumbnail"]
```

1. **تجربة مستخدم ساحرة (مثل IDM وأجمل):**
   - يظهر زر عائم أنيق وشبه شفاف (**"⬇ تحميل بـ Vortex"**) أعلى زاوية مشغّل الفيديو داخل **Closed Shadow DOM** (معزول 100%، يختفي تلقائياً عند ملء الشاشة أو سكون الماوس حتى لا يشتت المشاهدة أبداً).
   - بالضغط عليه تظهر قائمة فورية بالجودات الحقيقية المتاحة مع الحجم الدقيق ونوع الترميز:
     `4K 2160p60` · `2K 1440p60` · `1080p60 Full HD` · `720p` · `480p` · **`صوت فقط (MP3 / M4A / Opus بأعلى نقاء)`**.
   - دعم اختيار **الترجمة (Subtitles/CC)** بالعربية أو الإنجليزية (مدمجة داخل الملف أو `.srt`)، وحفظ **فصول الفيديو (Chapters)** وصورة الغلاف (Thumbnail)، ودعم **قوائم التشغيل (Playlists)** باختيار الفيديوهات المطلوبة بنقرة واحدة!
2. **سرعة خارقة على يوتيوب (تجاوز خنق السرعة القانوني لطلبات HTTP — منفّذ في `P2-T08a` ✅):**
   - يوتيوب يخنق طلبات `GET` المفتوحة العادية إلى ~50–70 KB/s في أحيان كثيرة، لكنه يرسل كامل سرعة الخط لطلبات **Range المحدودة بحجم `9 MiB`** (`YOUTUBE_RANGE_LEASE_CAP_BYTES` عبر `max_chunk_lease_bytes` الممرّر من `Resource`/`ResourceRequest` إلى `HttpByteSource::probe_and_stream` و`BufferedProbeStream` و`vortex-engine/src/worker/range_loop.rs` مع إبقاء `None` بلا أي تغيير).
   - بعد استخراج الروابط المباشرة عبر `YtDlpResolver` (`ytdlp.rs` / `catalog.rs`) وملف الكوكيز المؤقت الممسوح صفرياً (`EphemeralCookieFile` في `cookies.rs` بحماية `TH-28`/`TH-29`/`TH-31`) والتحقق المسبق من مساحة القرص **`2 * (S_video + S_audio) + 256 MiB`** عبر `VolumeSpaceLedger` (`VTX-DISK-001`)، يتولى **`MediaDownloadOrchestrator`** (`orchestrator.rs` + `track_transfer.rs`) تحميل الفيديو والصوت والترجمات بالتوازي الكامل ثم دمجها ذرياً عبر **`FfmpegMuxer`** (`muxer.rs`)!
3. **التنزيل عند الطلب ونظافة الترخيص والحجم (`MediaToolchainManager` — منفّذ في `P2-T07` ✅):**
   - حفاظاً على ميزانية حجم المُثبّت الأساسي (**`< 15 MB`**)، لا يُدمج `yt-dlp` ولا `FFmpeg` داخل المُثبّت؛ بل يُنزَّلان **عند الطلب فقط (On-Demand)** عند أول تحميل فيديو (أو بخيار اختياري في معالج الترحيب) إلى `%LOCALAPPDATA%\Vortex\toolchains\` عبر `manifest.rs` و`toolchain.rs`.
   - **توثيق مزدوج للأمان:** يتم التحقق من توقيع **Ed25519** لقائمة الأدوات (`manifest_epoch` رتيب ضد الرجوع للخلف) وبصمة **SHA-256** لكل ملف قبل فكه وإعادة فحصه إلزامياً قبل كل تشغيل (`verify_installed`).
   - **نقاء ترخيص `GPL-3.0-or-later` وحجم مصغّر:** نبني نسخة **FFmpeg مصغّرة خاصة بـ Vortex** (`tools/ffmpeg-min-build/`، بحجم ~12–15 MB فقط) تقتصر على الـ Muxers/Demuxers ومشفرات الصوت الحرة (`libmp3lame`, `aac`, `libopus`) مع `--enable-gpl --enable-version3` و**حظر تام لـ `--enable-nonfree`** (لا `libfdk-aac` ولا مكتبات مغلقة)، مع نشر سكربت البناء والمصدر التزاماً ببنود GPLv3.
4. **HLS (`.m3u8`) وDASH (`.mpd`) العام (منفّذ أصلياً في `P2-T08b` ✅):** محللات Rust أصلية آمنة بالكامل (`#![forbid(unsafe_code)]`) في `hls.rs` و`hls_crypto.rs` و`dash.rs` و`dash_xml.rs` و`dash_segments.rs` (بإعادة استخدام `quick-xml 0.42` + RustCrypto `aes 0.9`/`cbc 0.2` بدون `m3u8-rs`/`dash-mpd` الثقيلة) بسقوف `≤ 4 MiB` للمانيفست و`≤ 20,000` مقطع ورفض البث الحي اللانهائي (`#EXT-X-ENDLIST` / `type="dynamic"`)، مع `segment_fetcher.rs` و`streaming.rs` لتحميل المقاطع بتوازي محكوم (`1..=8` عمال بنافذة إعادة ترتيب محدودة الذاكرة) وفك تشفير **`HLS AES-128-CBC`** في الذاكرة حصراً عبر `AesKeyCache` (`Zeroizing<[u8; 16]>`؛ لا تلمس المفاتيح القرص أبداً)، ثم دمج المسارات ذرياً عبر `FfmpegMuxer` بوضع `-c copy` و`-movflags +faststart`!
5. **الحدود القانونية الصارمة (`ADR-011`):** أي بث محمي بـ **DRM** (`SAMPLE-AES`/`SAMPLE-AES-CTR`، FairPlay، Widevine، PlayReady، أو DASH `<ContentProtection>` مع `cenc`/`cbcs`/`cenc:default_KID` بلا بديل غير مشفر) يُكتشف فوراً ويُرفض قبل تحميل أي مقطع برسالة واضحة (**`VTX-SEC-002`**) دون أي محاولة لكسره.

### 8.9 محدد السرعة الهرمي (Hierarchical Token Bucket) ووضع LEDBAT++

1. **معادلة Token Bucket الهرمية (`Global → Queue → Download` — منفّذة في `crates/vortex-engine/src/rate_limiter.rs`، `P2-T03`):**
   تتجدد الرموز في كل عقدة $i$ عبر `Arc<dyn Clock>` (`ADR-018`) بمعدل $r_i$ (بايت/ثانية) وسعة اندفاع $B_{\text{burst}, i} = \max(64\text{ KiB},\; 0.25\text{ s}\cdot r_i)$ لضمان سلاسة تدفق TCP ACK ومنع الجمود حتى عند الحدود المنخفضة (`16–32 KiB/s`):
   $$T_i(t) = \min\!\Big(B_{\text{burst}, i},\; T_i(t_0) + r_i \cdot (t - t_0)\Big)$$
   يطلب كل Worker الرموز (`16–64 KiB` تكيّفي عبر `read_chunk_paced`) **قبل** استدعاء `stream.next_chunk()` مع `refund`/`reconcile` فور القراءة، فيطبّق ضغطاً عكسياً حقيقياً على نافذة TCP (`TCP Receive Window`). عند عدم تفعيل أي حد (`AtomicU64 == 0` في الطبقات الثلاث)، يعود المسار السريع فوراً بلا أي قفل أو تخصيص ذاكرة (`0%` أثر على `CV < 8%`)؛ وعند تفعيل أي حد يُبلَّغ `BBRv3` (`ConcurrencyObservation::user_throttled = true`) و`evaluate_slow_edge_quarantine` لتثبيت التوازي ومنع أي تراجع كاذب (`ProbeSaturationRollback`) أو حجر خاطئ للعقد، مع تحديث فوري عبر `ConfigPort::subscribe()` و`tokio::sync::Notify` (`< 50ms`).

2. **وضع التحميل المهذّب للألعاب والمكالمات (LEDBAT++ — RFC 6817، في v2.0):**
   يقيس تأخير الاصطفاف $q_t = D_{\text{current}} - D_{\text{base}}$ ويعدّل المعدل المستهدف ليُبقي التأخير الإضافي تحت $\tau_{\text{target}} = 60\text{ ms}$:
   $$\Delta r \propto \frac{\tau_{\text{target}} - q_t}{\tau_{\text{target}}}$$
   فإذا فتح المستخدم لعبة أونلاين أو مكالمة Zoom ينخفض Vortex تلقائياً في أجزاء من الثانية، ويعود لأقصى سرعة فور انتهاء الاستخدام!

### 8.10 الجدولة والطوابير (`MultiQueueScheduler` — `P2-T13` ✅)

- **طوابير متعددة (`crates/vortex-domain/src/queue.rs` + `crates/vortex-engine/src/{scheduler,supervisor_scheduler}.rs` + `crates/vortex-application/src/queue_use_cases.rs`):** لكل طابور حد متزامن مستقل (`max_parallel: 1..=32`) يعمل جنباً إلى جنب مع السقف العام (`max_concurrent_downloads`)، وجدولة عادلة بصرامة `(Priority DESC, created_seq ASC)` عبر `QueuePriorityHeap` (`BinaryHeap<(Priority, Reverse<u64>, DownloadId)>`)، وسقف سرعة خاص بالطابور (`speed_limit_bps`) متزامن مباشرة مع **`HierarchicalRateLimiter`**، وجدول زمني أسبوعي/يومي (`QueueSchedule`) يدعم النوافذ العابرة لمنتصف الليل (`22:00 -> 06:00`) بحساب حتمي فوق `Arc<dyn Clock>` مع تعليق تلقائي بصفر استهلاك لمحاولات الإعادة (`0` `RetryScheduled`) عند إغلاق النافذة واستئناف تلقائي عند إعادة فتحها، وحماية مدمجة تمنع حذف الطابور الرئيسي (`"main"`) مع إعادة إسناد تحميلات أي طابور محذوف إلى `"main"` ذرياً في SQLite (`v1 -> v2` عبر `crates/vortex-storage/src/{db,repos}.rs`).
- **إجراءات ما بعد الانتهاء الآمنة وعدّاد 30 ثانية قابل للإلغاء (`TH-19`):** تُحصر الإجراءات في تعداد آمن (`PostCompleteAction::{None, ExitVortex, SleepSystem, ShutdownSystem}` — بدون أي سلاسل أوامر Shell عشوائية)، وعند إتمام جميع التحميلات النشطة والمجدولة في الطابور (`> 0` مكتمل) يبدأ عدّاد **`30` ثانية** يقوده `Arc<dyn Clock>` ويبث `AppEvent::PostActionCountdown` (`vortex://post-action-countdown`) مع إلغاء فوري بـ `0ms` عبر `cmd_cancel_post_action` (`vortex://post-action-cancelled`) قبل استدعاء `SetSuspendState(false, false, false)` أو `InitiateSystemShutdownExW` (بعد فحص امتياز `SE_SHUTDOWN_NAME` في `crates/vortex-platform/src/power_network.rs`) أو إغلاق التطبيق الآمن.
- **أوامر Tauri Specta المولّدة (`apps/desktop/src-tauri/src/queue_commands.rs` + `generated.ts`):** `cmd_list_queues`، `cmd_upsert_queue`، `cmd_delete_queue`، `cmd_assign_download_queue`، `cmd_set_download_priority`، `cmd_start_queue`، `cmd_stop_queue`، و`cmd_cancel_post_action`.
- **منع السكون (Sleep Prevention):** أثناء التحميل نطلب من النظام عدم الدخول في السكون (`SetThreadExecutionState` على Windows).
- **مراقبة الشبكة:** عند انقطاع الإنترنت تُعلَّق التحميلات تلقائياً وتُستأنف عند العودة (بدون استهلاك محاولات إعادة).
- **الشبكات المحدودة (Metered — `AppConfig::pause_on_metered_network`):** فحص آمن لحالة الشبكة المحدودة على Windows عبر `INetworkCostManager::GetCost` (متوافق مع STA/MTA بدون ذعر COM في `crates/vortex-platform/src/power_network.rs`) لإيقاف التحميلات تلقائياً بدون استهلاك `max_retries` واستئنافها فور العودة لشبكة غير محدودة مع بث `AppEvent::MeteredNetworkChanged` (`vortex://metered-network-changed`).

### 8.11 التحقق فائق السرعة من سلامة الملفات (SIMD Integrity — `P2-T04` ✅)

| المصدر | الآلية |
|---|---|
| الخادم يرسل `Repr-Digest` (RFC 9530) / `Digest` / `Content-MD5` | التقاط وتحقق تلقائي في `crates/vortex-net/src/digest.rs` بأولوية صارمة (`BLAKE3 > SHA-256 > SHA-1 > MD5`) وحراسة `Content-MD5` للاستجابات الكاملة فقط (`200` أو `206` يغطي `0..total`)؛ مع أولوية مطلقة لبصمة المستخدم إن وُجدت |
| ملف Metalink (`.meta4`) | هاشات لكل جزء + للملف كاملاً + روابط بديلة (Mirrors — Phase 3) |
| المستخدم يلصق Hash من الموقع أو يطلب تحققاً لاحقاً | تحليل مرن عبر `Checksum::parse_user_input` (`<algo>:<hex>`، hex خام بطول 64/40/32، GNU coreutils، وBSD tag) + `cmd_verify_download_checksum` في المفتّش الحي (`LiveInspectorDrawer`) وحوار التأكيد (`SmartConfirmModal`) |
| ملفات `.sha256` / `SHA256SUMS` / `.b3sum` | مطابقة `parse_checksum_manifest` لاسم الملف (غير حساس لحالة الأحرف على Windows) مع دعم `default_algo` لملفات `.b3sum` |

يُنفّذ **`IntegrityVerifier`** (`crates/vortex-io/src/integrity.rs`، `#![forbid(unsafe_code)]`) التحقق عبر قراءة متدفقة آمنة بالكامل بدون `mmap` (لتفادي سباقات أقفال مقابض Windows ومكافح الفيروسات): مخازن **`4 MiB`** تغذّي **`blake3::Hasher::update_rayon`** (تعليمات **SIMD AVX2/AVX-512** + توازي شجرة Merkle عبر كل أنوية المعالج)، ومخازن **`2 MiB`** لـ **`sha2::Sha256`** (**Intel/AMD SHA-NI**) و**`sha1`** و**`md-5`** داخل `spawn_blocking`. وتُفرض قاعدة **السلامة الذرية قبل التسمية (`worker/checkpoint.rs`)**: يُقارن الهاش المحسوب بالبصمة المتوقعة **قبل** استدعاء `sink.finalize(&final_path)` — وعند أي عدم تطابق ينتقل التحميل فوراً إلى `DownloadState::Failed { error: VTX-INTG-001 }` دون إنشاء أو اعتماد `final_path` على القرص أبداً.


---

## 9. هياكل البيانات المستخدمة ولماذا

> **المبدأ:** نختار هيكل البيانات بناءً على **الحجم الحقيقي (Real N)** ونمط الوصول الفعلي، وليس فقط على التعقيد النظري. (مثلاً: مصفوفة من 32 عنصراً بمسح خطي أسرع عملياً من Heap بسبب الـ CPU Cache.)

| الاستخدام | هيكل البيانات | التعقيد | لماذا هذا الاختيار |
|---|---|---|---|
| الأجزاء المكتملة (للاستكمال) | **RangeSet** مبني على `BTreeMap<u64, u64>` (Interval Set مع دمج تلقائي للفترات المتجاورة) | `O(log K)` حيث `K ≤ 32` عملياً (يقع في L1 Cache) | يدمج `[0,10)+[10,20)` → `[0,20)` فيبقى صغيراً جداً، ويُسلسل (Serialize) بسهولة لقاعدة البيانات. |
| الأجزاء النشطة وعقود الـ Chunks | `SmallVec<[ActiveSegment; 32]>` | `O(N)` مسح، N ≤ 32 | بيانات متجاورة في الذاكرة (Cache-friendly)، صفر تخصيص Heap للحالات الشائعة. |
| طابور التحميلات بالأولوية | **Binary Heap** (`BinaryHeap<(Priority, Reverse<Seq>)>`) | `O(log n)` | اختيار التحميل التالي بأعلى أولوية ثم الأقدم (FIFO عادل). |
| الأحداث الزمنية (جدولة، Backoff، Timeouts) | **Hierarchical Timing Wheel** (داخل Tokio) | `O(1)` إدراج/إلغاء | نفس الهيكل المستخدم في Kafka وNetty وLinux Kernel لملايين المؤقتات. |
| قياس السرعة والـ ETA | **`2.5s SlidingWindowSpeed`** (50 × 50ms Ring Buffer) + **Dual-Horizon Continuous EWMA** (`τ_slow = 8s`) | `O(1)` | سرعة معروضة ناعمة وصادقة كـ IDM بصفر تخصيص + تقدير ETA فائق الاستقرار (`τ=8s`) وإشارة نظيفة لـ `BBRv3`. |
| تحديد السرعة | **Token Bucket** هرمي (شجرة) | `O(depth)` | دقيق، يسمح بـ Bursts محسوبة (`0.25s`)، معيار صناعي. |
| مطابقة النطاقات المستثناة في الإضافة | **Reversed-Label Radix Trie** (`com → google → drive`) | `O(labels)` | مطابقة `*.example.com` بسرعة ثابتة تقريباً. |
| الجداول الداخلية مقابل المدخلات الخارجية | **`FxHashMap`** للمعرّفات الداخلية الموثوقة + **`AHashMap`** (AES-NI) للنصوص الخارجية | `O(1)` | أقصى سرعة للمفاتيح الرقمية، ومقاومة كاملة لهجمات **HashDoS** على الروابط والهيدرز. |
| فحص روابط الصفحة (Grab all links — `P2-T11` ✅) | **Compact Typed-Array Aho-Corasick DFA** (`Int32Array` + `Uint8Array` في `extension/src/lib/{aho-corasick,batch-grabber}.ts`، بسقف `MAX_BATCH_LINKS = 500`) | `O(n + matches)` | مطابقة عشرات الامتدادات وبوادئ `http(s)://` في مرور خطي واحد بصفر تخصيص ذاكرة داخل الحلقة الساخنة وبلا أي تبعيات خارجية. |
| مخازن القراءة والكتابة (Zero-Copy) | **4KiB-Aligned Reusable `BytesMut` Slab Pool** → `bytes::Bytes` | `O(1)` slice/clone | صفر نسخ بين الشبكة والقرص، ومحاذاة `4 KiB` لقطاعات القرص لمنع عقوبة Read-Modify-Write في النواة. |
| حجز مساحة الأقراص للـ Sparse Files | **`VolumeSpaceManager`** (`FxHashMap<VolumeId, AtomicU64>`) | `O(1)` | يتتبع مجموع البايتات المحجوزة منطقياً لكل قرص لمنع تجاوز المساحة الفارغة بين التحميلات المتزامنة. |
| بحث المستخدم الفوري في القائمة | **`nucleo-matcher`** (محرك البحث الضبابي بتسريع SIMD الخاص بمحرر Helix) | فائق السرعة لـ 100k عنصر (صفر تخصيص ذاكرة) | أسرع بـ 5–10 مرات من خوارزميات Fuzzy التقليدية ويدعم Unicode والعربية بكفاءة. |
| شريط الأجزاء المرئي في الواجهة | **512-Bin Compact State Array (`[u8; 512]`)** | `O(1)` تحديث | رسم شريط الأجزاء على `<canvas>` بسرعة 60 FPS بدون ضغط على IPC. |

---

## 10. نموذج التزامن (Concurrency Model)

### 10.1 الهيكل: Actors + Async (Tokio)

```mermaid
flowchart TB
    Sup["Supervisor"] --> Sched["Scheduler Actor"]
    Sup --> Persist["Persistence Actor (single SQLite writer)"]
    Sup --> Bus["Event Bus (broadcast)"]
    Sched --> DA1["Download Actor #1"]
    Sched --> DA2["Download Actor #2"]
    DA1 --> W1["Worker 1"]
    DA1 --> W2["Worker 2"]
    DA1 --> W3["Worker N"]
    DA1 --> FW1["File Writer Actor #1"]
    W1 -->|"(offset, Bytes)"| FW1
    W2 -->|"(offset, Bytes)"| FW1
    W3 -->|"(offset, Bytes)"| FW1
    DA1 -->|"events"| Bus
    Bus --> UIProj["UI Projection (throttled)"]
    Bus --> Persist
    Bus --> Notif["Notifications / Tray"]
```

| المكوّن | دوره |
|---|---|
| **Supervisor** | يراقب الـ Actors ويعيد تشغيل الفاشل منها مع سياسة (Restart / Escalate). |
| **Scheduler Actor** | يملك الطوابير ويقرر متى يبدأ كل تحميل. |
| **Download Actor** | يملك حالة تحميل واحد بالكامل (المصدر الوحيد للحقيقة — Single Writer Principle) ويدير الـ Workers. |
| **Worker** | مهمة async خفيفة تقرأ من الشبكة بـ `256–512 KiB` Read Buffer، تجمّع `2 MiB` متجاورة محلياً في شريحة `4 KiB`-aligned مستقلة وتطلق الكتابة عبر **أنبوب مزدوج المخازن غير متزامن (`depth = 2`)** دون انتظار القرص، مع مسح حي لـ `WSAIoctl` كل `500ms` وتحديث `AtomicU64` بدون أقفال. |
| **File Writer / Overlapped IOCP Sink** | ينفّذ كتابات موضعية متوازية عبر **`IocpDispatcher`** و**`AlignedSlabPool`** (`FILE_FLAG_OVERLAPPED` غير متداخلة) مع **تثبيت خلفي غير حاجب باللقطة الزمنية (`AbortOnDrop` `CheckpointCoordinator` عبر `flush_durable_concurrent` و`RwLock::read()` عند `128 MiB` متسخة بعد `4s` أو انقضاء `checkpoint_interval_secs` الافتراضي `20s`, `5..=120s`)** وحاجز تفريغ حصري عند `Pause`/`Shutdown`/`Cancel`/`Finalize` (`ADR-008` + `ADR-022`). |
| **Persistence Actor** | الكاتب الوحيد لـ SQLite (SQLite يدعم كاتباً واحداً — نحترم ذلك بدلاً من محاربته). |

### 10.2 قواعد صارمة

1. **لا أقفال مشتركة في المسار الساخن (Lock-Free Hot Path):** كل حالة يملكها Actor واحد وتُتتبّع مواضع العمال عبر `AtomicU64` + تحديثات دفعية كل `2–4 MiB` (أو `50ms`) — يزيل Deadlocks وMutex contention تماماً.
2. **ضغط عكسي موزون بالبايتات (Byte-Weighted Backpressure `32–64 MiB`):** يحمي الذاكرة من التضخم ويمنع في الوقت ذاته انهيار TCP Receive Window عند أي تباطؤ لحظي للقرص أو `WdFilter.sys`.
3. **الإلغاء المنظم (Structured Concurrency):** كل Actor يحمل `CancellationToken`؛ إيقاف التحميل يلغي كل الـ Workers التابعين بشكل نظيف ومضمون.
4. **العمليات الثقيلة (Hashing، Muxing) خارج الـ Async Runtime:** تُرسل إلى `spawn_blocking` أو Thread Pool مخصص (Rayon) حتى لا تجمّد الشبكة.
5. **تحديثات الواجهة مخففة (Throttled):** المحرك يُصدر آلاف الأحداث في الثانية، لكن الواجهة تستقبل **لقطة مجمّعة (Snapshot) 4-10 مرات في الثانية فقط**، وفقط للعناصر الظاهرة على الشاشة.

---

## 11. طبقة الشبكة والبروتوكولات

### 11.1 البروتوكولات المدعومة

| البروتوكول | المرحلة | التنفيذ | ملاحظات |
|---|---|---|---|
| **HTTP/1.1** | MVP | `hyper` 1.x | الأساس، تقسيم عبر اتصالات TCP متعددة. |
| **HTTPS (TLS 1.2/1.3)** | MVP | `rustls` + `rustls-platform-verifier` | يستخدم مخزن شهادات النظام (يحترم شهادات الشركات). |
| **HTTP/2** | **Phase 1.7** | `hyper` (`h2`) | تفاوض `ALPN: ["h2", "http/1.1"]` بنوافذ عالية الـ BDP (`16 MiB` للتيار / `64 MiB` للاتصال + `adaptive_window`) + فتح **عدة اتصالات H2 متوازية** لتجاوز TCP Head-of-Line blocking وخنق الاتصال الواحد، مع إلغاء `RST_STREAM` النظيف! |
| **HTTP/3 (QUIC)** | v1.x | `quinn` + `h3` | فوق UDP، أفضل على الشبكات المتقطعة والموبايل، اكتشاف تلقائي عبر `Alt-Svc`، مع رجوع (Fallback) لـ HTTP/2. |
| **FTP / FTPS** | **Phase 2 (`P2-T06` ✅)** | `vortex-proto-ftp` (`tokio` + `tokio-rustls` + `rustls-platform-verifier`) | وضع Passive (`EPSV` ثم `PASV` + حظر `Anti-FTP-Bounce` قبل فتح مقبس البيانات)، `SIZE`/`MDTM`/`REST`/`RETR`، Explicit `AUTH TLS` + `PROT P` وImplicit FTPS، صفر مكتبات إضافية. |
| **SFTP** | v1.x | `russh` + `russh-sftp` | للمطورين والسيرفرات. |
| **HLS / DASH** | **Phase 2 (`P2-T08` ✅)** | `vortex-media` (محلل Rust أصلي + `quick-xml` + `aes`/`cbc` + `FfmpegMuxer`) | انظر §8.8 (`AES-128-CBC` بالذاكرة، `1..=8` عمال، رفض DRM بـ `VTX-SEC-002`). |
| **Metalink 4 (RFC 5854)** | v1.x | داخلي | تحميل من عدة Mirrors في نفس الوقت + هاشات. |
| **BitTorrent / Magnet** | v2.0 | `librqbit` (Rust) | DHT، PEX، تشفير، اختيار ملفات. |

### 11.2 تفاصيل الشبكة الدقيقة والتسريع الفائق

- **Connection Pooling + TLS 1.3 Session Resumption + `ALPN: ["h2", "http/1.1"]`:** مشاركة مخزن الجلسات الدافئة (`rustls::client::Resumption::in_memory_sessions(256)`) وتفاوض `h2` / `http/1.1` بين `probe_and_stream` وجميع العمال، بحيث تفتح الاتصالات الإضافية بمصافحة `1-RTT` سريعة بدون بصمة `ALPN: None` المشبوهة.
- **حارس `TransportPool` و`HyperBodyStream`/`BufferedProbeStream` وفصل حد الترويسات (`TH-26`, `TH-27`, `ADR-021`):** فحص كل عنوان IP محلول قبل كل `TcpStream::connect` لمنع `DNS Rebinding` و`SSRF` المباشر، وسقف **`<= 64 KiB` / `<= 100` ترويسة** مطبّق على الترويسات والـ Chunked Trailers (مع `max_header_list_size(64 KiB)` و**`.adaptive_window(false)`** للحفاظ على نوافذ H2 `16/64 MiB`) مع **مخزن قراءة بيانات `512 KiB`** لضمان سرعة تدفق قصوى، وقطع أي تدفق يتجاوز طول العقد المطلوب.
- **DNS + Multi-IP CDN Striping:** `hickory-resolver` مع ذاكرة مؤقتة (LRU + احترام TTL) وتوزيع العمال بالتناوب (**Round-Robin Striping**) عبر كافة عناوين Edge IPs الصالحة مع عزل مؤقت (`60s`) لأي IP بطيء، ودعم اختياري لـ **DNS over HTTPS (DoH)** لاحقاً.
- **Happy Eyeballs v2 (RFC 8305):** سباق متوازٍ بين IPv6 وIPv4 بفارق 250ms واختيار المسار الأسرع.
- **البروكسي:** HTTP / HTTPS / SOCKS5، + اكتشاف تلقائي لإعدادات بروكسي النظام وملفات PAC.
- **الكوكيز العادية والمقسّمة (CHIPS) والهوية:** نستقبل من الإضافة الكوكيز العادية + **الكوكيز المقسّمة (`Partitioned` / CHIPS عبر `partitionKey`)**، و`User-Agent`، و`Referer`، مع تجريد `Cookie` و`Authorization` تلقائياً عند أي تحويل عابر للأصول (Cross-Origin Redirect) لحماية الجلسة.
- **المصادقة:** Basic / Digest / NTLM (Windows) / Bearer، مع تخزين بيانات الاعتماد في **Windows Credential Manager**.
- **ضبط مآخذ TCP فائق السرعة (`socket2`):** تفعيل **`TCP_NODELAY`** لإلغاء تأخير Nagle في طلبات الـ Range، مع **عدم تحديد `SO_RCVBUF` يدوياً أبداً على Windows** — لأن التحديد اليدوي يُعطّل ميزة **Windows TCP Receive Window Auto-Tuning** ويخنق السرعات فوق 1 Gbps على الشبكات ذات الـ RTT العالي!

### 11.3 فخاخ HTTP الواقعية ومعالجتها (Hard-won lessons)

| الفخ | المعالجة |
|---|---|
| الخادم يضغط الاستجابة (gzip) فتفسد الإزاحات | إرسال `Accept-Encoding: identity` دائماً لطلبات Range. |
| الخادم يرد `200` بدل `206` على طلب Range | اكتشاف فوري، إلغاء الـ Worker، والرجوع لاتصال واحد. |
| **Weak ETag (`W/"..."`) في `If-Range` يبطل الاستكمال (RFC 9110)** | عدم إرسال Weak ETag أبداً في `If-Range`؛ استخدام `Last-Modified` القوي أو التحقق اليدوي من الرؤوس (انظر §8.6). |
| **بصمة TLS (JA3/JA4) مع Cloudflare أو توكن أحادي الاستخدام يرد `403`** | آلية **Probe-Before-Commit + Auto-Fallback** تعيد التحميل للمتصفح بسلاسة عبر استدعاء `suggest()` على نفس الاتصال المفتوح (بدون `pause()`) ودون ضياع الملف (انظر §8.2 و§13.3). |
| **حظر الخادم لتعدد الاتصالات (`Pixeldrain` / `MediaFire` يرد `403`/`429` على الاتصال #2..#8)** | **الإطلاق الذكي (`W1 → W2 probe → parallel burst 3..N` للمضيف الجديد، أو توازي كامل في `t = 0ms` للمضيف المثبت في `SmartHostProfileCache`) + الخفض السلس غير القاتل (`Non-Fatal Concurrency Step-Down`) + `BBRv3 PROBE_CRUISE`:** استرداد عقد الاتصال المرفوض فقط وحفظ سقف النطاق في `SmartHostProfileCache` (مع `Half-Open Probe` بعد `5 min`) وإكمال التحميل `100%` بالاتصالات السليمة، مع مصنّف أجسام أخطاء محدود (`<= 1 KiB`) يميز الحصة/CAPTCHA (`VTX-RES-006`) وانحراف الساعة (`VTX-AUTH-002`)! |
| `Content-Range` لا يطابق المطلوب | رفض الاستجابة وعدم كتابة بايت واحد منها. |
| تحويلات (Redirects) مختلفة لكل اتصال (CDN مختلف) | تثبيت الرابط النهائي بعد الاستكشاف، مع السماح بإعادة الحل عند الفشل، وحجب التحويل لـ IPs داخلية (SSRF). |
| روابط موقّعة تنتهي خلال دقائق | Link Refresh مع التحقق من البادئة 64 KiB (§8.7). |
| اسم ملف عربي مُرمّز بشكل غريب | دعم RFC 5987، ثم RFC 2047، ثم تخمين الترميز، ثم الاسم من الـ URL. |
| أسماء محجوزة في Windows (`CON`, `NUL`, `COM1`) وحروف ممنوعة (`<>:"/\|?*`) | تنظيف الاسم (Sanitization) آلياً. |
| مسارات أطول من 260 حرفاً | استخدام بادئة `\\?\` للمسارات الطويلة. |
| محاولات Path Traversal (`../../Windows/evil.dll`) أو مسارات UNC (`\\server\share`) | رفض قاطع (`VTX-SEC-001`) لمنع الكتابة الخبيثة وتسريب NTLM. |

---

## 12. طبقة القرص والتخزين

### 12.1 الكتابة على القرص — "لا مرحلة تجميع ولا تجميد Zero-Fill"

IDM يحمّل كل جزء في ملف مؤقت منفصل ثم **يجمّعها** في النهاية (Assembling) — مما يستغرق دقائق لملف 50GB ويحتاج ضعف المساحة. وفي المقابل، استدعاء `FileEndOfFileInfo` وحده على Windows NTFS ثم الكتابة عند إزاحة 45GB يجبر النواة على عمل **Zero-Fill متزامن** لـ 45GB ويجمد القرص (لأن `SetFileValidData` يتطلب صلاحيات Admin). Vortex يتفادى الفخّين معاً:

1. **الكتابة المتناثرة الذكية على NTFS/ReFS (`FSCTL_SET_SPARSE`):**
   - نفحص خصائص القرص عبر `GetVolumeInformationByHandleW` (`FILE_SUPPORTS_SPARSE_FILES`).
   - على NTFS/ReFS (وعلى Linux `fallocate` وmacOS `F_PREALLOCATE`): نفعّل **`FSCTL_SET_SPARSE`** على `file.zip.vortex` قبل ضبط حجم النهاية — فيكتب كل Worker في إزاحته النهائية فوراً **بصفر Zero-Fill وبصفر صلاحيات Admin**!
   - عند اكتمال الملف 100% (تغطية `RangeSet` لكامل `[0, S)` ونجاح التحقق)، نحاول إلغاء علم الـ Sparse (`FILE_SET_SPARSE_BUFFER { SetSparse: FALSE }`) قبل إعادة التسمية الذرية؛ وإذا رفض نظام NTFS إلغاء العلم لأي سبب (مثل بقاء نطاق صفري)، يسجّل `vortex-io` تحذيراً غير قاتل (`WARN`) ويكمل الـ `rename` الذري بأمان دون إفشال التحميل المكتمل!
   - **توافق exFAT / FAT32 وفحص حد الـ `4 GiB` المسبق (`UX-M02`):** إذا كان نظام الملفات لا يدعم Sparse، ينتقل `vortex-io` تلقائياً لوضع التمديد المتتابع الآمن؛ وإذا كان القرص **`FAT32`** وحجم الملف **`> 4 GiB - 1 B`** يُمنع البدء فوراً قبل إهدار وقت المستخدم بكود واضح (`VTX-DISK-005`).
2. **حجز المساحة المنطقي (`VolumeSpaceManager`):** لأن الـ Sparse لا يحجز القطاعات مسبقاً على القرص، نتحقق من `GetDiskFreeSpaceExW` مطروحاً منه مجموع البايتات المتبقية لكل التحميلات النشطة على نفس القرص في الذاكرة — يستحيل أن تبدأ 3 تحميلات معاً بأحجام تتجاوز المساحة الفعلية!
3. **التجميع المستقل لكل عامل بمحاذاة `4 KiB` + أنبوب الكتابة المزدوج غير المتزامن (`depth = 2`) عبر `Concurrent Overlapped IOCP` (`ADR-021` + `ADR-022`):** كل عامل يجمّع بياناته المتتالية محلياً في شريحة `2 MiB` محاذية لـ `4 KiB` ثم يرسلها بشكل غير متزامن عبر مقبض `FILE_FLAG_OVERLAPPED` (بعمق طابور `2` لكل عامل تحت `32 MiB` Semaphore عالمي) ويواصل فوراً قراءة الشبكة في الشريحة التالية — يخفض نداءات `WriteFile` وفحص `WdFilter.sys` بأكثر من **`99%`** ويمتص تماماً أي نبضات تأخير للقرص.
4. **درع `Anti-TOCTOU NTFS Reparse-Point` وحارس حذف `.vortex` الخارجي (`TH-29` & `UX-M03`):** تُفتح ملفات `.vortex` و`.vortex.meta` مع التحقق من عدم كونها روابط رمزية أو نقاط وصل (`FILE_FLAG_OPEN_REPARSE_POINT` + `GetFinalPathNameByHandleW`) وتُنفّذ التسمية الذرية بدون استبدال صامت، كما يتحقق المحرك عند `Resume` من وجود ملف `.vortex` فعلياً على القرص لمنع فجوات الأصفار التالفة (`VTX-DISK-006`).
5. **Mark-of-the-Web + فحص AV:** كتابة `:Zone.Identifier` واستدعاء `IAttachmentExecute` لتفعيل Windows SmartScreen وDefender.
6. **مستقبلاً (v2.0):** `io_uring` على Linux و**Windows 11 `IoRing`** خلف نفس سمة `FileSink`.

### 12.2 الاستكمال الآمن من الأعطال ثنائي المستوى والتثبيت الخلفي غير الحاجب (`ADR-008` + `ADR-022`)

**القاعدة الذهبية:** *قاعدة البيانات يجب ألا تدّعي أبداً امتلاك بايتات لم تُثبَّت فعلياً على القرص.*
ولتحقيق **أقصى سرعة قرص مستقرة بلا توقفات (`0.0 ms` stall) وأطول عمر للـ SSD** دون التضحية بالأمان، نفصل علمياً بين مستويين من المتانة:

| المستوى | ما يحمي منه | كيف يعمل وتكلفته |
|---|---|---|
| **المستوى 1: ضد تعطل البرنامج أو `kill -9`** | انهيار العملية أو إغلاقها قسراً بينما نظام التشغيل يعمل | بمجرد عودة `WriteFile`، تكون البايتات محفوظة في **OS Kernel Page Cache** الذي يعيش في نواة النظام حتى لو قُتلت العملية! |
| **المستوى 2: ضد انقطاع الكهرباء أو الشاشة الزرقاء (BSOD)** | فقدان ذاكرة النظام بالكامل | **تثبيت خلفي غير حاجب باللقطة الزمنية (`AbortOnDrop` `CheckpointCoordinator`):** يُطلق في مهمة خلفية منفردة الطيران عند **`128 MiB` متسخة (بفاصل أدنى `4s`)** أو انقضاء **`checkpoint_interval_secs`** (الافتراضي `20s`، قابل للضبط `5..=120s` دون قيد `10s` اصطناعي وفق `C2-035`) عبر `flush_durable_concurrent` (**قفل قراءة مشترك `RwLock::read()`** لا يعطّل `write_at`!) مع تسييج زمني أحادي (`S_bg <= S_final`) **وإلزامياً وبشكل حصري متزامن** عند `Pause`، و`Graceful Shutdown` (`WM_QUERYENDSESSION`)، و`Cancel`، والاكتمال `100%`. |

```text
NON-BLOCKING EPOCH-SNAPSHOT CHECKPOINT (AbortOnDrop background task — 0ms actor/worker stall):
  0. Actor (t = T0): clone S_cand = completed_ranges   // mathematically ONLY ranges whose WriteFile returned Ok < T0
  1. BG Task: FlushFileBuffers(file) under RwLock::read()  // concurrent overlapped WriteFile proceeds unhindered!
  2. BG Task: atomic write .vortex.meta(S_cand, epoch)
  3. BG Task → Persistence: BEGIN; UPDATE segments = S_cand; COMMIT; (SQLite WAL, monotonic epoch guard)
  (Pause / Shutdown / Cancel / Complete: await or abort in-flight BG Task, drain workers, then run exclusive Flush Barrier!)
```

- **لماذا التثبيت الخلفي بإيقاع `128 MiB (min 4s) / checkpoint_interval_secs (default 20s, 5..=120s)` أفضل من التثبيت الحاجب القديم؟** يزيل تماماً توقف `200ms–1.5s` الذي كان يحدث عند تفريغ `420 MiB` بقفل حصري، ويبقي الصفحات المتسخة محدودة (`<= 128 MiB` على الخطوط السريعة) فلا يضرب كاش SLC للقرص، ويحترم إعداد المستخدم `checkpoint_interval_secs` بأمانة، مع بقاء **استحالة تلف الملف `100%`** لأن اللقطة `S_cand` لا تُسجَّل في SQLite أو `.vortex.meta` أبداً قبل عودة `FlushFileBuffers`!
- عند الاستئناف: نطبّق خوارزمية `If-Range` المتوافقة مع RFC 9110 (§8.6) للتحقق من عدم تغيّر الملف على الخادم.
- **ملف جانبي احتياطي** (`.vortex.meta`) بجوار الملف المؤقت يُحدَّث ذرياً في كل Checkpoint — يسمح بالاستكمال حتى لو فُقدت قاعدة البيانات أو نُقل الملف لجهاز آخر.

### 12.3 قاعدة البيانات (SQLite)

**لماذا SQLite؟** موثوقيته أسطورية (يُستخدم في كل هاتف Android/iOS وفي Chrome وWindows نفسه)، ملف واحد، لا يحتاج خادماً، معاملات ACID.

**الإعدادات:** `journal_mode=WAL`, `synchronous=NORMAL`, `foreign_keys=ON`, `busy_timeout=5000`.
**الترحيل (Migrations):** مرقّمة ومُختبرة، تعمل تلقائياً عند التحديث، مع نسخة احتياطية قبل كل ترحيل.

**المخطط المبدئي (مبسّط):**

```mermaid
erDiagram
    DOWNLOADS ||--o{ SEGMENTS : has
    DOWNLOADS }o--|| QUEUES : "belongs to"
    DOWNLOADS }o--|| CATEGORIES : "classified as"
    DOWNLOADS ||--o{ DOWNLOAD_EVENTS : logs
    DOWNLOADS {
        text id PK "UUIDv7 (time-sortable)"
        text url
        text final_url
        text referrer
        text file_name
        text save_dir
        integer total_size
        integer downloaded
        text state
        text etag
        text last_modified
        integer priority
        text queue_id FK
        text category_id FK
        text expected_hash
        integer created_at
        integer completed_at
    }
    SEGMENTS {
        text download_id FK
        integer start
        integer end
        integer cursor
    }
    QUEUES {
        text id PK
        text name
        integer max_parallel
        text schedule_json
        text post_action
    }
    CATEGORIES {
        text id PK
        text name
        text extensions
        text folder
    }
    DOWNLOAD_EVENTS {
        integer seq PK
        text download_id FK
        text kind
        text payload_json
        integer at
    }
```

> [!NOTE] نستخدم **UUIDv7** كمعرّفات: فريدة عالمياً ومرتبة زمنياً — أداء فهرسة أفضل من UUIDv4 العشوائي.

الكوكيز والهيدرز الحساسة **لا تُخزّن في قاعدة البيانات بنص واضح** — تُشفّر عبر **DPAPI** (Windows) أو Keychain (macOS) أو Secret Service (Linux).

---

## 13. إضافة المتصفح (Browser Extension)

### 13.1 المتصفحات المدعومة

| المتصفح | المرحلة | ملاحظات |
|---|---|---|
| Chrome / Edge / Brave / Opera / Vivaldi | MVP | نفس الكود (Chromium MV3). |
| Firefox | Phase 2 (`P2-T12` ✅) | MV3 (`wxt build -b firefox`, `gecko.id: "vortex@vortex-dm.org"`, `strict_min_version: "128.0"`, Event Page + `webRequestBlocking` + `firefox-capture.ts`). |
| Safari | لاحقاً | يتطلب تغليف Xcode — بعد دعم macOS. |

### 13.2 مكونات الإضافة

```mermaid
flowchart LR
    subgraph Extension["Vortex Extension (MV3 — Bilingual en LTR default / ar RTL)"]
        SW["Service Worker (background): capture engine, webRequest media sniffer, origin-safe batch dispatch, link-refresh state, context menus, TH-33 router, native port"]
        CS["Content Script (P2-T10/P2-T11 ✅): Alt+Click bypass + SPA hook + Closed Shadow DOM video pill + Aho-Corasick batch link scanner (batch-grabber.ts)"]
        Popup["Popup (en/ar): status, active link-refresh banner, Grab Page Links, quick toggle, detected media inspector & quality picker"]
        Options["Options Page (en/ar): language, capture rules, excluded sites, redacted logs"]
    end
    Page["Web Page"] --- CS
    CS <-->|"runtime messaging"| SW
    Popup <--> SW
    Options <--> SW
    SW <-->|"connectNative"| Host["vortex-bridge.exe"]
```

### 13.3 آليات الالتقاط (Capture Strategies)

| الآلية | API المستخدم | ماذا تلتقط |
|---|---|---|
| **1. اعتراض التحميلات الذكي بدون قطع الاتصال (`P1-T28` + `P2-T12` ✅)** | Chromium: Async `onDeterminingFilename` (تأخير `suggest()`) · Firefox: Blocking `browser.webRequest.onHeadersReceived` (`extension/src/lib/firefox-capture.ts`, tree-shaken from `chrome-mv3`) | **لا نستدعي `downloads.pause()` أبداً أثناء الفحص** (لأن `pause()` في Chromium يقطع اتصال TCP ويحرق التوكن أحادي الاستخدام!). على Chromium نؤخر `suggest()` (بميزانية ≤ 2s مع حارس `SafeSuggestGuard`)، وعلى Firefox نُمسك الاستجابة عبر `Promise<{ cancel?: boolean }>` بمهلة أمان `2.0s` (`try/finally`) تدعم كلاً من `download.handoff` و`linkRefresh.candidate`؛ فإذا قبل الـ Core نلغي تحميل المتصفح (`cancel + erase` / `{ cancel: true }`)، وإذا رفض أو انتهت المهلة يكمل المتصفح على **نفس الاتصال المفتوح** (`suggest()` / `{}`)! |
| **2. اكتشاف الوسائط ويوتيوب (`P2-T09` ✅)** | Non-blocking `chrome.webRequest.onHeadersReceived` + `tabs.onUpdated` + SPA URL hook (`extension/src/lib/{media-detector,tab-media-catalog,background-router}.ts`) | استجابات `m3u8` (HLS) و`mpd` (DASH) والتدفقات المباشرة `video/*` / `audio/*` (`>= 512 KiB`) وصفحات YouTube (`watch`, `shorts`, `youtu.be`, `playlist`) مع استبعاد ضوضاء مقاطع `.ts`/`.m4s`/`googlevideo.com`، وتخزين فهرس لكل تبويب في `chrome.storage.session` بدون أي كوكيز (`TH-08`/`TH-28`)، وفحص صارم للمُرسل (`TH-33`)، وواجهة ثنائية اللغة (`en` LTR افتراضياً + `ar` RTL متزامنة مع `settings.changed`). |
| **3. زر "تحميل هذا الفيديو" (`P2-T10` ✅)** | Content Script + **Closed Shadow DOM** (`extension/src/lib/video-pill/{pill-controller,pill-geometry,pill-ui,pill-format,pill-icons,pill-styles,index}.ts` + `extension/src/lib/media-target-selector.ts`) | OKLCH calm glass pill isolated inside `attachShadow({ mode: "closed" })` (`TH-13`, `event.isTrusted` enforced on all actions, 100% CSS Logical Properties, zero external URLs / zero `.innerHTML` for strict page CSP & Brave Shields), zero-polling `>= 240x135` `<video>` targeting (`IntersectionObserver` + `ResizeObserver` + rAF), `2.5s` idle auto-hide, immediate fullscreen/PiP hide, bilingual `en` LTR / `ar` RTL live sync on `settings.changed`, and one-click ranked quality (`4K 2160p60`..`MP3`) + `en`/`ar` subtitle picker wired to `media.inspect` & `media.download`. |
| **4. القائمة المختصرة + التقاط الدُفعات + تحديث الرابط (`P2-T11` ✅)** | `chrome.contextMenus` + Aho-Corasick DFA (`extension/src/lib/{aho-corasick,batch-grabber,batch-dispatch,context-menus,link-refresh-state,link-refresh-banner}.ts`) | 3 عناصر ثنائية اللغة (`vortex-download-link`، `vortex-grab-all-links`، `vortex-grab-selected-links`) + زر `[Grab Page Links]` في Popup بمسح خطي أحادي المرور (`O(n + matches)`، سقف `MAX_BATCH_LINKS = 500` `TH-14`، حظر المخططات غير الآمنة `TH-03`، عزل كوكيز كل أصل `TH-04`/`TH-28`، سقف إطار `< 900 KiB` لرسالة `download.batch`) + وضع تحديث الرابط (`linkRefresh.begin` بـ TTL 10 دقائق وسقف 16 عنصراً بصفر كوكيز في `chrome.storage.session`، شارة `"↻"`، لافتة Popup هادئة مع إلغاء محمي بـ `isTrusted`، والتقاط `linkRefresh.candidate` داخل `SafeSuggestGuard` `2.0s` بلا `pause()`). |
| **5. اختصار التجاوز** | مفتاح `Alt` أثناء النقر | تحميل عادي بالمتصفح بدون التقاط (عند الحاجة). |

**منطق قرار الالتقاط (Decision Engine):**

```text
should_capture(download):
  if user holds bypass key                      → NO
  if site in excluded list (Domain Trie)        → NO
  if url scheme is blob: or data:               → NO (browser-only resources, let browser handle)
  if request method was POST with body          → NO (cannot be replayed safely) — v1 limitation
  if extension in capture list (HashSet)        → YES
  if size known and size < min_size (e.g. 1MB)  → NO (small files: browser is fine)
  if MIME in capture list                       → YES
  else                                          → NO
```

### 13.4 ما الذي ترسله الإضافة؟

```json
{
  "v": 1,
  "id": "0192f3a4-...",
  "replyTo": "",
  "traceId": "0192f3a4-88b1-...",
  "timestampMs": 1764094000000,
  "type": "download.handoff",
  "payload": {
    "url": "https://example.com/download?id=42",
    "finalUrl": "https://cdn2.example.com/file.zip?sig=...",
    "referrer": "https://example.com/downloads",
    "topLevelSite": "https://example.com",
    "suggestedName": "file.zip",
    "mimeType": "application/zip",
    "sizeBytes": 1073741824,
    "userAgent": "Mozilla/5.0 ...",
    "cookies": "session=...; cf_clearance=...; partitioned_tok=...",
    "headers": { "Accept-Language": "ar,en;q=0.9" },
    "incognito": false,
    "source": "determining-filename",
    "autoStart": false
  }
}
```

### 13.5 تحديات Manifest V3 الحديثة وحلولها

| التحدي | الحل |
|---|---|
| الـ Service Worker يتوقف بعد ~30 ثانية خمول | فتح منفذ `connectNative` يُبقي الـ Worker حياً، + كل الحالة محفوظة في `chrome.storage.session` لاستعادتها فوراً. |
| `webRequest` الحاجب (Blocking) ممنوع | لا نحتاجه: نستخدم `onDeterminingFilename` للالتقاط و`webRequest` للمراقبة فقط. |
| الكوكيز `HttpOnly` + **الكوكيز المقسّمة (CHIPS)** | ندمج `chrome.cookies.getAll({ url })` مع `chrome.cookies.getAll({ url, partitionKey: { topLevelSite } })` **عند الطلب فقط** لحظة تسليم التحميل أو فحص/تحميل وسيط مؤكد من المستخدم (ولا تُخزّن الكوكيز أبداً في `chrome.storage.session` — `TH-08`/`TH-28`). |
| **الروابط أحادية الاستخدام وبصمة Cloudflare JA3/JA4** | نؤخّر `suggest()` داخل `onDeterminingFilename` (`return true` بدون `pause()`) ريثما ينفّذ الـ Core أول `Probe`؛ لو رد الخادم `403/410` (أو كان المتصفح قد حمّل ≥ 80% من ملف صغير سريع بالفعل) ننادي `suggest()` فوراً فيكمل المتصفح على **نفس مقبس TCP المفتوح أصلاً** بدون حرق التوكن أو فقدان الملف! (وفي Firefox MV3 نستخدم `webRequest.onHeadersReceived` الحاجب بنفس النتيجة تماماً). |
| خصوصية وضع التصفح الخفي | لا التقاط افتراضياً في Incognito، وإن فُعّل لا يُحفظ أي سجل. |
| صلاحية `<all_urls>` مخيفة للمستخدم | شرح واضح في صفحة الترحيب، وخيار "صلاحيات اختيارية" (`optional_host_permissions`). |

### 13.6 تسجيل الـ Native Host

المُثبّت يسجّل ملف Manifest للـ Host في الريجستري **للمستخدم الحالي فقط** (لا يحتاج Admin):

```
HKCU\Software\Google\Chrome\NativeMessagingHosts\com.vortex.bridge
HKCU\Software\Microsoft\Edge\NativeMessagingHosts\com.vortex.bridge
HKCU\Software\Mozilla\NativeMessagingHosts\com.vortex.bridge
HKCU\Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\com.vortex.bridge   (Brave/Vivaldi/Opera also read the Chrome key — we register both for safety)
```

> [!NOTE] **متصفح التطوير الأساسي للفريق: Brave** (مبني على Chromium، فنفس كود الإضافة يعمل بدون تعديل). قبل كل إصدار نختبر على Chrome وEdge وFirefox ضمن مصفوفة E2E.

مع فصل صارم لملفات الـ Manifest بين العائلتين (`vortex-platform` + `installer/windows/` — `P2-T12` ✅):
- **Chromium (`Brave` / `Chrome` / `Edge`):** تشير مفاتيح `HKCU` إلى `com.vortex.bridge.json` المقيّد بـ `"allowed_origins": ["chrome-extension://mpmpknhplomcjbdkbaopakoihjmhpbop/"]` (بدون `allowed_extensions`).
- **Mozilla Firefox:** يشير مفتاح `HKCU\Software\Mozilla\NativeMessagingHosts\com.vortex.bridge` إلى ملف مخصص `com.vortex.bridge.firefox.json` المقيّد بـ `"allowed_extensions": ["vortex@vortex-dm.org"]` (وبدون `allowed_origins` الذي يرفضه Firefox) — لا يمكن لأي إضافة أخرى التحدث مع البرنامج.

---

## 14. الاتصال بين المكونات (IPC)

### 14.1 خريطة القنوات

| من ← إلى | القناة | الصيغة | لماذا |
|---|---|---|---|
| Extension ↔ Bridge | **Native Messaging** (stdin/stdout) | JSON بطول مُسبق (4 bytes length prefix)، حد 1MB للرسالة من الـ Host | المعيار الرسمي والوحيد الآمن، بدون منافذ شبكة. |
| Bridge / CLI ↔ Core | **Named Pipe** (`\\.\pipe\vortex-core-<user-SID>`) / Unix Domain Socket على Linux/macOS | **Protobuf** frames (length-delimited) | سريع جداً، مكتوب الأنواع (Typed)، قابل للتطور مع الحفاظ على التوافق. |
| UI ↔ Core | **Tauri IPC** (Commands + Events) | JSON مع أنواع TypeScript مولّدة آلياً (`specta` / `tauri-specta`) | Type-safety من Rust إلى React بدون كتابة يدوية. |

> [!IMPORTANT] **لا نفتح أي منفذ TCP على localhost.** كثير من مديري التحميل يفتحون خادماً محلياً (مثلاً على المنفذ 9614)، وهذا سطح هجوم: أي موقع ويب خبيث يمكنه محاولة إرسال طلبات إليه. الـ Named Pipe مقيّد بـ **ACL لمستخدم Windows الحالي فقط**.

### 14.2 تصميم البروتوكول

- **Envelope موحّد:** `{ v, id, replyTo, traceId, timestampMs, type, payload }` على قناة JSON (وما يقابله في Protobuf وفق [Protocol-Spec.md](./Protocol-Spec.md)) — الإصدار `v` ومعرّف التتبع `traceId` إلزاميان.
- **مصافحة (Handshake):** أول رسالة تتبادل الإصدارات والقدرات (`capabilities: ["handoff", "media", "link-refresh", "diag-dump"]`) — **Capability Negotiation** يضمن عمل إضافة قديمة مع برنامج جديد والعكس.
- **أنماط الرسائل:** Request/Response (مع `id` للربط) + Events (Server Push) للتقدم والإشعارات.
- **قواعد التطور:** إضافة حقول = مسموح. حذف/تغيير معنى حقل = ممنوع (يتطلب `v` جديد). نفس قواعد Google لـ Protobuf.
- **التحقق:** كل رسالة واردة تُتحقق من مخططها (Schema Validation) وحدودها (حجم، طول URL، عدد Headers) قبل المعالجة.

### 14.3 تدفق كامل: من نقرة في المتصفح إلى ملف على القرص (Probe-Before-Commit)

```mermaid
sequenceDiagram
    autonumber
    participant U as User
    participant B as Browser (Brave)
    participant E as Extension
    participant BR as vortex-bridge
    participant C as Vortex Core
    participant UI as Add-Download Dialog
    participant S as Remote Server

    U->>B: Click download link
    B->>E: downloads.onDeterminingFilename(item) [live TCP stream stays open!]
    E->>E: should_capture()? yes -> return true (hold suggest() with 2s SafeSuggestGuard)
    E->>E: collect cookies + CHIPS partitionKey, referrer, UA
    E->>BR: handoff (Native Messaging, 2.0s budget)
    BR->>C: Handoff over Named Pipe (launch Core if not running)
    C->>S: Probe: GET Range bytes=0- (Accept-Encoding: identity)
    alt 206/200 OK (Transferable & browser <80% done)
        S-->>C: 206 + Content-Range + headers
        C-->>BR: HandoffAck (accepted = true)
        BR-->>E: HandoffAck (accepted = true)
        E->>B: downloads.cancel + erase
        C->>UI: Show dialog (name, size, category, folder)
        Note over C,S: Probe keeps streaming into 16 MB RAM buffer (0ms wasted!)
        U->>UI: Start Download (Enter)
        C->>S: open N-1 workers (adaptive bounded chunk leases)
        S-->>C: parallel byte streams
        C->>C: sparse positional IOCP write, non-blocking epoch checkpoint (128 MiB/4s or cfg interval), pre-rename verify
        C->>U: Toast notification: Completed (Open / Open folder)
    else 403/410 WAF JA4 Lock or Single-Use Token OR Core Timeout
        C-->>BR: HandoffAck (fallback_to_browser = true)
        BR-->>E: fallback_to_browser = true
        E->>B: suggest() -> Browser continues on ORIGINAL open TCP stream!
    end
```

> [!TIP] **صفر تأخير فعلي (0ms Effective Start):** بينما يأخذ تشغيل نافذة WebView2 الباردة ~300–450ms، يكون اتصال الاستكشاف قد بدأ بالفعل ضخ أول 16 MB في الذاكرة منذ اللحظة صفر! وعند الضغط على `Enter` تندفع هذه البايتات للقرص فوراً مع فتح باقي الاتصالات.

---

## 15. الواجهة وتجربة المستخدم (UI/UX)

### 15.1 فلسفة التصميم

| المبدأ | التطبيق |
|---|---|
| **بساطة IDM — بمظهر 2026** | نفس النموذج الذهني الذي يعرفه الملايين (قائمة + أزرار + تصنيفات)، بتصميم حديث. |
| **Zero-Config** | يعمل بشكل ممتاز بدون فتح الإعدادات إطلاقاً. |
| **Progressive Disclosure** | الخيارات المتقدمة مخفية خلف "خيارات متقدمة" — لا تُربك المبتدئ ولا تحرم المحترف. |
| **Don't Make Me Think** (Steve Krug) | كل زر واضح بأيقونة + نص، لا مصطلحات تقنية في الواجهة الأساسية. |
| **Undo بدل التأكيد** | حذف تحميل من القائمة يُظهر "تم الحذف — تراجع" بدلاً من نافذة "هل أنت متأكد؟" (استثناء: حذف الملف من القرص يطلب تأكيداً). |
| **Nielsen's 10 Heuristics** | مرجع لمراجعة كل شاشة. |
| **الاستجابة الفورية** | كل تفاعل يعطي رد فعل بصري خلال < 100ms. |

### 15.2 لغة التصميم والراحة البصرية (Calm & Eye-Friendly Design System)

- **الإلهام:** **Microsoft Fluent 2 × فلسفة الهدوء البصري (Calm UI مثل Linear وArc)** — واجهة فخمة تريح العين لساعات طويلة بلا أي ازدحام بصري.
- **فضاء ألوان OKLCH المريح للعين:** نتجنب الأسود الفاحم `#000000` على الأبيض الصارخ (الذي يسبب إجهاد العين وظاهرة Halation على شاشات OLED/IPS)، ونستخدم درجات رمادية دافئة ناعمة في الوضعين الفاتح والداكن مع توحيد السطوع الإدراكي عبر **OKLCH**.
- **نقطة تركيز واحدة لكل شاشة (Single Focal Point):** الزر الأساسي فقط يأخذ لون العلامة المشبع؛ الأزرار الثانوية وصفوف التحميل المكتملة تبقى هادئة وتُظهر أزرار الإجراءات الإضافية عند التحويم فقط (**Progressive Action Reveal**).
- **المواد:** خلفية **Mica Alt** / **Acrylic** على Windows 11، زوايا مستديرة 8px، ظلال خفيفة.
- **الخطوط:** `Segoe UI Variable` / `Inter` للإنجليزية — و **`IBM Plex Sans Arabic`** للعربية، مع إلزامية **`tabular-nums`** لكل الأرقام المتغيرة حتى لا تهتز الأعمدة بصرياً أبداً.
- **الألوان الدلالية:** 🔵 جاري — 🟢 مكتمل — 🟡 متوقف / يحتاج انتباه — 🔴 فشل — 🟣 في الطابور (تباين ≥ 4.5:1 WCAG AA).
- **الحركة:** انتقالات `120–220ms` بمنحنيات فيزيائية هادئة، مع احترام `prefers-reduced-motion`.

### 15.3 النافذة الرئيسية

```text
┌──────────────────────────────────────────────────────────────────────────────────────┐
│ 🌀 Vortex                                         🔍 ابحث في التحميلات...    ─  ☐  ✕ │
├──────────────────────────────────────────────────────────────────────────────────────┤
│ [＋ إضافة رابط]  [▶ استئناف]  [⏸ إيقاف]  [⏹ إيقاف الكل]  [🗑 حذف]  [⏰ جدولة]  [⚙]     │
├────────────────┬─────────────────────────────────────────────────────────────────────┤
│ 📥 الكل   (128) │  الاسم                        الحجم     التقدم            السرعة   المتبقي│
│ ⬇ جاري     (3) │  ───────────────────────────────────────────────────────────────────│
│ ✅ مكتمل  (120) │  🎬 Movie.2026.1080p.mkv      4.2 GB   ███████░░░ 72%   18.4 MB/s  1:04 │
│ ⏸ متوقف    (2) │  📦 ubuntu-26.04.iso          5.1 GB   ███░░░░░░░ 31%   22.1 MB/s  2:43 │
│ ❌ فشل      (1) │  🎵 Podcast-Ep-42.mp3         86 MB    ██████████ ✓     —          —    │
│ ─────────────  │  📄 Report.pdf                2.3 MB   ⏸ متوقف          —          —    │
│ 📁 التصنيفات    │  ⚙ setup-tool.exe             120 MB   ❌ انتهى الرابط [🔄 تحديث الرابط]  │
│   🎬 فيديو      │                                                                     │
│   🎵 صوتيات     │                                                                     │
│   📦 مضغوطات    │                                                                     │
│   ⚙ برامج       │                                                                     │
│   📄 مستندات    │                                                                     │
│   🖼 صور        │                                                                     │
│ ─────────────  │                                                                     │
│ 🗂 الطوابير     │                                                                     │
│   ▸ الرئيسي     │                                                                     │
│   ▸ الليلي 🌙   │                                                                     │
├────────────────┴─────────────────────────────────────────────────────────────────────┤
│ ⬇ 40.5 MB/s   ⬆ 0.1 MB/s   │  3 نشط · 2 في الطابور   │  💾 مساحة حرة: 412 GB            │
└──────────────────────────────────────────────────────────────────────────────────────┘
```

**تفاصيل:**
- **قائمة افتراضية (Virtualized List):** ترسم فقط الصفوف الظاهرة → سلاسة كاملة مع 100,000 عنصر.
- **سحب وإفلات (Drag & Drop):** اسحب رابطاً أو ملف `.txt` به روابط أو ملف `.torrent` إلى النافذة.
- **نقرة مزدوجة** على مكتمل = فتح الملف؛ على جاري = نافذة التقدم.
- **قائمة النقر الأيمن:** فتح، فتح المجلد، نسخ الرابط، تحديث الرابط، إعادة التحميل، التحقق من Hash، نقل لطابور، خصائص.
- **اختصارات لوحة المفاتيح:** `Ctrl+N` إضافة رابط، `Space` إيقاف/استئناف، `Del` حذف، `Ctrl+F` بحث، `Ctrl+,` إعدادات.
- **دعم RTL كامل:** الواجهة تنعكس بالكامل في العربية (باستخدام CSS Logical Properties: `margin-inline-start` بدل `margin-left`).

### 15.4 نافذة "إضافة تحميل" (تظهر عند الالتقاط من المتصفح)

```text
┌──────────────────────────────────────────────────────────┐
│ 🌀 تحميل جديد                                          ✕ │
├──────────────────────────────────────────────────────────┤
│  📦  ubuntu-26.04-desktop-amd64.iso                       │
│      releases.ubuntu.com  ·  5.1 GB  ·  ✅ يدعم الاستكمال  │
│                                                          │
│  التصنيف:   [ 📦 مضغوطات         ▾ ]                      │
│  حفظ في:   [ D:\Downloads\Compressed          ] [📂]     │
│  الاسم:    [ ubuntu-26.04-desktop-amd64.iso    ]         │
│                                                          │
│  ▸ خيارات متقدمة (الطابور، التحقق من Hash، بيانات الدخول) │
│                                                          │
│  ☐ تذكّر هذا المسار لهذا التصنيف                          │
│                                                          │
│        [ لاحقاً (أضف للطابور) ]   [ ⬇ ابدأ التحميل ]      │
└──────────────────────────────────────────────────────────┘
```

- **الزر الأساسي مُبرز** ويعمل بـ `Enter` مباشرة — في الحالة المعتادة يكفي ضغطة واحدة.
- خيار "**لا تسألني مجدداً، ابدأ التحميل مباشرة**" للمستخدمين المتقدمين.
- إذا كان الملف موجوداً مسبقاً: تنبيه ذكي مع خيارات (استبدال / إعادة تسمية تلقائية / فتح الموجود).

### 15.5 نافذة التقدم (مع شريط الأجزاء الشهير)

```text
┌──────────────────────────────────────────────────────────┐
│ 🎬 Movie.2026.1080p.mkv                         ─  ✕     │
├──────────────────────────────────────────────────────────┤
│  ████████████████████████████░░░░░░░░░░░  72.4%          │
│  3.04 GB من 4.20 GB                                       │
│                                                          │
│  السرعة:       18.4 MB/s     (أقصى: 24.1 MB/s)            │
│  المتبقي:      1 دقيقة 4 ثوانٍ                             │
│  الاتصالات:    12 نشط  (تكيّفي)                           │
│  الاستكمال:    ✅ مدعوم                                    │
│                                                          │
│  خريطة الأجزاء:                                           │
│  ▓▓▓▓▓▓▓▓▓▓▓▓░▓▓▓▓▓▓▓▓▓░▓▓▓▓▓▓▓▓▓░░▓▓▓▓▓▓▓░▓▓▓▓▓▓░░▓▓▓  │
│  (كل لون = اتصال، الرمادي = متبقي — يتحرك مباشرة)         │
│                                                          │
│  📈 [رسم بياني صغير للسرعة خلال آخر 60 ثانية]              │
│                                                          │
│  ☐ إيقاف تشغيل الجهاز عند الانتهاء                        │
│  [ ⏸ إيقاف مؤقت ]  [ ⚡ تحديد السرعة ]  [ ✕ إلغاء ]        │
└──────────────────────────────────────────────────────────┘
```

- شريط الأجزاء يُرسم على **Canvas** (وليس عناصر DOM) لأداء ممتاز.
- يمكن **تصغير** النافذة إلى شريط صغير عائم أو إخفاؤها تماماً.

### 15.6 عناصر أخرى في الواجهة

| العنصر | الوصف |
|---|---|
| **أيقونة الـ Tray** | تعرض السرعة الكلية عند المرور، قائمة سريعة (إيقاف الكل، تحديد السرعة، فتح المجلد)، ونقطة ملونة عند وجود تحميل نشط. |
| **إشعارات Windows الأصلية** | "اكتمل التحميل" مع أزرار **[فتح]** و**[فتح المجلد]** مباشرة في الإشعار. |
| **مراقبة الحافظة** | عند نسخ رابط ملف مباشر أو فيديو YouTube / HLS / DASH، يظهر شريط هادئ غير مقاطع (`ClipboardBanner.tsx` بـ OKLCH وLogical Properties عبر `vortex://clipboard-url-detected` و`autoStart: false` دائماً) بأزرار **[إضافة تحميل]** (يملأ نافذة إضافة التحميل) و**[تجاهل]**، مع مفتاح تفعيل/إيقاف فوري في `SettingsModal.tsx` (`clipboard_monitor_enabled`، مُفعّل افتراضياً). |
| **معالج الترحيب (Onboarding)** | 3 خطوات فقط: ① اختر مجلد التحميل ② ثبّت الإضافة (زر يفتح المتجر مباشرة مع اكتشاف المتصفحات المثبتة) ③ جاهز! |
| **الإعدادات** | مقسمة لـ: عام · التحميل · الاتصال والسرعة · المتصفح · التصنيفات · الطوابير · المظهر · متقدم — مع **بحث داخل الإعدادات**. |
| **الحالات الفارغة (Empty States)** | رسم توضيحي جميل + "اسحب رابطاً هنا أو حمّل من متصفحك" بدلاً من شاشة فارغة. |
| **نافذة التحميل المجمّع** | لصق عدة روابط أو نمط (`file[001-100].jpg`) لتحميل دفعة واحدة. |
| **نافذة تحميل فيديو يوتيوب والمنصات** | صورة مصغّرة أنيقة + بطاقات جودة واضحة بنقرة واحدة (`4K 60fps`، `1080p60`، `720p`، `MP3 صوت نقي`) + اختيار الترجمة (عربي/إنجليزي) + دعم قوائم التشغيل الكاملة! |

```text
┌──────────────────────────────────────────────────────────────────┐
│ 🌀 تحميل فيديو — YouTube                                      ✕ │
├──────────────────────────────────────────────────────────────────┤
│  ┌──────────────┐  System Design Deep Dive (2026)                │
│  │  🎬 24:18    │  قناة التقنية · 4K HDR متاح · يدعم الفصول      │
│  └──────────────┘                                                │
│  اختر الجودة:                                                    │
│   (●) 🌟 4K Ultra HD (2160p60 · AV1)             1.42 GB         │
│   ( )    Full HD (1080p60 · VP9)                   410 MB        │
│   ( )    HD (720p · H.264 — متوافق مع كل الأجهزة)  185 MB        │
│   ( ) 🎵 صوت فقط — MP3 / M4A (320 kbps)             28 MB        │
│                                                                  │
│  الترجمة: [ ☑ العربية + الإنجليزية (مدمجة) ▾ ]  حفظ في: [📂 الفيديو]│
│                                                                  │
│              [ أضف للطابور ]        [ ⬇ ابدأ التحميل الفائق ]     │
└──────────────────────────────────────────────────────────────────┘
```

### 15.7 إتاحة الوصول (Accessibility) والتدويل (i18n)

- **WCAG 2.2 AA:** تنقل كامل بلوحة المفاتيح، مؤشر تركيز واضح، دعم قارئ الشاشة (Narrator / NVDA) عبر ARIA الذي يُترجمه WebView2 إلى UI Automation.
- **i18n:** مكتبة `i18next` مع **ICU MessageFormat** لدعم صيغ الجمع العربية المعقدة (ملف واحد، ملفان، 3 ملفات، 11 ملفاً...).
- **اللغات عند الإطلاق:** العربية والإنجليزية، مع منصة ترجمة مجتمعية (مثل **Weblate**) لباقي اللغات.
- **الأرقام والتواريخ:** حسب إعدادات المستخدم (`Intl` APIs) — أرقام عربية أو هندية حسب التفضيل.

### 15.8 تدفق المستخدم الأساسي

```mermaid
flowchart LR
    A["Install (one click, no admin)"] --> B["Onboarding: folder + extension"]
    B --> C["Browse web normally"]
    C --> D["Click any download link or video button"]
    D --> E["Vortex dialog: press Enter"]
    E --> F["Fast multi-connection download"]
    F --> G["Notification: Open / Open folder"]
```


---

## 16. حزمة التقنيات (Tech Stack)

### 16.1 الجدول الكامل

| الطبقة | التقنية | البديل الذي رفضناه | سبب الاختيار |
|---|---|---|---|
| **لغة المحرك** | **Rust (Edition 2024)** | C++, Go, C# | أداء C++ مع **أمان ذاكرة مضمون** وقت الترجمة. Microsoft تعيد كتابة أجزاء من Windows بـ Rust، وGoogle تستخدمه في Android وChrome. Go: الـ GC يسبب توقفات واستهلاك ذاكرة أعلى. C#: Runtime أثقل. |
| **Async Runtime** | **Tokio** | async-std, smol | المعيار الفعلي في Rust، ناضج، يستخدمه AWS وDiscord وCloudflare. |
| **HTTP** | **hyper 1.x** (`http1` + High-BDP `http2` بـ `.adaptive_window(false)`) + `hyper-util` | reqwest (فقط) | تحكم كامل في نوافذ التدفق (`16/64 MiB` لـ H2 مع تعطيل `adaptive_window` لمنع طمسها، و`512 KiB` Read Buf لـ H1.1) واتصالات Keep-Alive المتعددة و`RST_STREAM`. |
| **TLS** | **rustls** (`ring` crypto provider + `rustls-platform-verifier` + `ALPN: ["h2", "http/1.1"]`) | OpenSSL | آمن ذاكرياً 100%، أسرع في الـ Handshake مع تذاكر جلسات TLS 1.3، يستخدم مخزن شهادات النظام، ولا يعتمد على DLL خارجية. |
| **HTTP/3** | **quinn** + **h3** *(Phase 3)* | — | تنفيذ QUIC الأنضج في Rust. |
| **DNS** | **hickory-resolver** + **`TransportPool`** (`crates/vortex-net/src/connector/`) | resolver النظام وحده | Cache، Happy Eyeballs v2، فحص `TH-26` SSRF/DNS-Rebinding على مستوى المقبس، وDoH لاحقاً `(Phase 3)`. |
| **قاعدة البيانات** | **SQLite** عبر **rusqlite** (`WAL` + ترحيلات SQL مدمجة مرقّمة في `vortex-storage`) | sled, RocksDB, JSON files | موثوقية مثبتة، نسخ احتياطي آلي قبل الترحيل، وفحص `PRAGMA quick_check` مع صفر اعتماديات ترحيل خارجية زائدة. |
| **التسلسل (Serialization)** | **serde** + **prost** (Protobuf v3) + **`JsonObj`** codecs في `vortex-ipc` | — | المعيار في Rust، مع إلغاء تضخم المونومورفيك لإبقاء `vortex-bridge.exe` عند `718 KB`. |
| **الـ Logging** | **tracing** + `tracing-subscriber` + **`SizeRotatingFile`** (`rotation/`) و**`sink_worker/`** المخصصان | log, env_logger | Logs منظمة (JSONL)، تدوير آمن ضد الأعطال (`10 MiB × 5`)، `< 2 MiB` `FlightRecorder`، وتصفير أسرار كامل بدون اعتماديات تدوير خارجية. |
| **الأخطاء** | **thiserror** + عقد `VortexError` / `ApiError` الموحّد (`vortex-error`) في كل الحزم والتطبيقات | أخطاء نصية غير مصنفة | أخطاء مكتوبة الأنواع مع `29` كود `VTX-*` ثابت و`16` إجراء مقترح عبر كل الطبقات والتطبيقات. |
| **الهاشات** | **blake3**, **sha2**, **sha1**, **md-5** (`ring` للتحقق داخل `vortex-media`) | — | سرعة SIMD/Rayon + توافق كامل مع `Repr-Digest` و`SHA256SUMS` و`.b3sum`. |
| **الإطار المكتبي** | **Tauri 2** | Electron, WinUI 3, Qt, Flutter | **Electron:** 150MB+ RAM و100MB حجم. **WinUI 3:** Windows فقط وتطويره أبطأ. **Qt:** C++ وتعقيد ترخيص. **Flutter Desktop:** أقل نضجاً في تكامل النظام. **Tauri 2:** مثبّت NSIS فعلي **`7.71 MiB`** ومثبّت WiX MSI (No-UAC وقت الترجمة `ALLUSERS=2`/`MSIINSTALLPERUSER=1`) **`11.01 MiB`** (`< 15 MiB` CI gate)، ذاكرة قليلة، Rust أصلي، وأمان (`Capabilities` + قفل `on_navigation` الدقيق). |
| **إطار الواجهة** | **React 19 + TypeScript (strict)** | Svelte, Vue | أكبر منظومة مكتبات وأدوات، توظيف أسهل للمساهمين، وأداء ممتاز مع حزمة إنتاجية مدمجة **`176.06 KiB`** مضغوطة (`< 200 KiB` CI gate). |
| **أداة البناء** | **Vite 7** | Webpack | سرعة تطوير فائقة (HMR) وإصدار موحد عبر الواجهة والإضافة. |
| **التنسيق والأيقونات** | **Zero-Runtime OKLCH Design Tokens (`packages/design-tokens`) + Vanilla CSS Logical Properties + `lucide-react`** | Tailwind, CSS-in-JS أو مكتبات UI متضخمة | صفر تكلفة وقت تشغيل، دعم عربي RTL أصيل 100% مفروض بـ ESLint + `scripts/check-css-logical.mjs`، شعار `VortexLogo` شعاعي، وحجم حزمة `< 200 KiB`. |
| **مكونات الواجهة** | **مكونات Vortex الأصلية المتوافقة مع WCAG 2.2 AA (`axe-core` verified)** | MUI, مكتبات ثقيلة تفرض شكلاً عاماً | تحكم بصري وهندسي كامل (`Edge-to-Edge Mica`, `SmartConfirmModal`, `LiveInspectorDrawer`, `ClipboardBanner`, `LinkRefreshPanel`) بصفر مخالفات وصول. |
| **إدارة الحالة** | **Zustand** (حالة العميل) + اشتراكات أحداث Tauri وطابور السحب المتماثل | Redux | بسيط، أداء ممتاز، Selectors دقيقة تمنع إعادة الرسم غير الضرورية. |
| **القوائم الطويلة** | **TanStack Virtual** | — | Virtualization بـ 60 FPS ثابتة لـ 10,000+ عنصر. |
| **الحركة** | **GPU-Accelerated CSS Transitions (`transform` / `opacity`)** | مكتبات JS ثقيلة للحركة | سلاسة 60 FPS بدون حمل على الخيط الرئيسي مع احترام `prefers-reduced-motion`. |
| **الرسوم البيانية** | **HTML5 `<canvas>` مخصص بدقة `devicePixelRatio`** (`512-bin` + `SpeedSparkline`) | Chart.js | أخف وأسرع بمراحل للرسوم اللحظية في شريط الأجزاء وكبسولة السرعة. |
| **أنواع مشتركة Rust→TS** | **specta / tauri-specta** (`SafeJsUint` `0..=2^53-1` + `AssertExact` + بوابة فحص CI) | كتابة يدوية | يستحيل انحراف العقد بين Rust وTypeScript (`generated.ts` مولّد آلياً ومفحوص في CI). |
| **الإضافة** | **WXT** + TypeScript (Vanilla DOM خالص بدون إطارات واجهة ثقيلة؛ هدفا `chrome-mv3` `194.27 KiB` و`firefox-mv3` `196.15 KiB`) | Plasmo, يدوي | يدعم Chromium MV3 وFirefox MV3 من كود واحد مع إزالة `firefox-capture.ts` بـ Tree-Shaking في بناء Chrome وبقاء الحزمتين `< 200 KiB`. |
| **CLI** | **clap** *(Phase 3)* | — | المعيار لأداة `apps/cli` (`vortex-cli`) المخططة في Phase 3. |
| **الوسائط** | محللات Rust أصلية لـ HLS/DASH (`vortex-media`: `quick-xml` + `aes`/`cbc` مع `zeroize`) + **`yt-dlp`** & **`FFmpeg-min`** (Managed On-Demand Sidecars وفق `ADR-020` و`tools/ffmpeg-min-build/`) | مكتبات `m3u8-rs`/`dash-mpd` الثقيلة أو بناء FFmpeg مدمج في المثبّت | صفر تضخم HTTP/OpenSSL + تنزيل أدوات الوسائط عند الطلب بتحقق مزدوج (`Ed25519` بمفتاح حقيقي مثبت + `SHA-256`) وبناء GPLv3 مصغّر قابل لإعادة الإنتاج بدون `non-free` للحفاظ على حجم المثبّت `< 15 MiB`. |
| **التورنت** | **librqbit** *(Phase 4)* | libtorrent (C++) | Rust أصلي، حديث — مخطط للمرحلة 4 (`v2.0`). |
| **الإضافات (Plugins)** | **wasmtime** (WebAssembly Component Model) *(Phase 3)* | Lua, DLLs | Sandbox حقيقي، أمان، لغات متعددة — مخطط للمرحلة 3 (`v1.x`). |
| **التثبيت** | **WiX (`installer/windows/main.wxs` No-UAC MSI)** + **NSIS** | Inno Setup | MSI للشركات وPer-User No-UAC وقت الترجمة (قابل للتوقيع دون تعديل لاحق)، وNSIS للمستخدم العادي. |
| **التحديث التلقائي** | **tauri-plugin-updater** (توقيع Ed25519) *(Stage PR-4 / P2-T22)* | Squirrel | تحديثات موقّعة مع قنوات `Nightly`/`Beta`/`Stable` في `Stage PR-4`. |
| **بيانات الاعتماد** | **Win32 DPAPI مباشر (`windows-sys` في `vortex-storage/src/secrets.rs`، مربوط بالأصل `TH-28`)**؛ Keychain / Secret Service *(Phase 4)* | تخزين نصي أو أغلفة غير محكمة | صفر اعتماديات خارجية مكررة، تصفير ذاكرة فوري (`Zeroizing`)، وعزل أصل صارم. |
| **مخصّص الذاكرة (Global Allocator)** | **`mimalloc`** (من Microsoft Research) | مخصص النظام الافتراضي | تسريع 15–30% في التخصيص متوازي الخيوط وتقليل تشظي الذاكرة في المسار الساخن. |
| **مقابس الشبكة والبحث النصي** | **`socket2`** + **`nucleo-matcher`** (Rust SIMD) + **`aho-corasick.ts`** (TypeScript typed-array DFA في الإضافة) | خوارزميات غير مسرّعة أو بطيئة | ضبط `TCP_NODELAY` الدقيق، بحث ضبابي SIMD في الـ Core، ومسح خطي `O(n + matches)` في إضافة المتصفح. |
| **أداة المهام** | **just** + **pnpm workspaces** + **cargo workspaces** (`lto="thin"`, `panic="unwind"`) | Make, npm | بناء سريع مع الحفاظ على `panic="unwind"` لضمان عمل عزل الـ Actors (`JoinError::is_panic`). |

### 16.2 متطلبات التشغيل

- **Windows 10 (1809+) / Windows 11** — x64 و ARM64 (أجهزة Snapdragon الجديدة).
- **WebView2 Runtime** (مثبت مسبقاً في Windows 11 وأغلب Windows 10؛ المُثبّت يضيفه عند الحاجة).
- لاحقاً: **macOS 12+** (Universal: Intel + Apple Silicon)، **Linux** (AppImage، deb، rpm، Flatpak).

---

## 17. الأمان والخصوصية

### 17.1 نمذجة التهديدات (STRIDE)

| التهديد | السيناريو | الحماية |
|---|---|---|
| **S**poofing | موقع/إضافة خبيثة تنتحل إضافة Vortex | `allowed_origins` في Native Host، Named Pipe بـ ACL للمستخدم الحالي، لا منافذ TCP. |
| **T**ampering | تعديل ملف التحديث أثناء النقل | توقيع Ed25519 لكل تحديث + HTTPS + Pinning لمفتاح التوقيع داخل البرنامج. |
| **R**epudiation | — | سجل أحداث محلي لكل تحميل (للتشخيص). |
| **I**nformation Disclosure | تسريب الكوكيز وكلمات المرور | تشفير DPAPI، عدم كتابتها في الـ Logs أبداً (Redaction تلقائي)، لا Telemetry. |
| **D**enial of Service | رسائل ضخمة/مشوهة من الإضافة | حدود حجم صارمة، Schema validation، Fuzzing. |
| **E**levation of Privilege | Path Traversal يكتب في `C:\Windows` | Sanitization للمسارات، التحقق أن المسار النهائي داخل المجلد المسموح، **البرنامج لا يعمل كـ Admin أبداً**. |

### 17.2 ضوابط أمنية إضافية

- **أمان الذاكرة وتصفير الأسرار:** Rust يمنع Buffer Overflows وUse-After-Free (المسؤولة عن ~70% من الثغرات الحرجة حسب Microsoft وGoogle). استخدام `unsafe` ممنوع إلا بمراجعة خاصة وتعليق تبرير (`// SAFETY:`). كما نستخدم `secrecy` و`zeroize` لحفظ الكوكيز وكلمات المرور ومفاتيح البروكسي بحيث تُمسح من الذاكرة (Zeroized) فور انتهاء استخدامها ولا تُطبع أبداً في `Debug`/`Display`.
- **الحماية الشاملة على مستوى المقبس من `SSRF` و`DNS Rebinding` و`FTP Bounce` و`UNC / NTLM Leak` (`TH-03`, `TH-04`, `TH-26`):** قائمة بيضاء صارمة لبروتوكولات التحميل (`http`, `https`, `ftp`, `ftps`، مع إبقاء فتح المتصفح الخارجي `ShellExecuteW` محصوراً بـ `http`/`https` فقط) ورفض قاطع لـ `file://` و`javascript:` و`data:` ومسارات الشبكة `\\server\share`، مع فحص كل عنوان IP محلول عبر المصنف الموحد `vortex_domain::is_forbidden_ssrf_ip` داخل `vortex-net` و`vortex-proto-ftp` مباشرةً قبل `TcpStream::connect` لمنع الاستهداف المباشر للعناوين المحلية/السحابية (`127.0.0.1`, `169.254.169.254`, RFC1918) وهجمات `DNS Rebinding`، بالإضافة إلى رفض أي عنوان IP مختلف في رد `PASV 227` (`Anti-FTP-Bounce` بكود `VTX-SEC-001`) **قبل** فتح مقبس البيانات، و**ربط الأسرار في DPAPI بالأصل المسجّل (`Origin-Pinned Secret Vault` — `TH-28`)**.
- **درع المواقع الإعلانية والفحص السحري ونواة NTFS (`TH-20` → `TH-25`, `TH-29` → `TH-33`):** فحص أول `512` بايت في الذاكرة لكشف صفحات الـ HTML الخادعة والملفات التنفيذية المتنكرة والاختصارات المسلحة (`.lnk`, `.chm`, `ClickOnce`, `.svg` الملغمة) وتطهير محارف `RTLO` (`TH-21`, `TH-30`)، وحارس عواصف الإعلانات وقفل `350ms` (`TH-20`)، وحماية نواة الملفات بـ `FILE_FLAG_OPEN_REPARSE_POINT` و`GetFinalPathNameByHandleW` ضد هجمات `Symlink/Junction TOCTOU` (`TH-29`)، وصلاحيات مجلد `%LOCALAPPDATA%\Vortex` الحصرية للمستخدم الحالي (`TH-31`)، ومحدد معدل أنبوب IPC بـ `100 msg/s` (`TH-32`)، وقفل تصفح `WebView2` على `tauri.localhost` فقط (`TH-33` — انظر [Cybersecurity-Layers-And-Misuse-Prevention-Spec.md](./Cybersecurity-Layers-And-Misuse-Prevention-Spec.md)).
- **حماية مراقبة الحافظة (Clipboard Hygiene — `ADR-019` / `P2-T15`):** مسح سريع عبر `GetClipboardSequenceNumber()` وقراءة محدودة (`<= 8 KiB` UTF-16 في `SecretString` مصفّر مع حراس RAII `CloseClipboard` و`GlobalUnlock`) بعد بوابة فحص إلزامية قبل `GetClipboardData(CF_UNICODETEXT)` تحجب فوراً صيغ استثناء مديري كلمات المرور (`ExcludeClipboardContentFromMonitorProcessing` و`ClipboardViewerIgnore` و`CanIncludeInClipboardHistory` عند `0`/فارغ/`< 4B`)، ومنع تكرار في الذاكرة ببصمات `blake3::keyed_hash` بمفتاح عشوائي (`64` عنصراً / `120s` TTL عبر `Clock` دون حفظ أي نص خام أو تسجيله في السجلات)، مع تطبيق `TH-03` و`TH-26` وحظر `localhost`/`.local`/`user:pass@` و`excluded_hosts` (`crates/vortex-domain/src/clipboard.rs`، `crates/vortex-platform/src/clipboard.rs`، `crates/vortex-application/src/clipboard_monitor.rs`). |
- **حماية فك الضغط التلقائي (v1.x — Anti Zip-Slip & Decompression Bombs):** رفض المسارات الخارجة عن مجلد الهدف والروابط الرمزية (Symlinks) داخل الأرشيف، وفرض حدود على نسبة الضغط والحجم الكلي وعدد الملفات.
- **عزل العمليات الجانبية ومنع حقن الأوامر (`TH-19`):** استدعاء `yt-dlp` و`FFmpeg` مباشرةً عبر `std::process::Command` (**ممنوع منعاً باتاً المرور عبر `cmd.exe /c` أو `powershell`**)، مع تمرير `--no-exec --no-config-locations --ignore-config --` قبل أي رابط، والتحقق المزدوج من توقيع `Ed25519` وبصمة `SHA-256` قبل التشغيل والتحديث.
- **سياسة أمان الواجهة (CSP):** صارمة في Tauri — لا تحميل لأي سكربت خارجي، لا `eval`.
- **Tauri Capabilities:** الواجهة لا تستطيع إلا استدعاء الأوامر المصرّح بها صراحة.
- **Mark-of-the-Web + فحص مضاد الفيروسات:** استدعاء **`IAttachmentExecute`** على Windows بعد اكتمال التحميل — يُشغّل Windows Defender أو أي مضاد فيروسات مثبت (نفس ما تفعله المتصفحات).
- **توقيع الكود:** كل ملف `.exe` و`.msi` موقّع (عبر **Azure Trusted Signing** أو شهادة OV/EV) — يقلل تحذيرات SmartScreen وإنذارات مضاد الفيروسات الكاذبة.
- **سلسلة التوريد (Supply Chain):**
  - `cargo-audit` و`cargo-deny` (ثغرات + تراخيص + مصادر) و`pnpm audit` في كل CI.
  - **SBOM** (CycloneDX) مع كل إصدار.
  - **SLSA Level 3** provenance عبر GitHub Actions + **Sigstore** لتوقيع الـ Artifacts.
  - Dependabot/Renovate لتحديث الاعتماديات.
  - Lockfiles إلزامية ومراجعة أي اعتمادية جديدة.
- **سياسة الإفصاح الأمني:** ملف `SECURITY.md` وقناة خاصة للإبلاغ عن الثغرات.

### 17.3 الخصوصية

- **صفر Telemetry افتراضياً.** لا إحصاءات، لا تتبع، لا إعلانات — أبداً.
- تقارير الأعطال (Crash Reports) **اختيارية** (Opt-in)، تُعرض على المستخدم قبل الإرسال، ومنظفة من المسارات الشخصية والروابط.
- التحقق من التحديثات هو الاتصال الوحيد بخوادمنا (ويمكن إيقافه).
- وضع **Portable** يحفظ كل شيء بجوار البرنامج (للـ USB).

---

## 18. الأداء (Performance Budgets)

| المقياس | الميزانية | كيف نحققها |
|---|---|---|
| Cold Start (Core + Tray جاهز) | < 300ms | Core بدون WebView عند البدء، `mimalloc`، تحميل كسول (Lazy). |
| بدء تدفق التحميل الفعلي بعد نقرة المتصفح | **0ms إهدار** | الـ Probe يبدأ الضخ في مخزن RAM (`16 MiB`) بالتوازي مع فتح النافذة. |
| ظهور نافذة "إضافة تحميل" | **< 80ms (Warm)** / **< 450ms (Cold WebView2)** | حزمة خفيفة جداً، مع خيار "الوضع الفوري" الاختياري لإبقاء WebView دافئاً للأجهزة ذات الذاكرة الكبيرة. |
| فتح النافذة الرئيسية | < 400ms | Code Splitting، حجم JS < 250KB مضغوط. |
| ذاكرة Idle (النافذة مغلقة وWebView2 مدمَّر) | < 45MB نموذجياً (سقف < 60MB) | تدمير WebView عند الإغلاق، Core بـ Rust (~15–25MB). |
| معالج أثناء 1 Gbps | < 5% | Zero-copy `Bytes` (`AlignedSlabPool`)، `FSCTL_SET_SPARSE` + `IocpDispatcher`، كتابات مجمّعة `2 MiB` بمحاذاة `4 KiB`، تثبيت خلفي غير حاجب (`128 MiB/4s` أو `checkpoint_interval_secs` الافتراضي `20s`)، وSIMD للهاشات. |
| ذاكرة لكل تحميل نشط | < 8MB | قنوات محدودة، Slab Pool ثابت السعة. |
| أقصى سرعة مدعومة | ≥ 10 Gbps | اختبارات Benchmark على Loopback وشبكات 10GbE مع الحفاظ على Windows TCP Auto-Tuning. |
| تحديثات الواجهة | ≤ 10Hz | Throttling + Delta Updates + العناصر الظاهرة فقط + Canvas. |

**الأدوات:** `criterion` (Benchmarks دقيقة)، `cargo flamegraph` / **Windows Performance Analyzer (WPA)** / **Tracy** للتحليل، **Chrome DevTools Performance** للواجهة، ومقارنة أداء تلقائية في CI تمنع أي تراجع > 5% (**Performance Regression Gate**).

---

## 19. استراتيجية الاختبار والجودة

### 19.1 هرم الاختبارات

```mermaid
flowchart TB
    E2E["E2E Tests (~5%): Playwright for Extension, WebDriver for Tauri app"]
    INT["Integration Tests (~20%): engine against Vortex Test Lab server"]
    UNIT["Unit + Property-based Tests (~75%): domain, segmentation, parsers"]
    E2E --- INT --- UNIT
```

| النوع | الأدوات | ماذا نختبر |
|---|---|---|
| **Unit Tests** | `cargo test` / `cargo-nextest`، **Vitest** للـ TS | منطق النطاق، آلة الحالات، المحللات، مكونات React. |
| **Property-Based Testing** | **proptest** | خصائص يجب أن تصح دائماً: "اتحاد كل الأجزاء = الملف كاملاً بلا تداخل ولا فجوات"، "أي تسلسل من Split/Complete/Pause/Resume يحافظ على صحة SegmentMap". |
| **Integration Tests** | **Vortex Test Lab** (خادم اختبار مخصص) | سيناريوهات شبكة حقيقية (انظر أدناه). |
| **Fuzzing** | **cargo-fuzz** (libFuzzer) + OSS-Fuzz لاحقاً | محلل `Content-Disposition`، `Content-Range`، m3u8، mpd، رسائل IPC، Metalink. |
| **Chaos / Network Emulation** | **Toxiproxy**، Windows `clumsy` | زمن استجابة عالٍ، فقد حزم، انقطاعات، بطء متغير. |
| **Crash-Safety Tests** | قتل العملية عشوائياً (`kill -9`) أثناء التحميل آلاف المرات | التحقق أن الاستكمال ينتج دائماً ملفاً مطابقاً بالـ Hash. |
| **Visual Regression** | **Playwright screenshots** / Storybook + Chromatic | عدم تغير الواجهة بشكل غير مقصود (فاتح/داكن/عربي/إنجليزي). |
| **Accessibility Tests** | **axe-core** | مخالفات WCAG تلقائياً في CI. |
| **E2E** | **Playwright** (الإضافة في Chrome حقيقي)، **WebdriverIO + tauri-driver** (التطبيق) | التدفق الكامل: نقرة في المتصفح ← ملف مكتمل على القرص. |
| **Mutation Testing** | **cargo-mutants** | قياس جودة الاختبارات نفسها في المكونات الحرجة. |
| **Deterministic Time & Fault Injection** | سمة **`Clock` Trait** (`FakeClock`) + **Failpoints** (feature-gated) | اختبار Backoff والجدولة ومحدد السرعة في أجزاء من الثانية بحتمية 100%، وحقن أعطال دقيقة (بين `Flush` و`COMMIT`، `ENOSPC`، `ERROR_SHARING_VIOLATION`) للتأكد من سلامة كل مسار خطأ. |
| **Secret-Leak & Redaction Tests** | اختبارات آلية على مخرجات `tracing` وملف التشخيص | ضمان عدم تسرب أي Cookie أو Authorization أو Token أو اسم مستخدم في الـ Logs أو حزمة التشخيص. |
| **Architecture Fitness Functions** | فحص آلي في CI (رسم بياني للـ Dependencies + Clippy strict) | منع كسر قاعدة الاعتمادية (DAG)، ومنع `.unwrap()`/`.expect()`/`panic!()` في كود الإنتاج، ومراقبة حجم الملفات التنفيذية. |

### 19.2 Vortex Test Lab — خادم اختبار خاص بنا

خادم Rust صغير يحاكي "أسوأ خوادم الإنترنت":
- خادم لا يدعم Range / يرد `200` بدل `206`.
- تحديد سرعة **لكل اتصال** (لإثبات فائدة التقسيم).
- قطع الاتصالات عشوائياً بعد عدد بايتات عشوائي.
- روابط تنتهي صلاحيتها بعد X ثانية.
- تغيير الملف (ETag) أثناء التحميل.
- سلاسل تحويل (Redirect chains) طويلة ودائرية.
- `Content-Length` خاطئ، Chunked encoding، Gzip رغم طلب identity.
- إرسال **Weak ETag (`W/"..."`)** مع `If-Range`، واختبار **قفل Cloudflare JA4 (`403`)**، و**التوكنات أحادية الاستخدام** التي تحترق من أول طلب، وتحويلات **SSRF Redirect** نحو `127.0.0.1` / `169.254.169.254`.
- أسماء ملفات بترميزات عربية غريبة (RFC 5987 / RFC 2047).
- رد `429` مع `Retry-After`.

### 19.3 معايير الجودة (Quality Gates) في كل Pull Request

- ✅ `cargo fmt` + `cargo clippy -D warnings` (مع `clippy::pedantic` + منع `unwrap_used` و`expect_used` و`panic` و`indexing_slicing` في كود الإنتاج)
- ✅ `eslint` + `prettier` + `tsc --noEmit` (strict)
- ✅ كل الاختبارات تمر على Windows + Linux + macOS (بما فيها اختبارات عدم تسرب الأسرار واختبارات الأعطال)
- ✅ تغطية الكود (Coverage) للـ Domain والمحرك ومعالجة الأخطاء ≥ 90% (عبر `cargo-llvm-cov`)
- ✅ فحص معماري آلي (Architecture Fitness: لا اعتمادية معاكسة بين الطبقات)
- ✅ فحص الاعتماديات والتراخيص (`cargo-audit`, `cargo-deny`, `pnpm audit`)
- ✅ لا تراجع في الأداء (> 5%) أو حجم الـ Binary
- ✅ مراجعة كود من شخص آخر

---

## 20. هيكل المستودع وأسلوب العمل الهندسي

### 20.1 هيكل الـ Monorepo

```
vortex/
├── crates/                        # 12 core Rust libraries (see §6.3; every non-generated file <= 650 Prod LOC)
│   ├── vortex-error/              # api_error.rs, codes.rs, safe_int.rs, sanitize/*, trace_id.rs
│   ├── vortex-observability/      # flight_recorder/*, redaction/*, rotation/*, sink_worker/*, logging.rs, metrics.rs, panic_hook.rs
│   ├── vortex-domain/             # concurrency/*, download/*, queue/*, range_set/*, sanitization/*, security/*, segmentation/*, value_objects/*, clipboard.rs, clock.rs
│   ├── vortex-application/        # clipboard_monitor/*, dto/*, link_refresh/*, ports/*, use_cases/*, config.rs, router.rs
│   ├── vortex-engine/             # actors/*, host_capability/*, rate_limiter/*, scheduler/*, supervisor/*, supervisor_scheduler/*, worker/*
│   ├── vortex-net/                # client/*, connector/*, headers/*, digest.rs, error_classify.rs, metrics.rs, probe_pump.rs, streams.rs
│   ├── vortex-proto-ftp/          # client/*, pool/*, protocol/*, ssrf/*, handshake.rs, tls_session.rs, transport.rs
│   ├── vortex-media/              # catalog/*, dash/*, hls/*, manifest/*, muxer/*, orchestrator/*, port_adapter/*, segment_fetcher/*, stream_catalog/*, toolchain/*, track_transfer/*, ytdlp/*
│   ├── vortex-storage/            # repos/*, config_manager.rs, db*.rs, secrets.rs, sidecar_recovery.rs
│   ├── vortex-io/                 # iocp.rs, iocp_ops.rs, slab.rs, sink.rs, sink_factory.rs, integrity.rs, fs_guard*.rs, space*.rs
│   ├── vortex-ipc/                # json_bridge/*, server/*, validation/*, client.rs, framing.rs, link_refresh_rpc.rs, media_rpc.rs, rate_limit.rs
│   ├── vortex-platform/           # win32/*, clipboard/*, diagnostics/*, motw/*, lifecycle.rs, shutdown_window.rs, self_healing.rs, windows_os.rs
│   └── vortex-plugin-host/        # (Phase 3) WASM plugin host (wasmtime)
├── apps/
│   ├── desktop/                   # Tauri 2 desktop app (`vortex-desktop.exe`)
│   │   ├── src-tauri/             # Composition root: bootstrap/*, commands/*, authz.rs, events.rs, single_instance.rs, tray.rs, webview_policy.rs
│   │   └── ui/                    # React 19 + TS strict front-end (`176.06 KiB` gzipped < `200 KiB`)
│   │       └── src/
│   │           ├── bindings/      # auto-generated Specta types (`generated.ts`), `client.ts`, `errors.ts`, `events.ts`, DEV-only `devMock.ts`
│   │           ├── features/      # capture/, downloads/, progress/, settings/, diagnostics/ (FSD barrels `index.ts` + feature `.css`)
│   │           ├── shared/        # i18n/ (`locales/{en,ar}.ts`), lib/, security/, ui/ (`VortexLogo`, `VtxErrorCard`, `SegmentBarCanvas`, `shared-ui.css`)
│   │           └── styles/        # Modular OKLCH + 100% CSS Logical Properties (`index.css`, `base.css`, `layout.css`, `controls.css`, `badges.css`, `overlays.css`)
│   ├── bridge/                    # Native Messaging host (`vortex-bridge.exe` `701.50 KiB` / `718 KB < 1 MB`, `win32_pipe.rs`)
│   └── cli/                       # (Phase 3) `vortex-cli`
├── assets/                        # Master Kinetic Vortex SVG mark (`vortex-logo.svg`)
├── scripts/                       # `check-css-logical.mjs`, `stage-bridge.ps1`, `verify-installers.ps1` (+ `check-docs-truth.ps1` in `R5-T14`)
├── extension/                     # Dual-target WXT MV3 extension (`chrome-mv3` `194.27 KiB`, `firefox-mv3` `196.15 KiB` < `200 KiB`)
│   ├── public/icon/               # High-DPI extension icons (16..128px)
│   └── src/                       # entrypoints/{background,content,popup,options}, lib/{background-router/*,live-handoff/*,video-pill/*,firefox-capture,aho-corasick,batch-grabber,link-refresh-*}.ts
├── proto/                         # Protobuf v3 schemas (`vortex_ipc.proto`) — single source of truth for IPC
├── packages/                      # Shared TS packages (`@vortex/protocol`, `@vortex/design-tokens`)
├── tests/
│   └── e2e/                       # Real browser + bridge + desktop E2E suite (`brave-and-desktop.e2e.ts`)
├── tools/
│   ├── test-lab/                  # Modular hostile HTTP/1.1 + HTTP/2 server (100% self-tested)
│   ├── bench/                     # Criterion hot-path suites & `mvp_budgets` CI gate
│   ├── arch-check/                # Token-lexed architecture, CI SHA-pin, narrow `unsafe` & `<= 650` Prod LOC gate
│   └── ffmpeg-min-build/          # Reproducible GPLv3-only minimal FFmpeg recipe + `verify-gpl-compliance.ps1` (`P2-T07` / `Wave 3` ✅)
├── installer/                     # `installer/windows/{main.wxs,native-hosts.wxs,nsis-hooks.nsh,com.vortex.bridge.json,com.vortex.bridge.firefox.json}`
├── docs/
│   ├── adr/                                               # Architecture Decision Records (`ADR-001`..`0022` + `README.md`)
│   ├── audit/                                             # Read-only forensic audit archive (`00`..`05`)
│   ├── remediation/                                       # Phase 1.9 root-cause remediation blueprints (`00`..`05`)
│   ├── Creative-UI-And-Brand-Overhaul-Spec.md             # Brand, SVG mark & workspace spec
│   ├── Cybersecurity-Layers-And-Misuse-Prevention-Spec.md # 5-layer security (`TH-26..33`) & misuse guards (`UX-M01..12`)
│   ├── Design-System.md                                   # UI/UX, OKLCH tokens, RTL & WCAG 2.2 AA spec
│   ├── Engineering-Standards.md                           # Rust / TS / Tokio / MV3 / Specta Gate / Licensing rules
│   ├── HANDOFF.md                                         # Compact shift handoff ledger & active invariants
│   ├── Host-Resilience-And-Contract-Integrity-Spec.md     # Slow-start, non-fatal step-down & contract gate spec
│   ├── Protocol-Spec.md                                   # IPC, Native Messaging & Tauri Channel C v1 spec
│   ├── Smart-Capture-And-Anti-Abuse-Spec.md               # Confirmation flow, 512B sniffer & burst shield spec
│   ├── Steady-Line-Rate-And-Zero-Stall-Spec.md            # Steady line-rate, non-blocking checkpoint & BBRv3 cruise spec
│   ├── Tasks.md                                           # Master topological execution plan & exit gates
│   ├── Threat-Model.md                                    # Microsoft SDL STRIDE threat matrix (`TH-01`..`TH-33`)
│   ├── Ultra-High-Throughput-Engine-Spec.md               # Per-Worker IOCP, High-BDP H2, BBR/Gradient2 & End-Game spec
│   └── Vortex-Architecture-Design.md                      # Master Architecture Document (SADD)
├── .github/workflows/             # SHA-pinned (`32/32`) CI, Security & Bench workflows + Dependabot/templates
├── Cargo.toml                     # Cargo workspace (`17` members, Edition 2024, MSRV `1.100`)
├── rust-toolchain.toml            # Exact pinned Rust `1.100.0`
├── deny.toml                      # Hardened GPLv3 license & advisory policy
├── package.json                   # Root pnpm workspace scripts & `engines` (`Node 24..26`, `pnpm@12.23.0`)
├── pnpm-workspace.yaml
├── eslint.config.mjs              # Flat config: FSD barriers, `invoke` ban & RTL AST linter
├── tsconfig.base.json             # Strict ES2023 base TypeScript config
├── justfile                       # Unified PowerShell 5.1 task runner
├── CHANGELOG.md
├── LICENSE
├── SECURITY.md
├── CONTRIBUTING.md
└── CODE_OF_CONDUCT.md
```

### 20.2 أسلوب العمل

| الممارسة | التفاصيل |
|---|---|
| **Trunk-Based Development** | `main` دائماً قابل للإصدار، فروع قصيرة (< 2 يوم)، Feature Flags للميزات غير المكتملة. |
| **Conventional Commits** | `feat(engine): add end-game mode` — يولّد CHANGELOG والإصدارات آلياً. |
| **Semantic Versioning** | `MAJOR.MINOR.PATCH` للتطبيق والإضافة وبروتوكول IPC. |
| **ADRs** | كل قرار معماري مهم يُوثق (المشكلة، الخيارات، القرار، العواقب). |
| **Code Review** | قائمة مراجعة: صحة، اختبارات، أمان، أداء، وضوح، توثيق. |
| **Feature-Sliced Design** للواجهة | تنظيم كود React حسب الميزات وليس حسب النوع. |
| **Composition Root** | ربط كل الـ Ports بالـ Adapters في مكان واحد فقط (`apps/desktop/src-tauri/src/bootstrap/` المستدعى من `main.rs`، وكذلك في `apps/bridge/src/main.rs` ولاحقاً `apps/cli (Phase 3)`) — Dependency Injection يدوي واضح بدون سحر. |
| **Documentation as Code** | التوثيق في المستودع، `rustdoc` للـ APIs، Storybook لمكونات الواجهة. |

### 20.3 الترخيص المعتمد

- **المحرك، التطبيق المكتبي، الوسيط، وسطر الأوامر:** مرخّصة رسمياً تحت **`GPL-3.0-or-later`** (انظر `ADR-013`) — مما يحفظ حقوق المؤلف وبراءات الاختراع ويضمن قانونياً بقاء Vortex وأي نسخة مشتقة منه **مجانية ومفتوحة المصدر للأبد**.
- **مجلد إضافة المتصفح الرقيق (`extension/`):** مرخّص بترخيص مزدوج متوافق **`MPL-2.0 OR GPL-3.0-or-later`** لضمان التوافق مع جميع متاجر المتصفحات مستقبلاً (بما فيها Safari).
- **أدوات الوسائط المُدارة عند الطلب (`FFmpeg` / `yt-dlp`):** تُبنى وتُوزّع حصراً بتراخيص حرة متوافقة مع `GPL-3.0-or-later` (حظر قاطع لأي إضافات `non-free` مثل `libfdk-aac`)، ويتحقق `cargo-deny` آلياً من توافق تراخيص كل الاعتماديات في CI.

---

## 21. البناء والتوزيع والتحديث

### 21.1 خط CI/CD

```mermaid
flowchart LR
    PR["Pull Request"] --> Lint["Lint and Format"]
    Lint --> Test["Tests: Win, Linux, macOS"]
    Test --> Sec["Security: audit, deny, CodeQL"]
    Sec --> Bench["Perf Regression Gate"]
    Bench --> Review["Code Review"]
    Review --> Main["Merge to main"]
    Main --> Nightly["Nightly build (signed)"]
    Nightly --> Beta["Beta channel"]
    Beta --> Stable["Stable release: MSI, NSIS, winget, Scoop, Chocolatey"]
    Stable --> Stores["Extension stores: Chrome, Edge, Firefox"]
```

- **GitHub Actions** مع مصفوفة (Matrix) لـ Windows x64/ARM64 وLinux وmacOS.
- **sccache** لتسريع بناء Rust.
- **بناء قابل لإعادة الإنتاج (Reproducible Builds)** قدر الإمكان + SLSA Provenance.
- **أرشفة رموز التصحيح (Debug Symbols — PDB / dSYM):** لكل إصدار تُحفظ ملفات `.pdb` بشكل منفصل وموقّع لتمكين فك رموز الـ Minidumps (Symbolication) عند تحليل تقارير الأعطال، مع إزالة الرموز من الملفات الموزعة للمستخدمين (`strip`) لتقليل الحجم.
- **اختبار التوافق (Compatibility Matrix):** التحقق آلياً في CI أن بروتوكول IPC الحالي لا يكسر عملاء الإصدار السابق (N-1).

### 21.2 قنوات الإصدار

| القناة | الجمهور | التكرار |
|---|---|---|
| **Nightly** | المطورون | يومياً |
| **Beta** | المتطوعون | كل أسبوعين |
| **Stable** | الجميع | شهرياً + تحديثات أمنية فورية |

**Staged Rollout:** التحديث يصل لـ 5% ← 25% ← 100% من المستخدمين، مع إمكانية الإيقاف إذا ظهرت مشكلة (مثل Google Play / Chrome).

### 21.3 قنوات التوزيع

- الموقع الرسمي (مُثبّت NSIS صغير + MSI للشركات + نسخة Portable ZIP).
- **winget** (`winget install Vortex.VortexDownloadManager`)، **Scoop**، **Chocolatey**.
- **Microsoft Store** (اختياري لاحقاً).
- متاجر الإضافات: **Chrome Web Store**، **Edge Add-ons**، **Firefox Add-ons (AMO)**، Opera Add-ons.

### 21.4 التحديث التلقائي

- فحص دوري (مثلاً يومياً) لملف `latest.json` موقّع.
- تنزيل في الخلفية بـ Vortex نفسه (نأكل من طبخنا — Dogfooding).
- التحقق من توقيع **Ed25519** قبل التثبيت.
- التثبيت عند إعادة التشغيل التالية (أو فوراً بموافقة المستخدم) **دون مقاطعة التحميلات الجارية**.

---

## 22. المراقبة والسجلات والتشخيص

> **المبدأ (Google SRE / Microsoft Diagnostics):** لا يمكن إصلاح ما لا تستطيع رؤيته. المراقبة ليست ميزة ثانوية تُضاف قبل الإطلاق — بل هي **بنية أساسية تُبنى في Phase 0** وتُستخدم في كل طبقة من اليوم الأول، مع التزام مطلق بالخصوصية (كل شيء محلي افتراضياً، صفر Telemetry).

### 22.1 التتبع الموزّع عبر العمليات (End-to-End Trace Correlation)

النظام يتكوّن من 4 عمليات (Extension ← Bridge ← Core ← UI). لتتبع أي مشكلة من نقرة المتصفح حتى كتابة البايت على القرص:

```mermaid
flowchart LR
    E["Extension (creates trace_id: UUIDv7)"] -->|"Native Msg header"| B["vortex-bridge (logs with trace_id)"]
    B -->|"Protobuf metadata"| C["Vortex Core (tracing Span: trace_id, download_id, worker_id)"]
    C -->|"Tauri Event / ApiError"| U["UI (shows trace_id in error details)"]
```

- كل عملية رئيسية (التقاط تحميل، أمر من الواجهة، تحديث رابط) تُنشئ **`trace_id`** (UUIDv7) وتمرّره عبر كل القنوات.
- إذا فشل تحميل، يظهر للمستخدم زر **"نسخ رمز التشخيص"** الذي ينسخ `error_code + trace_id`، وبحث واحد في ملفات الـ Log يعرض القصة الكاملة مرتبة زمنياً عبر جميع العمليات.

### 22.2 معمارية السجلات (Structured Logging Architecture)

| الطبقة / المكوّن | التنفيذ | المسار والصيغة |
|---|---|---|
| **Core & Bridge** | `tracing` + `tracing-subscriber` + **`SizeRotatingFile`** (`crates/vortex-observability/src/rotation/`) + كاتب غير حاجب **`sink_worker/`** | `%LOCALAPPDATA%\Vortex\logs\core.jsonl` و`bridge.jsonl` (صيغة **JSONL** منظمة في الإنتاج، وصيغة ملونة مقروءة في التطوير). |
| **Desktop UI (React)** | Logger خفيف يرسل أخطاء الواجهة و`ErrorBoundary` للـ Core عبر أمر Tauri **`cmd_log_frontend_error`** (محدود المعدل ومنظف في `apps/desktop/src-tauri/src/commands/diagnostics.rs`) | تُسجّل في `core.jsonl` مع `frontend_component` وبنفس `trace_id`. |
| **Browser Extension** | Ring-buffer محلي في `chrome.storage.session` (آخر 500 حدث) يُصدَّر عند الطلب أو يُمرَّر عند الخطأ | يُدمج داخل حزمة التشخيص. |

**قواعد صارمة للـ Logging:**
1. **عدم حجب الـ Async Runtime:** الكتابة للقرص دائماً **غير حاجبة (Non-Blocking)** عبر قناة محدودة وكاتب `sink_worker/` مخصص (`crates/vortex-observability/src/sink_worker/`); إذا امتلأت القناة عند طوفان أخطاء، نُسقط سجلات `DEBUG/TRACE` ونحتفظ بـ `ERROR/WARN` مع تسجيل عداد `dropped_log_events` — **الـ Logging لا يُبطئ التحميل أبداً**.
2. **التحكم في الضوضاء (Hot-Path Hygiene):** ممنوع كتابة Log لكل Packet أو لكل `write_at` على مستوى `INFO` أو `DEBUG`؛ المسار الساخن يستخدم Counters ومجاميع دورية (مثلاً كل 5 ثوانٍ).
3. **سياسة المستويات (Log Level Contract):**
   - `ERROR`: فشل يمنع إتمام عملية للمستخدم أو خطأ برمجي غير متوقع (يحمل دائماً `error_code` و`trace_id`).
   - `WARN`: خطأ قابل للاستعادة تلقائياً (مثلاً قطع اتصال وسيُعاد المحاولة، `429 Retry-After`، قفل ملف مؤقت، مساحة قرص منخفضة).
   - `INFO`: معالم دورة الحياة المهمة (بدء التطبيق، إضافة تحميل، اكتمال الاستكشاف، اكتمال التحميل، تغيّر إعدادات).
   - `DEBUG`: قرارات المحرك الداخلية (تقسيم جزء، تعديل عدد الاتصالات التكيّفي، تغيير حالة Circuit Breaker).
   - `TRACE`: تفاصيل بروتوكولية منخفضة المستوى (رؤوس HTTP المنظفة، إطارات IPC) — معطّلة افتراضياً.
4. **تغيير المستوى ديناميكياً بدون إعادة تشغيل (Runtime Dynamic Reload):** عبر `tracing_subscriber::reload::Handle` يمكن للمستخدم أو المطور تفعيل **"وضع التشخيص المفصّل (Debug Mode)"** من الإعدادات فوراً (ويُطفأ تلقائياً بعد 30 دقيقة لتجنب تضخم الملفات).
5. **المسجّل الصندوقي في الذاكرة (In-Memory Flight Recorder):** حتى عندما يكون مستوى الكتابة للقرص `INFO`، نحتفظ بـ **Ring Buffer في الذاكرة** (مثلاً آخر 2,000 سجل `DEBUG` — أقل من 2 MB). عند وقوع أي `ERROR` حرج أو `Panic`، يُفرَغ محتوى الصندوق الأسود تلقائياً في ملف السجل ليعطي السياق الكامل لما حدث قبل الخطأ بثوانٍ — **نفس أسلوب Chromium وGoogle وWindows ETW**.
6. **تدوير وحفظ السجلات (Rotation & Retention):** تدوير يومي + حد حجم صارم (**10 MB × 5 ملفات = 50 MB كحد أقصى لكل مكوّن**)، ضغط الملفات القديمة بـ `gzip`، وحذف تلقائي لما يزيد عن 14 يوماً.

### 22.3 حماية الأسرار في السجلات (Zero-Leakage Redaction)

- **حماية على مستوى الأنواع (Type-Level):** الكوكيز ورؤوس `Authorization` وكلمات المرور تُغلَّف بـ `secrecy::SecretString`، وتُصفَّر في الذاكرة (`zeroize`) عند الـ Drop.
- **مغلّف `RedactedUrl`:** يزيل تلقائياً `user:pass@` ومعاملات الاستعلام الحساسة (`token`, `sig`, `signature`, `key`, `auth`, `access_token`, `X-Amz-Signature`, `X-Amz-Credential`, `expires`...) عند الطباعة.
- **تنظيف المسارات عند التصدير:** استبدال `C:\Users\<اسم المستخدم>` بـ `<USERPROFILE>` تلقائياً في حزمة التشخيص.
- **اختبار آلي إلزامي (Zero-Leakage CI Test):** اختبار يشغّل تحميلات بكوكيز وتوكنز وهمية معروفة ثم يفحص كل سطر في ملفات الـ Log وحزمة التشخيص ليتأكد من **صفر تطابق**.

### 22.4 سجل التدقيق، المقاييس، الفحص الصحي، وحزمة التشخيص

- **سجل التدقيق المحلي (Audit Trail):** جدول `download_events` في SQLite يسجّل انتقالات الحالة وأكواد الأخطاء ونتائج التحقق من الهاش لكل تحميل (مع سياسة تنظيف تلقائي للاحتفاظ بآخر 90 يوماً).
- **مقاييس داخلية محلية (Local Metrics):** عدادات وتوزيعات (Histograms) محفوظة محلياً فقط (مجموع البيانات المحملة، توزيع السرعات، معدل الأخطاء حسب `error_code`، زمن استجابة IPC، زمن الكتابة للقرص، استهلاك RAM) — تُعرض للمستخدم في شاشة "الإحصاءات" و"التشخيص".
- **فحص صحة النظام الذاتي (Self-Health Check):** أمر IPC/واجهة يفحص بضغطة زر: حالة Core، سلامة SQLite (`PRAGMA quick_check`)، حالة Pipe، اتصال Bridge، نبض Extension (`ping/pong`)، والمساحة الحرة على القرص، ويعطي تشخيصاً فورياً مع زر إصلاح تلقائي (مثل إعادة تسجيل Native Host).
- **حزمة التشخيص بنقرة واحدة (Diagnostic Bundle `.zip`):** تجمع السجلات المنظفة (Core + Bridge + UI + Extension) + معلومات النظام (إصدار Windows، المعمارية، إصدار Vortex) + الإعدادات بدون أسرار + ملخص الأخطاء، مع **نافذة معاينة** تتيح للمستخدم رؤية كل ملف داخل الحزمة قبل حفظها أو إرسالها.
- **معالجة الأعطال (Crash Reporting — Opt-in):** التقاط Minidumps عبر عملية جانبية (`crash-handler` + `minidumper`)، حفظها محلياً، وعرض ملخصها للمستخدم عند التشغيل التالي مع خيار إرسالها لخادم Sentry/GlitchTip ذاتي الاستضافة (يُفك ترميزها عبر ملفات PDB المؤرشفة في CI).

---

## 23. هندسة معالجة الأخطاء والمرونة

> **المبدأ (Microsoft / Google Production Engineering):** الخطأ ليس حالة استثنائية نادرة — في برامج الشبكات والقرص، **الأخطاء هي الوضع الطبيعي**. المعالجة الاحترافية تعني: لا تعطل مفاجئ (No panics)، لا فشل صامت (No silent failures)، لا ضياع بيانات (No data loss)، ورسائل واضحة قابلة للتصرف للمستخدم.

### 23.1 تصنيف الأخطاء والأكواد الثابتة (Error Taxonomy & Stable Codes)

كل خطأ في النظام ينتمي لفئة واضحة ويحمل كوداً ثابتاً (`VTX-<CAT>-<NNN>`) لا يتغير بين الإصدارات، ومصنّفاً حسب **إمكانية الاستعادة (Recoverability)**:

| الفئة | البادئة | أمثلة | سلوك النظام |
|---|---|---|---|
| **الشبكة** | `VTX-NET-*` | انقطاع اتصال، Timeout، فشل DNS، خطأ TLS، `5xx`، `429` | **عابر (Transient):** إعادة محاولة بـ Backoff + Jitter + Circuit Breaker. |
| **البروتوكول/المورد** | `VTX-RES-*` | `404`، `410`، `403` رابط منتهي، تغيّر ETag، رد `200` بدل `206` | **يحتاج تدخل / نهائي:** انتقال لـ `NeedsAttention` (تحديث رابط) أو fallback لاتصال واحد. |
| **المصادقة** | `VTX-AUTH-*` | `401`، `407` بروكسي، كوكيز منتهية | **يحتاج تدخل (UserActionRequired):** طلب بيانات دخول أو تحديث من المتصفح. |
| **القرص والملفات** | `VTX-DISK-*` | امتلاء القرص (`ENOSPC`)، رفض صلاحيات (`EACCES`)، ملف مقفل من مضاد فيروسات، فصل قرص خارجي | **مخصص حسب السبب:** انظر 23.4 (لا تلف أبداً!). |
| **السلامة (Integrity)** | `VTX-INTG-*` | عدم تطابق SHA-256/BLAKE3، حجم ملف لا يطابق | **نهائي مع إبقاء الدليل:** وسم الملف كفاشل وعدم تسميته بالاسم النهائي، مع خيار إعادة التحميل. |
| **التخزين (DB/Config)** | `VTX-DB-*` | تلف SQLite، فشل ترحيل، قفل قاعدة بيانات | **تعافي ذاتي:** استعادة من نسخة احتياطية / `.vortex.meta` وإبلاغ المستخدم. |
| **الاتصال الداخلي** | `VTX-IPC-*` | فشل Native Messaging، انقطاع Named Pipe، عدم توافق إصدار | **إعادة ربط تلقائية** + Fallback آمن في الإضافة. |
| **التحقق والأمان** | `VTX-SEC-*` | Path Traversal، بروتوكول ممنوع (`file://`/UNC)، SSRF Redirect، Zip Slip | **رفض فوري وتسجيل `WARN`** مع رسالة واضحة. |
| **أخطاء داخلية** | `VTX-BUG-*` | حالة غير متوقعة، Panic معزول داخل Actor | **عزل كامل:** يفشل هذا التحميل فقط + تفريغ Flight Recorder + زر إبلاغ. |

### 23.2 تدفّق الأخطاء عبر الطبقات (Layer-by-Layer Error Mapping)

```mermaid
flowchart LR
    Infra["Infrastructure: hyper / rusqlite / std::io"] -->|"map to Port Error"| App["Application: AppError + ErrorCode + Retryability"]
    Domain["Domain: DomainError (pure enum)"] -->|"wrap"| App
    App -->|"serialize with trace_id"| API["IPC / Tauri Boundary: ApiError (typed via specta/Protobuf)"]
    API -->|"map code to i18n key + actions"| UI["UI / Extension: User-friendly Arabic/English message + Action Buttons + Technical Details"]
```

عقد الخطأ الموحّد العابر للحدود (`ApiError` في `crates/vortex-error/src/api_error.rs` — حقول خاصة مُتحقَّق منها عند البناء وعند `Deserialize` بصيغة `camelCase` صارمة مع `deny_unknown_fields`، ومولّد آلياً عبر `tauri-specta` باستخدام `SafeJsUint` وبوابة فحص انحراف في CI، وموحّد 100% بين القناة A `Native Messaging` والقناة C `Tauri IPC`):

```rust
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct ApiError {
    code: ErrorCode,                                // one of 29 canonical VTX-* codes
    category: ErrorCategory,                        // strictly validated == code.category()
    recoverability: Recoverability,                 // internally-tagged: { kind: "Transient", retryAfterMs?: SafeJsUint } | { kind: "UserActionRequired" | "Permanent" | "SelfHealed" | "IsolatedBug" }
    user_message_key: Cow<'static, str>,            // canonical i18n key e.g. "errors.VTX-DISK-001"
    message_params: BTreeMap<String, String>,       // <= 16 L0-scrubbed params (<= 512 B UTF-8 each)
    suggested_actions: Cow<'static, [SuggestedAction]>, // <= 8 actions e.g. [ChangeFolder, Retry, RefreshLink, CopyDiagnostics]
    technical_detail: String,                       // L0-scrubbed (NO secrets), <= 2,048 B UTF-8
    trace_id: TraceId,                              // strictly non-nil UUIDv7 correlating all 4 processes
}
```

> [!IMPORTANT] **فصل تام بين رسالة المستخدم والتفاصيل التقنية:** المستخدم العادي يرى *"المساحة غير كافية على القرص D: (مطلوب 4.2 جيجا)"* مع زرين **[اختيار مجلد آخر]** و**[إعادة المحاولة]**. التفاصيل التقنية (`VTX-DISK-001`, `trace_id`, كود نظام التشغيل) مخفية خلف سهم **"تفاصيل تقنية"** مع زر **"نسخ"**.

### 23.3 سياسة الـ Panic وعزل الأعطال (Zero-Panic Policy)

1. **منع الـ Panic وقت الترجمة:** فرض قواعد Clippy في الـ Workspace لكل كود الإنتاج (ما عدا `#[cfg(test)]`):
   - `#![deny(clippy::unwrap_used)]`
   - `#![deny(clippy::expect_used)]`
   - `#![deny(clippy::panic)]`
   - `#![deny(clippy::indexing_slicing)]`
2. **عزل الـ Actors (Bulkhead Pattern):** كل `DownloadActor` يعمل في `tokio::spawn` مستقل يراقبه الـ `Supervisor`. لو حدث Panic غير متوقع داخل تحميل واحد، يلتقطه الـ `Supervisor` عبر `JoinError::is_panic()`، يفرّغ الـ Flight Recorder، يوسم ذلك التحميل فقط بـ `Failed (VTX-BUG-001)`، **وتستمر باقي التحميلات والبرنامج دون أي تأثر**. Inside each `DownloadActor` (`worker/session.rs` + `worker/checkpoint.rs`), every child range worker and `End-Game` hedged race task in `state.worker_joins` is also actively polled inside the `biased;` `tokio::select!` loop and post-loop drain, isolating any child-task panic immediately as `Failed (VTX-BUG-001)` with zero retries and zero stall.
3. **Global Panic Hook:** يسجل Backtrace كاملاً مع `trace_id` ويفرّغ السجلات ويكتب Minidump قبل إنهاء العملية في حال وقع Panic كارثي في خيط رئيسي.

### 23.4 معالجة حالات القرص والنظام الواقعية (OS/Disk Fault Matrix)

| الحالة الواقعية | المعالجة الهندسية |
|---|---|
| **امتلاء القرص (`ERROR_DISK_FULL` / `ENOSPC`)** | 1) فحص المساحة قبل البدء (Pre-allocation). 2) **مراقب حي لمساحة القرص** كل 3 ثوانٍ أثناء التحميل: إذا هبطت المساحة الحرة عن 256 MB يُوقِف التحميلات على هذا القرص تلقائياً قبل أن يصل النظام لـ 0 بايت! 3) إشعار واضح مع زر "نقل المجلد" أو "إعادة المحاولة". |
| **ملف مقفل من مضاد الفيروسات أو Explorer (`ERROR_SHARING_VIOLATION` / Win32 32)** | شائعة جداً على Windows عند إعادة تسمية `.vortex` إلى الاسم النهائي. نطبّق إعادة محاولة سريعة ومحدودة (مثلاً 5 محاولات خلال 3 ثوانٍ مع Jitter) قبل إبلاغ المستخدم. |
| **فصل قرص خارجي (USB/NAS) أثناء التحميل** | اكتشاف خطأ الجهاز، إيقاف التحميل مؤقتاً (`Paused / NeedsAttention`) مع الاحتفاظ بسجل الأجزاء، وعدم مسح أي بيانات. |
| **نقص الصلاحيات (`EACCES`) على مجلد الحفظ** | اكتشاف فوري قبل فتح اتصالات الشبكة، واقتراح مجلد `Downloads` الافتراضي. |
| **تلف سجل واحد في DB أو ملف `.vortex.meta` (Poison Pill)** | عزل العنصر التالف (Quarantine) وتسجيل `ERROR`، حتى لا يمنع سجل تالف واحد تشغيل التطبيق بأكمله. |

### 23.5 مرونة الواجهة والإضافة (Frontend & Extension Resilience)

- **React Error Boundaries:**
  - **Root Error Boundary:** يلتقط أي خطأ غير متوقع في شجرة React ويعرض شاشة تعافٍ أنيقة مع أزرار **[إعادة تحميل الواجهة]** و**[تصدير سجل الخطأ]** — مع استمرار عمل المحرك والتحميلات في الخلفية بلا انقطاع!
  - **Feature Error Boundaries:** لكل لوحة مستقلة (نافذة الإعدادات، تفاصيل التحميل، الإحصاءات) بحيث خطأ في لوحة واحدة لا يُسقط القائمة الرئيسية.
- **وضع التدهور اللطيف (Degraded Mode):** لو فقدت الواجهة الاتصال بالـ Core مؤقتاً، يظهر شريط علوي هادئ *"جارٍ إعادة الاتصال بمحرك Vortex..."* مع إعادة محاولة تلقائية.
- **التراجع المتفائل (Optimistic Rollback):** عند فشل أمر من الواجهة، تعود الحالة فوراً لقيمتها الحقيقية مع Toast واضح بالسبب.
- **شبكة الأمان في إضافة المتصفح (Zero Lost Downloads):**
  - إذا لم يرد `vortex-bridge` أو `Core` خلال مهلة `SafeSuggestGuard` الصارمة (**`2.0 ثانية`**) أثناء التقاط تحميل، **لا نضيع التحميل بصمت أبداً**: نستدعي `suggest()` فوراً (بدون استدعاء `downloads.pause()` أبداً) فيكمل المتصفح التحميل تلقائياً على **نفس مقبس الـ TCP الأصلي المفتوح**، مع تسجيل الحدث في Ring Buffer وإشعار هادئ عند الحاجة.
  - فحص `chrome.runtime.lastError` في كل استدعاء API، والتعامل النظيف مع استيقاظ Service Worker بعد الخمول.

---

## 24. دورة حياة التطبيق، الإعدادات، والتعافي الذاتي

### 24.1 ضمان النسخة الواحدة (Single-Instance Lock)

- عند تشغيل `vortex-desktop.exe`، يحاول أخذ **OS Named Mutex** (`Local\VortexDownloadManager_SingleInstance_<user-SID>` على Windows، و`flock` lockfile على Linux/macOS).
- إذا كانت هناك نسخة تعمل بالفعل: تُرسل النسخة الجديدة وسائط التشغيل (مثل رابط مُمرر من سطر الأوامر) عبر الـ Named Pipe إلى النسخة القائمة، ترفع النافذة الرئيسية للأمام، وتغلق فوراً بكود 0.

### 24.2 تسلسل التشغيل والتعافي الذاتي (Startup & Self-Healing Sequence)

```mermaid
flowchart TD
    S1["1. Acquire Single-Instance Mutex"] --> S2["2. Init Panic Hook + Tracing (Flight Recorder + Rotating JSONL)"]
    S2 --> S3["3. Load & Validate Config (fallback to .bak / defaults if corrupt)"]
    S3 --> S4["4. Open SQLite + PRAGMA quick_check (auto-recover from backup/.meta if corrupt)"]
    S4 --> S5["5. Backup DB + Run Versioned Migrations"]
    S5 --> S6["6. Reconcile Dirty State (prior crash: active -> Paused/AutoResume, audit orphan .vortex files)"]
    S6 --> S7["7. Start Supervision Tree (Persistence, Scheduler, IPC Server, Net/Disk Monitors, Tray)"]
```

- **التعافي التلقائي لقاعدة البيانات:** إذا فشل `PRAGMA quick_check`، ننسخ الملف التالف كـ `vortex.db.corrupt.<timestamp>`، نستعيد آخر نسخة احتياطية سليمة، ونمسح مجلد التحميلات بحثاً عن ملفات `.vortex.meta` لإعادة استيراد أي تحميلات غير مكتملة.
- **النسخ الاحتياطي التلقائي:** نسخة احتياطية خفيفة لـ SQLite عبر Online Backup API يومياً وقبل كل Migration (الاحتفاظ بآخر 3 نسخ).

### 24.3 الإيقاف اللطيف (Graceful Shutdown Protocol)

يلتقط Vortex إشارات الإيقاف من المستخدم (قائمة Tray → خروج) ومن نظام التشغيل (**`WM_QUERYENDSESSION` / `WM_ENDSESSION`** عند إغلاق Windows أو إعادة تشغيله، و`SIGTERM`/`SIGINT` على Linux/macOS):

1. إرسال إشارة إلغاء عبر `CancellationToken` الجذري (بميزانية زمنية صارمة **≤ 5 ثوانٍ** لتجنب إجبار Windows على قتل العملية).
2. كل `DownloadActor` نشط يوقف استقبال بيانات جديدة، يفرّغ كتابات الـ `IocpDispatcher` / `SparseFileSink` الطائرة وينتظر حاجز `CheckpointCoordinator` الحصري (`FlushFileBuffers`)، ويحفظ آخر `SegmentMap` في SQLite.
3. تحرير قفل منع السكون (`SetThreadExecutionState`).
4. إغلاق خادم الـ Named Pipe بلطف.
5. تنفيذ `PRAGMA wal_checkpoint(TRUNCATE)` لدمج ملف WAL داخل قاعدة البيانات بنظافة.
6. تفريغ مخزن السجلات (`WorkerGuard` drop) والخروج بكود `0`.

### 24.4 إدارة الإعدادات وأعلام الميزات (Configuration & Feature Flags)

| الجانب | التصميم |
|---|---|
| **المخطط والتحقق (Typed Schema)** | ملف `config.toml` مُدار بنوع Rust صارم يحمل `schema_version`، مع تحقق من الحدود عند القراءة والتعديل (مثلاً `max_connections ∈ [1, 32]`، `min_split_bytes ≥ 256 KiB`). |
| **الكتابة الذرية (Atomic Save)** | كل تعديل يُكتب إلى `config.toml.tmp` ← `fsync` ← نسخ القديم إلى `config.toml.bak` ← `rename` ذري. يستحيل تلف ملف الإعدادات بانقطاع الكهرباء. |
| **التحديث الحي (Hot-Reload)** | توزيع الإعدادات داخل الـ Core عبر `tokio::sync::watch::Sender<Arc<AppConfig>>` — تغيير حد السرعة أو عدد الاتصالات أو قواعد الالتقاط أو مستوى السجلات يَسري فوراً بدون إعادة تشغيل، ويُدفع للإضافة برسالة `settings.changed`. |
| **الاستيراد والتصدير** | تصدير/استيراد الإعدادات كملف JSON منظف (بدون كلمات مرور أو كوكيز) + زر "إعادة للوضع الافتراضي". |
| **أعلام الميزات (Feature Flags)** | نظام Flags محلي (مرتبط بـ Trunk-Based Development) لتفعيل/تعطيل الميزات التجريبية (مثل HTTP/3، LEDBAT، WASM Plugins) بأمان وإمكانية إطفائها كـ Kill Switch عند ظهور خلل. |

---

## 25. نظام الإضافات (Plugin System)

**الهدف:** السماح للمجتمع بإضافة دعم مواقع جديدة أو معالجات ما بعد التحميل **دون تعريض أمان المستخدم للخطر**.

| الجانب | التصميم |
|---|---|
| **التقنية** | **WebAssembly Component Model** عبر **wasmtime** — الـ Plugin يعمل داخل Sandbox معزول تماماً. |
| **الواجهة (WIT)** | `resolve(url) -> list<media-option>`، `post-process(file) -> result`... |
| **نموذج الصلاحيات (Capability-based)** | الـ Plugin يعلن ما يحتاجه (مثلاً: "الوصول لـ `*.example.com` فقط")، والمستخدم يوافق. لا وصول للقرص أو الشبكة إلا عبر واجهات Vortex المراقبة. |
| **اللغات** | Rust، Go (TinyGo)، JavaScript، Python — أي لغة تُترجم إلى WASM. |
| **أمثلة** | معالج لموقع معين، فك ضغط تلقائي، تحويل صيغ، إرسال إشعار لـ Telegram عند الانتهاء. |
| **الاستثناء: `yt-dlp` و`FFmpeg-min`** | يُداران كعمليات جانبية عند الطلب (**Managed On-Demand Sidecars**) بتوثيق مزدوج (`Ed25519` + `SHA-256`) وتحديث مستقل وفق [ADR-020](./adr/0020-youtube-hybrid-media-engine.md). |

---

## 26. قائمة الميزات الكاملة

### 26.1 ميزات IDM التي سنطابقها

| الميزة | الحالة |
|---|---|
| تحميل متعدد الاتصالات مع تقسيم ديناميكي | ✅ MVP |
| استكمال التحميلات المنقطعة | ✅ MVP |
| التقاط تلقائي من كل المتصفحات | ✅ MVP |
| زر "تحميل هذا الفيديو" + **تحميل فيديوهات وقوائم تشغيل YouTube (4K/1080p60/MP3/ترجمة)** | ✅ **v1.0 (أساسي)** |
| التصنيفات التلقائية والمجلدات | ✅ MVP |
| الطوابير والجدولة وإيقاف التشغيل بعد الانتهاء | ✅ v1.0 |
| محدد السرعة | ✅ v1.0 |
| تحديث رابط التحميل المنتهي | ✅ v1.0 |
| مراقبة الحافظة | ✅ v1.0 |
| البروكسي والمصادقة | ✅ v1.0 |
| التحميل المجمّع | ✅ v1.0 |
| Site Grabber (تحميل موقع كامل/أنماط) | 🔜 v2.0 |

### 26.2 ميزات تجعل Vortex أفضل من IDM

| الميزة | لماذا مهمة |
|---|---|
| **مجاني ومفتوح المصدر** | للجميع، شفاف، بلا "نسخ مكسورة" مليئة بالفيروسات. |
| **لا مرحلة تجميع ولا تجميد Zero-Fill** | كتابة متناثرة فورية `FSCTL_SET_SPARSE` توفر دقائق وضعف المساحة للملفات الضخمة. |
| **تفوق كاسح في تحميل YouTube والفيديو** | زر عائم أنيق + جودات حقيقية حتى `4K/8K 60fps` + ترجمات وفصول وصوت MP3 + تسريع متوازٍ يتجاوز خنق السرعة. |
| **تحكم تكيّفي مضاد للـ Bufferbloat (BBR/Gradient2)** | أقصى سرعة خط دون رفع الـ Ping أثناء التصفح أو الألعاب. |
| **End-Game Mode** | لا مزيد من "التعليق عند 99%". |
| **HTTP/2 و HTTP/3** | أداء أفضل مع الخوادم الحديثة والشبكات المتقطعة. |
| **التحقق من الـ Hash تلقائياً** | ضمان أن الملف سليم وغير معدّل. |
| **Metalink + Mirrors** | التحميل من عدة خوادم معاً. |
| **BitTorrent مدمج** | برنامج واحد لكل شيء. |
| **فحص مضاد الفيروسات + Mark-of-the-Web** | أمان على مستوى المتصفحات. |
| **معالجة أخطاء وتشخيص بمستوى المؤسسات** | أكواد واضحة، تعافٍ ذاتي، Flight Recorder، وحزمة تشخيص بنقرة. |
| **واجهة حديثة + داكن + عربي RTL كامل** | تجربة 2026 حقيقية. |
| **متعدد المنصات** | Windows ثم macOS وLinux. |
| **CLI + API محلي** | للمحترفين والأتمتة. |
| **نظام Plugins آمن** | مجتمع يوسّع البرنامج. |
| **وضع Portable** | على USB بدون تثبيت. |
| **صفر Telemetry** | خصوصية كاملة. |
| **وضع التحميل المهذب (LEDBAT-like)** | التحميل لا يؤثر على الألعاب والمكالمات. |
| **فك الضغط التلقائي (اختياري)** | ZIP/7z/RAR بعد التحميل مباشرة (مع حماية Zip-Slip). |

---

## 27. خارطة الطريق (Roadmap)

> المدد تقديرية لفريق صغير (2-4 مطورين) وتُراجع بعد كل مرحلة. التفاصيل الكاملة بالمهام ومعايير القبول في [Tasks.md](./Tasks.md).

```mermaid
flowchart LR
    P0["Phase 0 - Foundations ✅"] --> P1["Phase 1 - MVP ✅"]
    P1 --> P15["Phase 1.5 - UX & Anti-Abuse ✅"]
    P15 --> P16["Phase 1.6 - Host Resilience & 5-Layer Security ✅"]
    P16 --> P17["Phase 1.7 - Ultra-High-Throughput Engine ✅"]
    P17 --> P18["Phase 1.8 - Steady Line-Rate & Zero-Stall I/O ✅"]
    P18 --> P19["Phase 1.9 - Forensic Audit Remediation (Waves 0-5) ✅"]
    P19 --> P2["Phase 2 - v1.0 Public (T03-T15 ✅; PR-1..PR-4 Remaining)"]
    P2 --> P3["Phase 3 - v1.x Power"]
    P3 --> P4["Phase 4 - v2.0 Platform"]
```

| المرحلة | المخرجات الرئيسية | معيار الإنجاز (Definition of Done) |
|---|---|---|
| **Phase 0: الأساسات ✅** | Monorepo، `vortex-error` و`vortex-observability` (Logs + Flight Recorder + Redaction + Error Taxonomy)، CI/CD، ADRs، Design System، Vortex Test Lab، اختبارات المعمارية (DAG + Zero-Panic) | CI أخضر؛ اختبارات عدم تسرب الأسرار وTest Lab تعمل؛ سجل الـ `22` ADR (`ADR-001..020` التأسيسية ثم `ADR-021`/`022`) والـ Design Tokens معتمدة. |
| **Phase 1: MVP ✅** | محرك HTTP/HTTPS متعدد الاتصالات بالعقود المحدودة التكيّفية (Keep-Alive كامل)، الكتابة المتناثرة `FSCTL_SET_SPARSE` + الاستكمال الآمن + التعافي الذاتي والإيقاف اللطيف، SQLite + Config الذري، إضافة Brave/Chrome/Edge (`onDeterminingFilename` + CHIPS + Probe-Before-Commit Auto-Fallback) + Bridge (`< 1 MB`)، مُثبّت Windows (`< 15 MiB`) | تحميل ملف 10GB بأقصى سرعة وبدون Zero-Fill ولا تجميع، قتل العملية 100 مرة والاستكمال ينتج Hash صحيحاً؛ التقاط من Brave (حتى مع Cloudflare) يعمل بصفر تحميلات ضائعة. |
| **Phase 1.5: التأكيد الذكي والهوية الإبداعية ✅** | تأكيد الالتقاط الذكي (`autoStart: false`)، فاحص أول `512` بايت بدون فقد، حارس عواصف الإعلانات وقفل `350ms`، نافذة الـ Tray المدمجة (`580×520`)، شعار Vortex الشعاعي وحزمة الأيقونات، مساحة العمل `Edge-to-Edge Mica` | صفر تحميلات صامتة غير مرغوبة، حجب صفحات الـ HTML والملفات التنفيذية المتنكرة، وصفر مخالفات `axe-core` مع E2E كامل على Brave. |
| **Phase 1.6: مرونة الخوادم والأمن المتعمق ✅** | التدرج البطيء الموزون، الخفض غير القاتل للتوازي على الخوادم المقيدة (`Pixeldrain` `403` Step-Down)، بوابة عقود `tauri-specta` في CI (`generated.ts`)، الطبقات الأمنية الخمس (`TH-26..TH-33`)، ومنع أخطاء الاستخدام (`UX-M01..M12`) | `111/111` اختبار Rust تاريخياً، `5/5` Brave E2E (`Pixeldrain 8 MiB` `100% SHA-256`)، بوابة عقود `generated.ts`، والطبقات الأمنية الخمس فعالة. |
| **Phase 1.7: محرك السرعة القصوى ونزع اختناقات I/O والشبكة ✅** | `Per-Worker 2 MiB Coalescing` + `Concurrent Overlapped IOCP` + `32 MiB Byte-Weighted Backpressure`، فصل حد ترويسات `TH-27` ورفع Read Buf لـ `512 KiB`، `HTTP/2` عالي الـ BDP (`16/64 MiB` + `Multi-Connection H2`)، `Multi-IP Striping`، `SmartHostProfileCache`، `BBR/Gradient2 Auto-Scaler (1..32)`، `Lock-Free Hot Path`، و`End-Game Hedging` | `<= 64` استدعاء `WriteFile` لـ `64 MiB` (`>= 1.5 MiB/write`)، كفاءة `>= 95%` على `test-lab`، وتوسع تلقائي تكيّفي مع حماية `Pixeldrain`. |
| **Phase 1.8: استقرار السرعة القصوى ومنع التذبذب (`v0.1.1`) ✅** | تثبيت خلفي غير حاجب (`Epoch-Snapshot` + `RwLock::read()`)، أنبوب كتابة مزدوج غير متزامن (`depth = 2`)، عقود طويلة مُزاحة الطور (`12s` H1.1 / `25s` H2 + استباق `85%` بفجوة `0.0 ms`)، `BBRv3 PROBE_CRUISE` + مسح `WSAIoctl` حي كل `500ms` و`RttEwma` + عزل Edge IP البطيء، عدّاد `2.5s SlidingWindowSpeed`، عزل Panic العمال الفرعيين (`VTX-BUG-001`)، واللغة الافتراضية `"en"` LTR | خط سرعة أفقي ثابت بمعامل تباين `CV < 8%` (`p10/p50 >= 0.88`)، `0.0 ms` توقف أثناء `FlushFileBuffers`، واجتياز كامل اختبارات `steady_line_rate` و`throughput_and_bbr` و`mvp_budgets`. |
| **Phase 1.9: المعالجة الجذرية للتدقيق الجنائي (`Waves 0–5` · `339` عيباً) 🛠️/✅** | تحصين سلسلة التوريد و`deny.toml` وتثبيت Rust `1.100.0` و`32/32` SHA-pinned CI، توحيد `vortex-error` (`29` كوداً + `SafeJsUint`)، Win32 `IocpDispatcher` + `AlignedSlabPool` + `AbortOnDrop` `CheckpointCoordinator`، تعطيل `.adaptive_window(true)` على H2 `16/64 MiB`، نافذة `WS_POPUP` للإغلاق الآمن، قفل `WebView2` الدقيق، مثبّت WiX No-UAC وقت الترجمة (`ALLUSERS=2`/`MSIINSTALLPERUSER=1`) وربط المتصفحات الأربعة، تفكيك كل الملفات الضخمة (`0`-entry `<= 650` Prod LOC)، تقليص `vortex-bridge.exe` إلى `718 KB` (`JsonObj`) و`Download` إلى `312 B` و`AppEvent` إلى `48 B`، ومزامنة التوثيق الكاملة | بوابات `Waves 0–5` خضراء (`vortex-arch-check` بـ `0` استثناء، `14`-crate coverage، `verify-gpl-compliance.ps1`، `verify-installers.ps1`، وبوابة `check-docs-truth.ps1` في `R5-T14`). |
| **Phase 2: v1.0 (`P2-T03..P2-T15` ✅ · المتبقي `Stage PR-1..PR-4`)** | **المنجز (`12` مهمة ✅):** `HierarchicalRateLimiter`، `IntegrityVerifier` (`BLAKE3`/`SHA-256`/`Repr-Digest`)، `vortex-proto-ftp` (FTP/FTPS)، `MediaToolchainManager` + `tools/ffmpeg-min-build/`، `vortex-media` (YouTube/HLS/DASH + `AES-128`)، مكتشف الوسائط وربط `media.*`، الكبسولة العائمة المعزولة `Closed Shadow DOM`، `Batch Grabber` (`Aho-Corasick`)، **Firefox MV3**، `MultiQueueScheduler`، `Link Refresh` (`64 KiB`)، و`Clipboard Monitor`. **المتبقي (`Stage PR-1..PR-4`):** `P2-T16` البروكسي والمصادقة الكاملة ← `Stage PR-2` (`P2-T17` + تجديد الواجهة Charcoal/Copper) ← `Stage PR-3` (`P2-T18` WCAG 2.2 AA & Visual Regression) ← `Stage PR-4` (`P2-T19..P2-T23`: Fuzzing، Chaos/Mutants، Crash Minidumps، التحديث الموقّع `tauri-plugin-updater`، Azure Trusted Signing، SLSA L3 وSBOM) | Beta مع 100+ مستخدم، تحميل YouTube 4K يعمل بسلاسة وسرعة فائقة، Crash-free >= 99.9%، تقييم سهولة استخدام (SUS) >= 80، وحجم المثبّت `< 15 MiB`. |
| **Phase 3: v1.x** | HTTP/3، SFTP، Metalink، CLI والـ API المحلي، نظام Plugins (WASM)، فك الضغط التلقائي الآمن، الإحصاءات، Portable، نافذة إضافة أصلية فورية (اختيارية) | — |
| **Phase 4: v2.0** | BitTorrent، macOS وLinux، Site Grabber، وضع LEDBAT، io_uring/IoRing، مزامنة إعدادات اختيارية مشفرة بين الأجهزة | — |

---

## 28. المخاطر وخطط التخفيف

| الخطر | الاحتمال | التأثير | التخفيف |
|---|---|---|---|
| **إنذارات مضاد فيروسات كاذبة** (شائعة جداً لمديري التحميل) | عالٍ | عالٍ | توقيع الكود، إرسال الملفات مسبقاً لـ Microsoft Defender وVirusTotal، بناء شفاف مفتوح المصدر، عدم استخدام تقنيات تشبه البرمجيات الخبيثة (حقن DLL في المتصفح كما يفعل IDM — **نحن نستخدم الإضافة الرسمية فقط**). |
| **تغييرات Manifest V3 والمتصفحات** | متوسط | عالٍ | الاعتماد فقط على APIs مستقرة وموثقة، طبقة تجريد (WXT)، متابعة مستمرة لقنوات Chromium، وFallback آمن يضمن عدم فقد التحميل. |
| **حظر الخوادم بسبب كثرة الاتصالات** | متوسط | متوسط | حد أقصى لكل خادم، AIMD، احترام `429`/`Retry-After`، ذاكرة تفضيلات لكل نطاق. |
| **تغيّر مواقع الفيديو باستمرار** | عالٍ | متوسط | فصل منطق المواقع في Plugins/yt-dlp قابلة للتحديث المستقل عن البرنامج. |
| **تلف قاعدة البيانات أو الإعدادات عند انقطاع الكهرباء** | منخفض | عالٍ | WAL + Checkpoint بعد Flush، كتابة ذرية للإعدادات + `.bak`، `PRAGMA quick_check` والتعافي التلقائي من `.vortex.meta`. |
| **تسرب بيانات حساسة في الـ Logs أو تقارير الأخطاء** | متوسط | عالٍ | `secrecy`/`zeroize`، `RedactedUrl`، اختبار آلي في CI يمنع الدمج عند أي تسرب، ومعاينة للمستخدم قبل التصدير. |
| **مخاطر قانونية (حقوق النشر)** | منخفض | عالٍ | لا كسر DRM إطلاقاً، شروط استخدام واضحة، أداة محايدة كالمتصفح. |
| **منحنى تعلم Rust للفريق** | متوسط | متوسط | توثيق، Pair programming، أمثلة وقوالب داخلية، البدء بالـ Domain البسيط. |
| **تعقيد WebView2 على أنظمة قديمة** | منخفض | متوسط | المُثبّت يتحقق ويثبّت WebView2 Evergreen تلقائياً. |
| **Scope Creep (تضخم الميزات)** | عالٍ | عالٍ | Roadmap صارمة، كل ميزة مرتبطة بمرحلة، Feature Flags، "لا" افتراضية لأي ميزة خارج المرحلة. |

---

## 29. سجل القرارات المعمارية (ADRs)

> الملفات الرسمية الكاملة لكل قرار موجودة في [docs/adr/README.md](./adr/README.md).

| # | القرار | الحالة |
|---|---|---|
| ADR-001 | استخدام **Rust (Edition 2024)** للمحرك وكل المكونات الأصلية | ✅ Accepted |
| ADR-002 | استخدام **Tauri 2 + React 19 + TypeScript** للواجهة بدلاً من Electron/WinUI | ✅ Accepted |
| ADR-003 | معمارية **Hexagonal + Layered + DDD** مع فرض قاعدة الاعتمادية آلياً | ✅ Accepted |
| ADR-004 | نموذج **Actor** مع قنوات محدودة وبدون حالة مشتركة | ✅ Accepted |
| ADR-005 | فصل **Core / UI / Bridge** في عمليات مستقلة وتدمير WebView عند الإغلاق | ✅ Accepted |
| ADR-006 | **Native Messaging + Named Pipes** وعدم فتح أي منفذ TCP محلي | ✅ Accepted |
| ADR-007 | **الكتابة الموضعية المتناثرة (`FSCTL_SET_SPARSE`)** مع `VolumeSpaceManager` وبديل exFAT بدلاً من التجميع أو Zero-Fill | ✅ Accepted |
| ADR-008 | **SQLite WAL** + متانة ثنائية المستوى (OS Page Cache + `AbortOnDrop` Epoch-Snapshot Checkpoint عند `128 MiB/4s` أو `checkpoint_interval_secs` الافتراضي `20s`, `5..=120s` + حاجز حصري عند Pause/Shutdown/Cancel/Complete — مُوسّع بـ `ADR-022`) | ✅ Accepted & Extended |
| ADR-009 | **التقسيم الهجين بالعقود التكيّفية (Keep-Alive) + Work Stealing + End-Game + BBR/Gradient2 Concurrency** | ✅ Accepted & Extended |
| ADR-010 | **Protobuf v3** لبروتوكول IPC الداخلي مع قواعد تطور صارمة | ✅ Accepted |
| ADR-011 | **عدم دعم كسر DRM** نهائياً | ✅ Accepted |
| ADR-012 | **WASM (`wasmtime`)** لنظام الإضافات *(Phase 3)* | 🗓️ Proposed (Phase 3) |
| ADR-013 | ترخيص **`GPL-3.0-or-later`** (مع توزيع macOS مباشر عبر Notarized DMG و`MPL-2.0` لغلاف الإضافة عند الحاجة) | ✅ Accepted |
| ADR-014 | **صفر Telemetry** افتراضياً | ✅ Accepted |
| ADR-015 | **تصنيف الأخطاء الموحّد (`VTX-*`) وسياسة Zero-Panic** (`deny(unwrap_used/expect_used/panic)`) + React Error Boundaries | ✅ Accepted |
| ADR-016 | **التتبع الموزّع (`trace_id`) + السجلات المنظمة JSONL + Flight Recorder + حجب الأسرار الآلي (`secrecy`/`zeroize`)** | ✅ Accepted |
| ADR-017 | **دورة الحياة والتعافي الذاتي** (Single-Instance Mutex، الإيقاف اللطيف مع `WM_QUERYENDSESSION`، وتعافي SQLite/Config الذري) | ✅ Accepted |
| ADR-018 | **تجريد الزمن (`Clock` Trait) وحقن الأعطال (Failpoints)** لضمان حتمية الاختبارات | ✅ Accepted |
| ADR-019 | **الحماية من SSRF/UNC NTLM Leak وخصوصية مراقبة الحافظة** (`ExcludeClipboardContentFromMonitorProcessing`) | ✅ Accepted |
| ADR-020 | **محرك YouTube والوسائط الهجين (v1.0):** `yt-dlp` المُدار للاستخراج + محرك Rust Range-Chunks للتسريع المتوازي + `FFmpeg -c copy` | ✅ Accepted |
| ADR-021 | **محرك السرعة القصوى (`Phase 1.7`):** `Per-Worker 2–4 MiB Coalescing` + `Concurrent Overlapped IOCP` + `High-BDP HTTP/2` + `BBR/Gradient2 Auto-Scaling` + `Multi-IP Striping` + `Lock-Free Hot Path` | ✅ Accepted |
| ADR-022 | **استقرار السرعة القصوى (`Phase 1.8` / `v0.1.1`):** `Non-Blocking Epoch Checkpointer (RwLock::read)` + `Double-Buffered Async Write Pipeline (depth=2)` + `12s/25s Staggered Leases & H2 85% Prefetch` + `BBRv3 PROBE_CRUISE` + `2.5s SlidingWindowSpeed` | ✅ Accepted |

**قالب الـ ADR:**

```markdown
# ADR-XXX: <Title>
- Status: Proposed | Accepted | Superseded by ADR-YYY
- Date: YYYY-MM-DD
## Context            — what problem and forces are at play?
## Decision Drivers   — key engineering drivers (performance, security, simplicity...)
## Considered Options — at least 2 alternatives with pros/cons
## Decision           — what we chose
## Consequences       — positive, trade-offs, and CI verification/enforcement
```

---

## 30. الملاحق

### 30.1 ملحق أ: أنواع رسائل بروتوكول الإضافة والـ IPC (v1)

> المخطط الكامل المرجعي موجود في [Protocol-Spec.md](./Protocol-Spec.md).

| الاتجاه | النوع | الوصف |
|---|---|---|
| Ext/CLI → Core | `hello` | المصافحة: إصدار العميل، نوعه، نطاق الإصدارات، القدرات، `trace_id`. |
| Core → Ext/CLI | `hello.ack` | النسخة المتفاوض عليها، القدرات المدعومة (شاملة `"media"`)، أحدث قواعد الالتقاط (`CaptureRules`)، ولغة الواجهة المتزامنة (`language`: `"en"` افتراضياً أو `"ar"`). |
| Ext → Core | `download.handoff` | تسليم تحميل (انظر §13.4) مع الكوكيز والـ CHIPS و`trace_id`. |
| Core → Ext | `download.handoffAck` | قرار القبول بعد الـ Probe (`accepted` أو `fallback_to_browser` + `fallback_reason`). |
| Ext → Core | `download.batch` | تسليم عدة روابط دفعة واحدة (Grab all links). |
| Ext → Core | `media.detected` | اكتشاف وسائط/Manifest أو صفحة فيديو في تبويب (مع `mediaKind` و`sizeBytes` و`tabId` الاختيارية). |
| Ext → Core | `media.inspect` | طلب فحص صفحة فيديو أو Manifest (`.m3u8`/`.mpd`) مع `Referer`/`User-Agent` وكوكيز `normal + CHIPS` (تُغلّف بـ `SecretString`) عبر `MediaEnginePort`. |
| Core → Ext | `media.inspectResp` | إرجاع العنوان، المدة، المصنّف، الجودات المتاحة (`2160p60 4K`..`720p`/`MP3`/`M4A` مع `height`/`fps`) والترجمات (`en`/`ar`). |
| Ext → Core | `media.download` | المستخدم اختار تحميل فيديو/بث بجودة وترجمات محددة (مع `referrer`/`title`/`mediaKind` الاختيارية). |
| Core → Ext | `media.downloadAck` | تأكيد جدولة مهمة تحميل الوسائط (`jobId`, `accepted`, `formatId`, `title`, `targetPath`). |
| Core → Ext | `linkRefresh.begin` | ادخل وضع التقاط لتحديث رابط تحميل منتهي الصلاحية. |
| Ext → Core | `linkRefresh.candidate` | طلب جديد مرشح لتحديث الرابط (يخضع لفحص تطابق أول `64 KiB`). |
| Core → Ext | `settings.changed` | دفع تحديث قواعد الالتقاط ولغة الواجهة (`language: "en" | "ar"`) حياً للإضافة. |
| Core → Ext | `diagnostics.dumpReq` | طلب سجلات الـ Ring Buffer من الإضافة لضمها لحزمة التشخيص. |
| Ext → Core | `diagnostics.dumpResp` | إرسال سجلات الإضافة المنظفة من الأسرار. |
| Client → Core | `health.checkReq` / `Resp` | فحص صحة Core وSQLite والـ Named Pipe والمساحة الحرة. |
| Instance → Core | `bringToFront` | رفع النافذة وتمرير رابط عند تشغيل نسخة ثانية (Single-Instance). |
| كلاهما | `ping` / `pong` | فحص الاتصال الحي كل 30 ثانية. |
| كلاهما | `error` | خطأ منظم (`ApiError` موحّد بين Channel A وChannel C): `{ code, category, recoverability, userMessageKey, messageParams, suggestedActions, technicalDetail, traceId }` حيث `recoverability` كائن مميّز (`{ kind: "Transient", retryAfterMs? } \| { kind: "UserActionRequired" \| "Permanent" \| "SelfHealed" \| "IsolatedBug" }`). |

### 30.2 ملحق ب: الإعدادات الافتراضية الفعلية (`AppConfig::default()` — `crates/vortex-application/src/config.rs`)

| الحقل / الإعداد | القيمة الافتراضية | النطاق / الملاحظات |
|---|---|---|
| `schema_version` | `1` | يجب تطابقها مع `CURRENT_CONFIG_SCHEMA_VERSION` وإلا `VTX-DB-001` |
| `max_connections_per_download` | `8` | `1..=32` (يتوسع ديناميكياً حتى `32` عند تفعيل `auto_scale_connections`، أو يُقفل تلقائياً على `1..2` للخوادم المقيدة) |
| `auto_scale_connections` | `true` | تفعيل التوسع التكيّفي `BBRv3 PROBE_CRUISE / Gradient2` |
| `enable_http2` | `true` | تفعيل `HTTP/2` عالي الـ BDP (`16/64 MiB`, `.adaptive_window(false)`) مع رجوع تلقائي لـ `HTTP/1.1` |
| `max_concurrent_downloads` | `3` | `1..=16` (الطابور الرئيسي) |
| `checkpoint_interval_secs` | **`20`** | `5..=120` ثانية (تُحترم بأمانة دون قيد `10s` اصطناعي وفق `C2-035`، مع تفريغ خلفي مبكر عبر `RwLock::read()` عند `128 MiB` متسخة بعد `min 4s` وحاجز حصري عند `Pause`/`Shutdown`/`Cancel`/`Finalize`) |
| `idle_timeout_secs` | `30` | `5..=300` ثانية (مراقب التوقف Stall Watchdog) |
| `max_retries` | `10` | `0..=50` (مع Decorrelated Full-Jitter Backoff) |
| `min_free_disk_bytes` | `256 MiB` | `>= 64 MiB` (حد الإيقاف التلقائي + الحجز المنطقي للـ Sparse Files) |
| `default_download_dir` | **`%USERPROFILE%\Downloads`** | مسار مطلق غير UNC وخالٍ من `..` (وبديل `%LOCALAPPDATA%\Vortex\Downloads` عند غياب `USERPROFILE`/`HOME`) |
| `auto_start_handoff` | `false` | التأكيد الذكي إلزامي افتراضياً؛ يُمنع البدء الصامت للملفات التنفيذية/المشبوهة مطلقاً |
| `warm_instant_webview` | `false` | تدمير `WebView2` عند الإغلاق للـ Tray لإبقاء Idle `< 60 MiB` |
| `prevent_sleep_while_active` | `true` | استدعاء `SetThreadExecutionState` أثناء وجود تحميلات نشطة |
| `clipboard_monitor_enabled` | `true` | مراقب الحافظة الآمن (`ADR-019`: بوابة 3 صيغ لمديري كلمات المرور + `blake3::keyed_hash`) |
| `theme` | `system` | `system` \| `light` \| `dark` (OKLCH) |
| `language` | **`"en"`** | `"en"` (LTR افتراضي) \| `"ar"` (RTL مع تبديل حي ومزامنة للإضافة) |
| `global_speed_limit_bps` | `None` (غير محدود) | `None` أو `>= 1` بايت/ثانية (`Some(0)` مرفوض بـ `VTX-SEC-001`) |
| `allow_private_network` | `false` | حظر SSRF للشبكات الخاصة وLoopback افتراضياً (`TH-26`) |
| `pause_on_metered_network` | `false` | إيقاف تلقائي على اتصالات Windows المقاسة (`INetworkCostManager`) واستئناف عند التحرر |
| `capture_rules` | `enabled: true`, `min_file_size_bytes: 1 MiB` (`1..=10 GiB`), `30` امتداداً، `12` نوع MIME، `excluded_hosts: ["localhost", "127.0.0.1"]`, `capture_in_incognito: false` | تُدفع للإضافة حياً عبر `hello.ack` و`settings.changed` |
| `feature_flags` | `enable_http3: false`, `enable_ledbat: false`, `enable_wasm_plugins: false`, `enable_youtube_hybrid: true` | أعلام تشغيل محلية (Kill Switches) |
| التحديث التلقائي وTelemetry | **لا يوجد محدث تلقائي في `v0.x`** (`Stage PR-4 / P2-T22`) · **Telemetry معطّل دائماً (`ADR-014`)** | صفر اتصالات خلفية غير مطلوبة في `v0.1.1` |

### 30.3 ملحق ج: سجل أكواد الأخطاء المعتمد (`29` كوداً — مطابق `1:1` مع `crates/vortex-error/src/codes.rs`)

| الكود | القابلية للاستعادة (`Recoverability`) | المعنى | الإجراءات الافتراضية (`SuggestedAction`) |
|---|---|---|---|
| `VTX-NET-001` | `Transient` | فشل حل DNS | `Retry`, `CheckConnection` |
| `VTX-NET-002` | `Transient` | انقطاع الاتصال / Timeout | `Retry` |
| `VTX-NET-003` | `Permanent` | خطأ شهادة TLS (غير موثوقة أو منتهية — لا تجاوز صامت) | `CopyDiagnostics` |
| `VTX-NET-004` | `Transient` | الخادم يطلب التهدئة (`429 Too Many Requests`) | `Retry` |
| `VTX-NET-005` | `Transient` | استجابة بروتوكولية مشوهة (`MalformedResponse`: ترويسة `Content-Length` أو `Content-Range` غير صالحة) | `Retry` |
| `VTX-RES-001` | `Permanent` | المورد غير موجود (`404 Not Found`) | `InspectUrl` |
| `VTX-RES-002` | `UserActionRequired` | انتهت صلاحية الرابط (`403` / `410`) | `RefreshLink`, `OpenReferrerInBrowser` |
| `VTX-RES-003` | `UserActionRequired` | تغيّر الملف على الخادم أثناء الاستكمال (Validator mismatch) | `RestartFromBeginning` |
| `VTX-RES-004` | `SelfHealed` | الخادم لا يدعم Range (رد `200` بدل `206` — انتقال تلقائي لاتصال واحد) | *(تلقائي — `[]`)* |
| `VTX-RES-005` | `SelfHealed` | الخادم يقيّد عدد الاتصالات المتزامنة (`403`/`429` على عمال إضافيين — خفض تلقائي سلس) | *(تلقائي — `[]`)* |
| `VTX-RES-006` | `UserActionRequired` | الموقع يطلب تحقق `CAPTCHA` أو استُنفدت حصة التحميل المجانية (`ADR-011`) | `OpenReferrerInBrowser`, `Retry` |
| `VTX-AUTH-001` | `UserActionRequired` | مطلوب تسجيل دخول (`401`) أو مصادقة بروكسي (`407`) | `EnterCredentials` |
| `VTX-AUTH-002` | `UserActionRequired` | انحراف ساعة نظام Windows أبطل صلاحية الرابط الموقّع (`Clock Skew`) | `SyncSystemClock`, `Retry` |
| `VTX-DISK-001` | `UserActionRequired` | المساحة غير كافية على القرص (`ENOSPC` / حد `256 MiB`) | `ChangeFolder`, `FreeDiskSpace`, `Retry` |
| `VTX-DISK-002` | `UserActionRequired` | لا توجد صلاحية كتابة في المجلد (`EACCES`) | `ChangeFolder` |
| `VTX-DISK-003` | `Transient` | الملف مقفل مؤقتاً من مضاد الفيروسات أو برنامج آخر (`ERROR_SHARING_VIOLATION`) | `Retry` |
| `VTX-DISK-004` | `UserActionRequired` | القرص الخارجي غير متصل أثناء النقل | `ReconnectDrive`, `Retry` |
| `VTX-DISK-005` | `UserActionRequired` | حجم الملف (`> 4 GiB - 1`) يتجاوز سقف نظام ملفات `FAT32` | `ChangeFolder` |
| `VTX-DISK-006` | `UserActionRequired` | الملف المؤقت `.vortex` حُذف خارجياً قبل الاستئناف (`UX-M03`) | `RestartFromBeginning`, `ChangeFolder` |
| `VTX-INTG-001` | `Permanent` | عدم تطابق بصمة الملف أو حجمه النهائي (Hash Mismatch) | `RestartFromBeginning` |
| `VTX-DB-001` | `UserActionRequired` | تلف SQLite أو فشل الترحيل أو قاعدة أحدث من إصدار التطبيق | `UpdateVortex`, `ExportDiagnostics` |
| `VTX-IPC-001` | `Transient` | تعذر وصول الإضافة أو العميل إلى Vortex Core | `RepairBrowserBridge`, `Retry` |
| `VTX-IPC-002` | `UserActionRequired` | عدم توافق إصدار بروتوكول IPC بين العميل والـ Core | `UpdateVortex` |
| `VTX-IPC-003` | `Permanent` | إطار IPC بطول غير صالح (`0` أو يتجاوز `MAX_FRAME_BYTES`) | `ExportDiagnostics`, `CopyDiagnostics` |
| `VTX-IPC-004` | `Transient` | تجاوز معدل رسائل IPC المسموح (`> 100 msg/s`) | `Retry` |
| `VTX-SEC-001` | `Permanent` | مخالفة سياسة أمنية (Path Traversal، `Symlink/Junction TOCTOU`، `UNC`، `SSRF`، حدود الترويسات/الروابط) | `CopyDiagnostics` |
| `VTX-SEC-002` | `Permanent` | اكتشاف حماية DRM غير مدعومة (`ADR-011`) | `CopyDiagnostics` |
| `VTX-SEC-003` | `Permanent` | حجر أو حذف الملف بواسطة مضاد الفيروسات / Windows Defender (`UX-M06`) | `OpenWindowsSecurity`, `CopyDiagnostics` |
| `VTX-BUG-001` | `IsolatedBug` | خطأ داخلي غير متوقع أو Panic معزول داخل Actor عن باقي التحميلات | `ExportDiagnostics`, `CopyDiagnostics` |

### 30.4 ملحق د: مصفوفة توافق الإصدارات (Version Compatibility Matrix)

| الحد الفاصل | سياسة التوافق |
|---|---|
| **Extension ↔ Bridge ↔ Core** | دعم متبادل للإصدار الحالي والإصدارين السابقين (**N, N-1, N-2**) عبر `v` + Capability Negotiation — تحديث الإضافة من المتجر لا يكسر برنامجاً أقدم والعكس. |
| **Core ↔ SQLite Schema** | ترقية تلقائية للأمام فقط مع نسخة احتياطية إلزامية قبل الترحيل. عند تشغيل إصدار أقدم على قاعدة أحدث: رفض نظيف برسالة واضحة (`VTX-DB-001`) بدلاً من إتلاف البيانات. |
| **Core ↔ Config (`config.toml`)** | حقول جديدة لها قيم افتراضية؛ الحقول المجهولة تُتجاهل مع `WARN` ولا تمنع الإقلاع. |

### 30.5 ملحق هـ: مسرد المصطلحات

| المصطلح | الشرح |
|---|---|
| **Range Request** | طلب HTTP لجزء محدد من الملف (`Range: bytes=100-200`) — أساس التقسيم والاستكمال. |
| **ETag** | بصمة يرسلها الخادم لإصدار الملف — تتغير إذا تغير الملف. |
| **Backpressure** | آلية تجعل المنتج السريع يبطئ عندما يكون المستهلك بطيئاً، لمنع امتلاء الذاكرة. |
| **Actor** | وحدة مستقلة تملك حالتها وتتواصل فقط بالرسائل. |
| **Bulkhead Pattern** | عزل الأعطال بحيث سقوط وحدة واحدة لا يُغرق النظام كله. |
| **Flight Recorder** | مخزن دائري في الذاكرة يسجل أحداث التشخيص التفصيلية ويفرغها للقرص فقط عند وقوع خطأ. |
| **Trace ID** | معرّف فريد يرافق الطلب عبر كل العمليات لربط السجلات معاً. |
| **Failpoint** | نقطة حقن أعطال مخصصة للاختبارات لمحاكاة انقطاع كهرباء أو خطأ قرص في لحظة محددة بدقة. |
| **EWMA** | متوسط متحرك أُسّي — يعطي وزناً أكبر للقيم الحديثة. |
| **AIMD** | زيادة جمعية / نقصان ضربي — الخوارزمية التي يستخدمها TCP للتحكم بالازدحام. |
| **Token Bucket** | خوارزمية تحديد معدل: "دلو" يمتلئ بالرموز بمعدل ثابت وكل بايت يستهلك رمزاً. |
| **WAL** | Write-Ahead Logging — تقنية SQLite لكتابات آمنة وسريعة وقراءات متزامنة. |
| **Native Messaging** | الآلية الرسمية للمتصفحات للتواصل بين إضافة وبرنامج مثبت على الجهاز. |
| **MV3** | Manifest V3 — الجيل الحالي من نظام إضافات المتصفحات. |
| **QUIC / HTTP/3** | بروتوكول نقل حديث من Google فوق UDP، أسرع في إنشاء الاتصال وأفضل مع فقد الحزم. |
| **HLS / DASH** | بروتوكولات بث الفيديو المجزّأ (الفيديو مقسم لمقاطع صغيرة مع ملف فهرس). |
| **Muxing** | دمج مسارات الفيديو والصوت في ملف واحد بدون إعادة ترميز. |
| **Mark-of-the-Web** | علامة يضعها Windows على الملفات المحملة من الإنترنت لتفعيل فحوصات الأمان. |
| **SBOM** | قائمة مكونات البرنامج — شفافية سلسلة التوريد. |
| **Hedged Request** | إرسال طلب مكرر لنفس العمل واعتماد أسرع رد — لتقليل زمن الذيل. |

---

## ✅ الحالة التنفيذية والخطوات التالية

1. **ما تم إنجازه والتحقق منه بالكامل (`Phase 0` → `Phase 1.8` + `Phase 1.9 Waves 0–5` + `Phase 2 Core P2-T03..P2-T15` ✅ — `v0.1.1` Hardened):** جميع الأساسات الهندسية (`17` عضواً في Cargo Workspace = `14` production crates/binaries + `3` tools، و`4` حزم TypeScript، بـ Rust `1.100.0` المثبّتة)، النطاق النقي (`Download` `312 B`، `AppEvent` `48 B`)، محرك الـ Actors مع `HierarchicalRateLimiter` و`MultiQueueScheduler` و`LinkRefreshCoordinator` و`ClipboardMonitor`، طبقة القرص `IocpDispatcher` + `AlignedSlabPool` + `IntegrityVerifier` (`BLAKE3`/SHA-NI/`Repr-Digest`)، التثبيت الخلفي غير الحاجب (`AbortOnDrop` `CheckpointCoordinator` عبر `RwLock::read()` عند `128 MiB/4s` أو `checkpoint_interval_secs` الافتراضي `20s`)، أنبوب الكتابة المزدوج (`depth = 2`)، العقود الطويلة مُزاحة الطور (`12s` H1.1 / `25s` H2 بـ `.adaptive_window(false)` واستباق `85%`)، `BBRv3 PROBE_CRUISE` و`60s` `WindowedMinFilter`، بروتوكول `vortex-proto-ftp` (FTP/FTPS)، محرك `vortex-media` (YouTube/HLS/DASH + `AES-128` + `MediaToolchainManager` الموقّع + وصفة `tools/ffmpeg-min-build/` المتوافقة مع GPLv3)، الوسيط الرشيق `vortex-bridge.exe` (`701.50 KiB` / `718 KB < 760 KB` عبر `JsonObj` codecs)، الإضافتان `chrome-mv3` (`194.27 KiB`) و`firefox-mv3` (`196.15 KiB`) مع الكبسولة العائمة المعزولة `Closed Shadow DOM` و`Aho-Corasick`، الواجهة المكتبية ثنائية اللغة (`176.06 KiB` gzip `< 200 KiB`)، مثبّتا Windows بلا UAC (`NSIS` `7.71 MiB` و`WiX MSI` وقت الترجمة `11.01 MiB < 15 MiB` مع ربط المتصفحات الأربعة `HKCU`)، وبوابة `vortex-arch-check` (`0`-entry `GOD_FILE_ALLOWLIST`, `<= 650` Prod LOC).
2. **المتبقي لإطلاق `v1.0` العام (`Stage PR-1..PR-4` بعد إغلاق بوابة `Wave 5`):** `Stage PR-1` (`P2-T16` البروكسي والمصادقة الكاملة) ← `Stage PR-2` (تجديد الواجهة Charcoal/Copper + `P2-T17` شاشات YouTube/Batch/Settings/Onboarding) ← `Stage PR-3` (`P2-T18` تدقيق WCAG 2.2 AA وVisual Regression) ← `Stage PR-4` (`P2-T19..P2-T23`: Fuzzing، Chaos/Mutants، Crash Minidumps الاختيارية، التحديث الموقّع `tauri-plugin-updater`، توقيع Azure Trusted Signing، SLSA L3 وCycloneDX SBOM).

> **"اجعله يعمل، ثم اجعله صحيحاً، ثم اجعله سريعاً"** — Kent Beck
> وفي Vortex: نصممه **آمناً، مرصوداً (Observable)، صحيحاً، وسريعاً من اليوم الأول**، لأن الموثوقية والسرعة هما المنتج نفسه.
