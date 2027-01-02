# ✅ Vortex Download Manager — خطة التنفيذ وشجرة البناء المتسلسلة (Master Topological Execution Plan)

> **المراجع الهندسية المعتمدة:**
> - [Vortex-Architecture-Design.md](./Vortex-Architecture-Design.md) (الإصدار `0.9 — Post-Wave-5 Hardened Architecture + Phase 2 Core (P2-T03..P2-T15)`)
> - [Engineering-Standards.md](./Engineering-Standards.md) · [Protocol-Spec.md](./Protocol-Spec.md) · [Threat-Model.md](./Threat-Model.md) (`TH-01` → `TH-33`) · [Design-System.md](./Design-System.md) · [ADRs](./adr/README.md) (`ADR-001` → `ADR-022`)
> - **مراجع Phase 1.5 المنجزة ✅:** [Smart-Capture-And-Anti-Abuse-Spec.md](./Smart-Capture-And-Anti-Abuse-Spec.md) · [Creative-UI-And-Brand-Overhaul-Spec.md](./Creative-UI-And-Brand-Overhaul-Spec.md)
> - **مراجع Phase 1.6 المنجزة ✅:** [Host-Resilience-And-Contract-Integrity-Spec.md](./Host-Resilience-And-Contract-Integrity-Spec.md) · [Cybersecurity-Layers-And-Misuse-Prevention-Spec.md](./Cybersecurity-Layers-And-Misuse-Prevention-Spec.md)
> - **مراجع Phase 1.7 المنجزة ✅:** [Ultra-High-Throughput-Engine-Spec.md](./Ultra-High-Throughput-Engine-Spec.md) · [ADR-021](./adr/0021-ultra-high-throughput-iocp-and-adaptive-transport.md)
> - **مراجع Phase 1.8 المنجزة ✅ (`v0.1.1`):** [Steady-Line-Rate-And-Zero-Stall-Spec.md](./Steady-Line-Rate-And-Zero-Stall-Spec.md) · [ADR-022](./adr/0022-zero-stall-pipelined-io-and-steady-line-rate.md)
> - **مراجع Phase 1.9 — مخططات المعالجة الجذرية (`339/339` عيب — مكتملة ومغلقة `Waves 0–5` ✅):** [00-MASTER-REMEDIATION-PLAN.md](./remediation/00-MASTER-REMEDIATION-PLAN.md) · [BP01 Security](./remediation/01-SECURITY-AND-ZERO-LEAKAGE-BLUEPRINT.md) · [BP02 Concurrency/FFI/Durability](./remediation/02-CONCURRENCY-UNSAFE-AND-DURABILITY-BLUEPRINT.md) · [BP03 Transport/Engine/Media](./remediation/03-TRANSPORT-ENGINE-AND-MEDIA-BLUEPRINT.md) · [BP04 Contracts/UI/Extension](./remediation/04-CONTRACTS-DESKTOP-UI-AND-EXTENSION-BLUEPRINT.md) · [BP05 Tooling/Installers/Modularization/Docs](./remediation/05-TOOLING-INSTALLERS-MODULARIZATION-AND-DOCS-BLUEPRINT.md)
> - **مرجع Stage PR-2A — المخطط الرئيسي لإعادة تصميم الهوية والواجهة وتوحيد الإصدار `v1.0.0` (`UI-01` → `REL-01`):** [V1-UI-Overhaul-Master-Blueprint.md](./V1-UI-Overhaul-Master-Blueprint.md)
>
> **📊 ملخص الحالة الراهنة (Phase 0 → Phase 1.8 + Phase 2 Backend/Extension Core `P2-T03..P2-T15` منفّذة | بوابة Phase 1.9 إلزامية ومغلقة قبل استكمال Phase 2):**
> - ✅ **Phase 0 → Phase 1.8 + Phase 2 Backend/Extension Core (`P2-T03..P2-T15`) Implemented:**
>   1. **Phase 0** (`P0-T01` → `P0-T18`) + **Phase 1 MVP** (`P1-T01` → `P1-T37`: النطاق النقي، SQLite WAL، DPAPI، الملفات المتناثرة `FSCTL_SET_SPARSE`، محرك HTTP/TLS و`WSAIoctl`، شجرة الـ Actors وتعذيب `100×`، الوسيط `vortex-bridge.exe` بـ `FILE_FLAG_OVERLAPPED`).
>   2. **Phase 1.5** (`P1.5-T01` → `P1.5-T12`: تأكيد التحميل الذكي، الفاحص السحري، حارس عواصف الإعلانات `Burst Quarantine`، نافذة الـ Tray المدمجة `580×520`، تكامل Win32 COM الأصلي، شعار Vortex الشعاعي وحزمة الأيقونات، ومساحة العمل المكتبية `Edge-to-Edge Mica`).
>   3. **Phase 1.6** (`P1.6-T01` → `P1.6-T14`: التدرج البطيء الموزون + الخفض السلس غير القاتل للتوازي واسترداد العقود + `SmartHostProfileCache`، توحيد عقد `ApiError` وتوليد `tauri-specta` في `generated.ts`، الطبقات الأمنية الخمس `TH-26` → `TH-33` ومنظومة منع أخطاء الاستخدام `UX-M01` → `UX-M12`).
>   4. **Phase 1.7** (`P1.7-T01` → `P1.7-T12`: `Per-Worker 2 MiB Coalescing` + `FILE_FLAG_OVERLAPPED` IOCP + `32 MiB` Semaphore، `512 KiB` HTTP/1.1 Read Buf، `High-BDP HTTP/2 (16/64 MiB)`، `Multi-IP CDN Striping`، `SmartHostProfileCache`، `BBR/Gradient2 + AIMD Auto-Scaler (1..32)`، `End-Game Hedged Requests`).
>   5. **Phase 1.8 (`v0.1.1`)** (`P1.8-T01` → `P1.8-T11`: التثبيت الخلفي غير الحاجب `Epoch-Snapshot`، أنبوب الكتابة المزدوج `depth = 2`، عقود `12s`/`25s` مُزاحة الطور + استباق `HTTP/2 85%`، `BBRv3 PROBE_CRUISE`، تفكيك `worker/`، عزل الـ Panic عبر `worker_joins` `VTX-BUG-001`، والسياسة الثنائية الافتراضية `"en"` LTR).
>   6. **Phase 2 Backend/Extension Core (`P2-T03`, `P2-T04`, `P2-T06` → `P2-T15`):** `HierarchicalRateLimiter`، `IntegrityVerifier` (BLAKE3/SHA-NI)، `vortex-proto-ftp` (FTP/FTPS)، `MediaToolchainManager` + `tools/ffmpeg-min-build/`، `vortex-media` (YouTube/HLS/DASH + `AES-128`)، مكتشف الوسائط وربط `media.*`، الكبسولة العائمة المعزولة `Closed Shadow DOM`، `Batch Grabber` (`Aho-Corasick`)، دعم **Firefox MV3**، `MultiQueueScheduler`، `Link Refresh` مع فحص `64 KiB`، و`Clipboard Monitor`.
> - 🔬 **Forensic Audit COMPLETE (`348/348` files, `339` defects) & Remediation Blueprints COMPLETE (`docs/remediation/00..05-*.md`):** اكتمل التدقيق الجنائي الشامل لكامل المستودع (`docs/audit/00..05-*.md`) وتصميم مخططات المعالجة الجذرية لـ `339/339` عيباً (`66 P0` · `181 P1` · `65 P2` · `27 P3`) موزعة على `6` موجات طوبولوجية مقفلة (`Wave 0` → `Wave 5`).
> - 🛑 **HARD BLOCKING EXECUTION GATE:** **`Phase 1.9` (`Waves 0–5` | `339` Defects | `R0-T01` → `R5-T14`) MUST close green BEFORE starting `P2-T16` or the Charcoal/Copper Visual Overhaul + `P2-T17` (Stages `PR-1` → `PR-4`).**
>
> **الترخيص الرسمي:** `GPL-3.0-or-later` للمحرك والتطبيق، و`MPL-2.0 OR GPL-3.0-or-later` لغلاف الإضافة (انظر `ADR-013`).
> **متصفح التطوير الأساسي:** Brave (Chromium MV3) + مصفوفة اختبار Chrome / Edge / Firefox قبل الإصدار.

---

## 🧭 القواعد الهندسية الإلزامية لكل مهمة (Global Definition of Done)

لا تُعدّ أي مهمة في هذا الملف "مكتملة" (`[x]`) إلا إذا استوفت **جميع** الشروط التالية (معيار PRR — Production Readiness Review في كبرى شركات التقنية):

1. **الالتزام المعماري وشجرة الاعتماديات (Strict 5-Level Topological DAG):** لا كسر لقاعدة الاعتمادية (`Infrastructure → Application → Domain`)، ولا اعتمادية أمامية — كل مهمة في هذا الملف قابلة للترجمة والاختبار فور انتهاء المهمة التي تسبقها مباشرة.
2. **معالجة أخطاء صارمة (Zero-Panic & Typed Errors):**
   - صفر `.unwrap()` أو `.expect()` أو `panic!()` أو فهرسة غير آمنة في كود الإنتاج (مفروض بـ Clippy)، مع الحفاظ على `panic = "unwind"` في `[profile.release]` لضمان عمل عزل الـ Actors.
   - كل خطأ يحمل كوداً ثابتاً (`VTX-*`) وتصنيف استعادة (`Transient` / `UserActionRequired` / `Permanent`) و`trace_id`.
   - في الواجهة: لا أخطاء غير ملتقطة، مع `ErrorBoundary` ورسائل مترجمة (عربي/إنجليزي) + تفاصيل تقنية قابلة للطي.
3. **السجلات والمراقبة (Observability First):**
   - استخدام `tracing` مع Spans تحمل `trace_id` / `download_id` / `worker_id` (ممنوع `println!` أو `console.log` العشوائي في الإنتاج).
   - حجب الأسرار (`secrecy`/`zeroize`/`RedactedUrl`) — صفر تسريب للكوكيز أو التوكنز أو كلمات المرور.
   - احترام المسار الساخن (لا Log لكل حزمة بيانات).
4. **الاختبارات (Testing):** اختبارات Unit + Property-based (`proptest` للهياكل والخوارزميات) + Integration/Fault-Injection (`FakeClock` + `Failpoints`) لمسارات الخطأ، وتغطية ≥ 90% في `domain` و`engine` و`error`.
5. **الأمان (Security):** التحقق من كل مدخل خارجي (URLs، Headers، أسماء ملفات، رسائل IPC، استدعاءات العمليات الجانبية بدون Shell)، ولا `unsafe` بدون تعليق `// SAFETY:` ومراجعة خاصة.
6. **الجودة والتوثيق:** `cargo fmt` + `cargo clippy -D warnings` + `tsc --noEmit` + `eslint` كلها خضراء، و`rustdoc`/JSDoc للواجهات العامة، مع تحديث ADR إذا تغيّر قرار معماري.

---

## 🌳 شجرة التنفيذ المتسلسلة والاعتماديات (Topological Execution Flow)

كل سهم يمثل ترتيب تنفيذ إلزامي (لا يُبنى عنصر قبل اكتمال ما تحته):

```mermaid
flowchart LR
    subgraph P0["Phase 0: Foundations"]
        F1["0.1-0.2 Workspace + ADRs + arch-check"] --> F2["0.3 vortex-error + vortex-observability"]
        F2 --> F3["0.4 Protobuf Contracts + 0.5 Test Lab + 0.6 CI + 0.7 Design Tokens"]
    end

    subgraph P1["Phase 1: MVP (Strict Bottom-Up)"]
        M1["1.1 vortex-domain (Pure)"] --> M2["1.2 vortex-application (Core Ports/Traits)"]
        M2 --> M3["1.3 Storage · 1.4 Disk IO · 1.5 Network"]
        M3 --> M4["1.6 vortex-engine (Actors & Segmentation)"]
        M4 --> M5["1.7 Platform + Use Cases & Lifecycle"]
        M5 --> M6["1.8 vortex-ipc + vortex-bridge (<1MB)"]
        M6 --> M7["1.9 Brave Extension + 1.10 Tauri Desktop UI"]
        M7 --> M8["1.11 E2E + Perf Gate + <15MB Installer"]
    end

    subgraph P15["Phase 1.5: UX, Brand & Anti-Abuse Gate (Done)"]
        U1["1.5.1 Magic-Byte Sniffer + Burst Guard + Staged Pull Queue"] --> U2["1.5.2 Native Folder/Explorer Shell + Smart Confirmation Modal"]
        U2 --> U3["1.5.3 Vortex SVG Logo/Icons + Edge-to-Edge Creative UI + Settings"]
    end

    subgraph P16["Phase 1.6: Host Resilience, Contract Gate & 5-Layer Security (Done)"]
        H1["1.6.1 Canonical ApiError + Specta CI Gate + Domain RTLO/LNK/Lease Reclaim"] --> H2["1.6.2 Slow-Start + Non-Fatal Step-Down + Socket SSRF + NTFS Anti-TOCTOU"]
        H2 --> H3["1.6.3 IPC Rate-Limit + WebView2 Nav Lock + Misuse Guards + E2E Gate"]
    end

    subgraph P17["Phase 1.7: Ultra-High-Throughput Engine (Done)"]
        S1["1.7.1 Per-Worker 2-4MiB Coalescing + Concurrent Overlapped IOCP + 32-64MiB Backpressure"] --> S2["1.7.2 Decoupled 512KiB Read Buf + High-BDP HTTP/2 (16/64MiB) + Multi-IP Striping"]
        S2 --> S3["1.7.3 Smart Host Profile + BBR/Gradient2 Auto-Scale (1..32) + Lock-Free + End-Game"]
    end

    subgraph P18["Phase 1.8: Steady Line-Rate & Zero-Stall I/O (v0.1.1 — Done)"]
        L1["1.8.1 12s/25s Staggered Leases + SlidingWindowSpeed + BBRv3 PROBE_CRUISE"] --> L2["1.8.2 Non-Blocking Epoch Checkpointer (RwLock::read) + Double-Buffered Async Writes (depth=2)"]
        L2 --> L3["1.8.3 H2 85% Lookahead Prefetch + Live 500ms RTT EWMA + Slow-IP Quarantine + CV<8% Gate"]
    end

    subgraph P19["Phase 1.9: Forensic Audit Remediation (Waves 0-5 | 339 Defects | HARD GATE)"]
        R01["W0 Unblockers & Supply-Chain -> W1 L0-L2 Core & Protocol"] --> R23["W2 Storage/IO/Engine -> W3 Net/FTP/Media/IPC/Platform"]
        R23 --> R45["W4 Desktop Shell/UI/MV3 Ext -> W5 Installers/Modularization/Docs Truth"]
    end

    subgraph P2["Phase 2: v1.0 Public (T03-T15 Done; Phase 1.9 Closed -> Stages PR-1..PR-4 Unblocked)"]
        V1["2.1 Rate Limiter + SIMD BLAKE3/SHA-NI (Done)"] --> V2["2.2 YouTube/HLS/DASH + FTP + Ext MV3 + Queues/LinkRefresh/Clipboard (Done)"]
        V2 --> V3["PR-1 P2-T16 Proxy/Auth -> PR-2A UI-01..REL-01 v1.0 UI/Brand -> PR-2B P2-T17"]
        V3 --> V4["PR-3 P2-T18 WCAG 2.2 AA/Visual -> PR-4 P2-T19..P2-T23 Fuzz/Sign/Release"]
    end

    P0 --> P1 --> P15 --> P16 --> P17 --> P18 --> P19 --> P2 --> P3["Phase 3: v1.x (HTTP/3, SFTP, Metalink, CLI, WASM Plugins, Portable)"] --> P4["Phase 4: v2.0 (BitTorrent, macOS/Linux, Safari, LEDBAT++, IoRing)"]
```

---

# 🏗️ Phase 0 — الأساسات الهندسية والبنية التحتية (Foundations)

> **الهدف:** بناء "الخرسانة المسلحة" للمشروع قبل كتابة سطر واحد من منطق التحميل — بحيث يولد كل مكوّن منذ يومه الأول محمياً بـ Error Handling موحّد، وLogging/Tracing احترافي، واختبارات معمارية آلية، وخادم اختبار معادٍ (Test Lab).

## 0.1 هيكل المستودع وإعداد الأدوات (Monorepo & Tooling)
- [x] **`P0-T01`** تهيئة مستودع Git وإعداد ملفات الحوكمة القياسية: `.gitignore`، `.editorconfig`، `.gitattributes` (تثبيت LF)، `LICENSE` (**`GPL-3.0-or-later`** للمشروع و`MPL-2.0 OR GPL-3.0-or-later` في `extension/LICENSE` وفق `ADR-013`)، `SECURITY.md`، `CONTRIBUTING.md`، `CODE_OF_CONDUCT.md`، وقالب Pull Request.
- [x] **`P0-T02`** إنشاء `Cargo.toml` للـ Workspace (Rust Edition 2024، MSRV `1.100`، مع `[profile.release] lto = "thin", codegen-units = 1, panic = "unwind"` لضمان عمل عزل الـ Actors) و`rust-toolchain.toml` لتثبيت إصدار المترجم الدقيق (`channel = "1.100.0"`، مُحكَم في `R0-T01`), مع إعداد `[workspace.lints]` الصارم:
  - `unwrap_used = "deny"`, `expect_used = "deny"`, `panic = "deny"`, `indexing_slicing = "deny"`, `todo = "deny"`, `unimplemented = "deny"`, `dbg_macro = "deny"`, `print_stdout = "deny"`, `print_stderr = "deny"`, `await_holding_lock = "deny"`, `clippy::pedantic = "warn"`.
- [x] **`P0-T03`** إنشاء هيكل الـ Crates الأساسية الفارغة لمرحلتي الأساس والـ MVP (`vortex-error`, `vortex-observability`, `vortex-domain`, `vortex-application`, `vortex-engine`, `vortex-net`, `vortex-storage`, `vortex-io`, `vortex-ipc`, `vortex-platform`) + مجلدات `apps/desktop`, `apps/bridge`, `extension`, `proto`, `packages`, `tools` *(تُضاف `vortex-proto-ftp` و`vortex-media` في Phase 2، و`vortex-plugin-host` و`apps/cli` في Phase 3 تجنباً للكود الميت)*.
- [x] **`P0-T04`** إعداد `pnpm-workspace.yaml`، `tsconfig.base.json` (`strict: true`, `noUncheckedIndexedAccess: true`, `exactOptionalPropertyTypes: true`)، `eslint` (شاملة قاعدة منع `left/right` لصالح Logical Properties)، و`prettier` للواجهة والإضافة.
- [x] **`P0-T05`** إنشاء `justfile` موحّد لكل أوامر المطور: `just check`, `just fmt`, `just lint`, `just test`, `just test-cov`, `just audit`, `just arch-check`, `just dev-desktop`, `just dev-ext-brave`, `just proto-gen`.

## 0.2 الحوكمة المعمارية والقرارات (ADRs & Fitness Functions)
- [x] **`P0-T06`** كتابة ملفات الـ ADRs المعتمدة في `docs/adr/` (`ADR-001` حتى `ADR-020` شاملة تصحيحات النواة والشبكة ومحرك يوتيوب الهجين) باستخدام القالب القياسي. ✅ *(مكتمل: 20 ملف ADR + `docs/adr/README.md`)*
- [x] **`P0-T07`** إعداد `deny.toml` لـ `cargo-deny` (قائمة التراخيص الحرة المتوافقة مع `GPL-3.0-or-later`، منع `GPL-2.0-only` والتراخيص المغلقة، وفحص الثغرات والمصادر).
- [x] **`P0-T08`** بناء أداة **`tools/arch-check`** (Architecture Fitness Function) تعمل تلقائياً في CI للتحقق من:
  - احترام شجرة الاعتماديات ذات المستويات الخمسة (§6.4): منع `vortex-domain` من الاعتماد على أي مكتبة I/O أو `tokio`؛ ومنع `vortex-application` من الاعتماد على أي Crate في المستوى 3؛ ومنع `apps/bridge` من سحب اعتماديات المحرك الثقيلة.
  - عدم وجود `unsafe` غير مبرّر بتعليق `// SAFETY:`.

## 0.3 المستوى 0 و1: معالجة الأخطاء والمراقبة والسجلات (`vortex-error` & `vortex-observability`)
- [x] **`P0-T09`** بناء **`crates/vortex-error`** (المستوى 0 — صفر اعتماديات داخلية):
  - تعريف `ErrorCode` الثابت (`VTX-NET-*`, `VTX-RES-*`, `VTX-AUTH-*`, `VTX-DISK-*`, `VTX-INTG-*`, `VTX-DB-*`, `VTX-IPC-*`, `VTX-SEC-*`, `VTX-BUG-*`).
  - تعريف `ErrorCategory` و`Recoverability` (`Transient { retry_after }`, `UserActionRequired`, `Permanent`, `SelfHealed`, `IsolatedBug`).
  - تعريف `SuggestedAction` و`TraceId` (UUIDv7) و`ApiError` القابل للتسلسل عبر `serde` و`specta` وProtobuf، مع اختبارات Unit لثبات الأكواد وعدم تكرارها.
- [x] **`P0-T10`** بناء وحدة **حماية الأسرار (Redaction & Zeroization)** داخل `vortex-observability`:
  - مغلّفات `SecretString` (فوق `secrecy` + `zeroize`) للكوكيز ورؤوس المصادقة وكلمات المرور.
  - نوع `RedactedUrl` يزيل تلقائياً `user:pass@` ومعاملات الاستعلام الحساسة (`token`, `sig`, `key`, `auth`, `X-Amz-Signature`, `access_token`, ...) عند أي `Display`/`Debug` (مختبر بـ `proptest`).
  - دالة `sanitize_path_for_export` لاستبدال `%USERPROFILE%` بـ `<USERPROFILE>`.
- [x] **`P0-T11`** بناء **`crates/vortex-observability`** (المستوى 1 — نظام الـ Logging والتتبع):
  - تهيئة `tracing-subscriber` متعدد الطبقات: صيغة ملونة مقروءة في التطوير + صيغة **JSONL** منظمة في الإنتاج.
  - كاتب غير حاجب (`tracing_appender::non_blocking`) مع عداد `dropped_log_events` وسياسة تفضيل `ERROR/WARN` عند الضغط.
  - تدوير الملفات بحجم أقصى (10 MB × 5 ملفات) وضغط القديم بـ `gzip` وحذف ما يتجاوز 14 يوماً.
  - **Dynamic Runtime Reload** (`tracing_subscriber::reload::Handle`) لتغيير مستوى السجلات (`INFO ↔ DEBUG`) حياً بدون إعادة تشغيل، مع إطفاء تلقائي بعد 30 دقيقة.
  - **In-Memory Flight Recorder** (Ring Buffer لآخر 2,000 سجل `DEBUG` في RAM، يفرغ تلقائياً عند أي `ERROR` حرج أو `Panic`).
  - **Global Panic Hook** يسجل Backtrace منظم + `trace_id` ويفرّغ الـ Flight Recorder والـ Guard قبل الخروج.
  - عدادات ومقاييس محلية خفيفة (Local Metrics registry: Throughput، Error counters by `ErrorCode`، Latency histograms).
- [x] **`P0-T12`** كتابة **اختبار عدم تسرب الأسرار الآلي (Zero-Leakage CI Test)**: يحقن كوكيز وتوكنز ومسارات شخصية وهمية في مسارات Logging مختلفة ويثبت أن المخرجات (JSONL + Flight Recorder + Export) خالية 100% من أي سر.

## 0.4 العقود والاتصال أولاً (Contract-First Schemas)
- [x] **`P0-T13`** تعريف ملفات **`proto/vortex_ipc.proto`** (v1): الـ Envelope الموحّد (`protocol_version`, `message_id`, `reply_to`, `trace_id`, `timestamp_ms`)، رسائل `Hello`/`HelloAck` (Capability Negotiation)، `DownloadHandoff` (شاملة `top_level_site` للـ CHIPS)، `DownloadHandoffAck` (شاملة `fallback_to_browser` و`fallback_reason`)، رسائل الفيديو وLink Refresh، و`ApiError`.
- [x] **`P0-T14`** إعداد توليد الكود التلقائي للـ Protobuf في Rust (`prost-build` داخل `vortex-ipc` بميزة `client` خفيفة وميزة `server`) وأنواع TypeScript المشتركة في `packages/protocol` + اختبارات توافق (Golden Wire Tests) لمنع كسر التوافق الخلفي.

## 0.5 معمل الاختبار المعادي (`tools/test-lab`)
- [x] **`P0-T15`** بناء خادم **`tools/test-lab`** (Rust / Axum / Hyper) قابل للتحكم برمجياً، يحاكي:
  - خادم قياسي يدعم `Range` و`ETag` و`Last-Modified` وملفات افتراضية مولّدة حتمياً بـ Seed بحجم 0 بايت حتى 10GB+ مع SHA-256 معروف بدون استهلاك قرص.
  - تحديد السرعة **لكل اتصال TCP** (لإثبات تفوّق التقسيم الهجين وإعادة استخدام Keep-Alive).
  - محاكاة الخوادم المكسورة والمعادية: عدم دعم Range، رد `200` بدل `206`، **Weak ETag (`W/"..."`) مع `If-Range`**، **قفل Cloudflare JA4 `403` وتوكن أحادي الاستخدام يحترق من أول طلب**، `Content-Range` خاطئ، Chunked بدون `Content-Length`، فرض `gzip` رغم `identity`، قطع الاتصال بعد X بايت، `429` مع `Retry-After`، انتهاء صلاحية الرابط (`403`/`410`) بعد T ثانية، تغيّر `ETag` وسط التحميل، سلاسل تحويل Redirect دائرية/طويلة/نحو `127.0.0.1` (SSRF)، وأسماء ملفات عربية بترميزات RFC 5987 / RFC 2047.

## 0.6 خط التكامل المستمر (CI/CD Foundations)
- [x] **`P0-T16`** إنشاء GitHub Actions Workflows في `.github/workflows/`:
  - `ci.yml`: تشغيل `fmt`, `clippy`, `arch-check`, `cargo-nextest`, `cargo-llvm-cov`, `pnpm lint/typecheck/test` على مصفوفة Windows (أساسي) + Linux + macOS مع `sccache`.
  - `security.yml`: `cargo-audit`, `cargo-deny`, `pnpm audit`, وCodeQL.
  - `bench.yml`: هيكل الـ Benchmarks بـ `criterion` (مع بوابة منع تراجع الأداء > 5%).

## 0.7 نظام التصميم المريح للعين والنماذج الأولية للواجهة (Calm Design System)
- [x] **`P0-T17`** اعتماد الهوية البصرية وكتابة ملف Design Tokens في `packages/design-tokens` بفضاء ألوان **`OKLCH`** المريح للعين (بدون توهج OLED) والخطوط (`Segoe UI Variable` + `IBM Plex Sans Arabic` + `tabular-nums`) للثيمين (فاتح/داكن) ودعم RTL الكامل مع التحقق الآلي من تباين WCAG AA (≥ 4.5:1).
- [x] **`P0-T18`** بناء صفحة معاينة المكونات والـ Wireframes التفاعلية (Storybook / Preview) للشاشات الأساسية وفق [Design-System.md](./Design-System.md): النافذة الرئيسية (Calm UI + Progressive Action Reveal)، نافذة "إضافة تحميل"، نافذة التقدم بشريط الأجزاء 512-bin، نافذة **تحميل فيديو YouTube**، وشاشة التشخيص والسجلات.

### 🚦 بوابة الخروج من Phase 0 (Exit Gate)
- [x] `just ci` (`just fmt-check; just check; just lint; just test; just arch-check; just audit`) تمر كلها بـ 0 تحذيرات (مُحكَمة في `Wave 0` / `Wave 5A`).
- [x] اختبار Zero-Leakage للأسرار في السجلات يمر بنجاح.
- [x] `tools/test-lab` يعمل ويجتاز اختباراته الذاتية لجميع سيناريوهات الشبكة المعادية (بما فيها Weak ETag وSingle-Use Token).
- [x] الـ 20 ADR والـ Design Tokens معتمدة وموثّقة.

---

# 🚀 Phase 1 — النسخة الأولية الكاملة (MVP — Strict Bottom-Up Execution)

> **الهدف:** منتج حقيقي كامل يُستخدم يومياً على Windows مع Brave/Chrome/Edge: أسرع من التحميل العادي، آمن ضد انقطاع الكهرباء، خفيف (< 45MB Idle نموذجياً، سقف < 60MB)، بدون مرحلة تجميع ولا تجميد Zero-Fill، وبصفر تحميلات ضائعة.

## 1.1 المستوى 1: طبقة النطاق النقية (`crates/vortex-domain` — Pure Rust, Zero I/O)
- [x] **`P1-T01`** تعريف الأنواع القيمية (Value Objects): `DownloadId` (UUIDv7)، `QueueId`، `CategoryId`، `ByteRange` (`start < end` مضمون بالنوع)، `Checksum`، `ResumeValidators` (يميز بين Strong ETag وWeak ETag `W/` و`Last-Modified`)، `Priority`، وسمة **`Clock` Trait**.
- [x] **`P1-T02`** تنفيذ **`RangeSet`** فوق `BTreeMap<u64, u64>` مع الدمج التلقائي للفترات المتجاورة/المتداخلة وحساب المتبقي + توليد **مصفوفة الحالة المرئية (`[u8; 512]`)** لرسم شريط الأجزاء، مع اختبارات **Property-Based (`proptest`)** تثبت استحالة التداخل أو فقدان أي بايت.
- [x] **`P1-T03`** تنفيذ كيان **`Download`** وآلة الحالات الصريحة (**Type-State FSM**): `Pending`, `Probing`, `Queued`, `Downloading`, `Paused`, `Retrying`, `NeedsAttention`, `PostProcessing`, `Verifying`, `Completed`, `Failed` — مع توليد `DomainEvent` لكل انتقال، واختبارات وحدة شاملة.
- [x] **`P1-T04`** تنفيذ سياسة **التقسيم الهجين بالعقود التكيّفية (`SegmentationPolicy`)**:
  - حساب حجم عقدة الطلب التكيّفية $C = \text{clamp}(\text{align}_{64\text{KiB}}(\hat{v}\cdot 3\text{s}),\; 1\text{ MiB},\; 32\text{ MiB})$ للحفاظ 100% على HTTP/1.1 Keep-Alive، وسرقة العمل من الفجوات غير المحجوزة لدى أبطأ اتصال (Work Stealing)، ومتباينة جدوى التقسيم (`worth_splitting`)، مع `proptest` يثبت التغطية الكاملة لـ `[0, S)`.
- [x] **`P1-T05`** تنفيذ **تنظيف أسماء الملفات ومساراتها (`FilenameSanitizer`)** + التصنيف التلقائي (`CategorizationPolicy`):
  - رفض Path Traversal (`../`, `..\`, مسارات مطلقة) ومعالجة الأسماء المحجوزة في Windows (`CON`..`LPT9`) والحروف الممنوعة والنقاط/المسافات الطرفية، وحل تضارب الأسماء (`file (1).zip`).

## 1.2 المستوى 2: منافذ وعقود التطبيق الأساسية (`crates/vortex-application` — Core Ports)
> **لماذا هنا بالضبط؟** لأن تعريف جميع الـ Traits (Ports) قبل بناء `storage` و`io` و`net` و`engine` يضمن أن كل Adapter يُبنى ويُختبر فوراً بدون أي اعتمادية أمامية!

- [x] **`P1-T06`** تعريف جميع **الـ Ports (Traits)** وعقود الأحداث في `vortex-application`:
  - `ByteSource` + `ProbeResult` (شاملة حالة `FallbackToBrowser { reason }`) + `TransportMetrics` (`rtt_us`, `min_rtt_us`).
  - `FileSink` + `VolumeSpaceLedger`.
  - `DownloadRepository`, `CategoryRepository`, `QueueRepository`, `EventLogRepository`, `SecretStore`.
  - `PlatformIntegration` (Single-Instance، Shutdown hooks، Sleep prevention، Clipboard، AV scan، Native Host registration).
  - واجهة `EventBus` ونماذج القراءة المختصرة (`DownloadSummaryDto`, `ProgressSnapshotDto`).

## 1.3 المستوى 3 (أ): التخزين وإدارة الإعدادات (`crates/vortex-storage`)
- [x] **`P1-T07`** بناء مدير قاعدة البيانات **SQLite**:
  - إعداد `WAL`، `synchronous=NORMAL`، `foreign_keys=ON`، `busy_timeout=5000`.
  - نظام **ترحيل مرقّم (Migrations)** مع أخذ نسخة احتياطية تلقائية قبل كل ترحيل، ورفض نظيف (`VTX-DB-001`) عند تشغيل نسخة أقدم على قاعدة أحدث.
  - فحص **`PRAGMA quick_check`** عند التشغيل والتعافي التلقائي (عزل التالف `.corrupt` + استعادة آخر نسخة احتياطية + استيراد ملفات `.vortex.meta`).
- [x] **`P1-T08`** تنفيذ المستودعات: `SqliteDownloadRepository`, `SqliteCategoryRepository`, `SqliteQueueRepository`, و`SqliteEventLogRepository` (تنظيف تلقائي بعد 90 يوماً)، مع حماية **Poison-Pill** (سجل تالف واحد يُعزل ولا يُسقط التطبيق).
- [x] **`P1-T09`** تنفيذ **مدير الإعدادات الذري (`ConfigManager`)**: `config.toml` مكتوب الأنواع مع `schema_version`، حفظ ذري (`temp → fsync → .bak → rename`)، تعافٍ تلقائي من `.bak`، بث حي عبر `tokio::sync::watch<Arc<AppConfig>>` (Hot-Reload)، ونظام **Feature Flags** محلي.
- [x] **`P1-T10`** تنفيذ **مخزن الأسرار الآمن (`SecretStore`)**: حفظ الكوكيز الحساسة وبيانات الاعتماد مشفرة عبر **Windows DPAPI** (`windows-sys` في `crates/vortex-storage/src/secrets.rs`، وKeychain/Secret Service في `Phase 4` — صفر نصوص واضحة على القرص).

## 1.4 المستوى 3 (ب): طبقة القرص المتناثرة (`crates/vortex-io`)
- [x] **`P1-T11`** تنفيذ **`FileSink` + `VolumeSpaceManager`** (كتابة موضعية متناثرة بصفر تجميع وبصفر Zero-Fill):
  - فحص `FILE_SUPPORTS_SPARSE_FILES` وتفعيل **`FSCTL_SET_SPARSE`** على Windows NTFS/ReFS قبل `FileEndOfFileInfo`، وبديل تلقائي آمن للتمديد المتتابع على **exFAT / FAT32**.
  - عند الاكتمال 100% ونجاح التحقق: محاولة إلغاء علم الـ Sparse (`SetSparse = FALSE`) **بشكل غير قاتل** (تسجيل `WARN` فقط والمتابعة في الـ `rename` الذري لو رفض NTFS لأي سبب).
  - حجز المساحة المنطقي في الذاكرة عبر `VolumeSpaceManager` لكل التحميلات النشطة على نفس القرص + `GetDiskFreeSpaceExW` (`VTX-DISK-001`).
  - الكتابة الموضعية (`OVERLAPPED` offset) مع تجميع الكتابات في كتل **1–4 MiB محاذاة لـ `4 KiB`** من Slab Pool معاد الاستخدام، ودعم المسارات الطويلة (`\\?\`).
- [x] **`P1-T12`** تنفيذ **معالجات أعطال القرص الواقعية + Failpoints**:
  - إعادة محاولة سريعة عند `ERROR_SHARING_VIOLATION` (قفل مضاد الفيروسات أثناء الـ `rename`).
  - **مراقب حي لمساحة القرص** كل 3 ثوانٍ (إيقاف تلقائي قبل الهبوط عن 256 MB حرة)، وكشف فصل القرص الخارجي (`VTX-DISK-004`) ونقص الصلاحيات (`VTX-DISK-002`).
  - الملف الجانبي الاحتياطي `.vortex.meta` (تحديث ذري) + نقاط **Failpoints** لحقن الأعطال في الاختبارات.
- [x] **`P1-T13`** تنفيذ أمان الملفات المحملة على Windows: كتابة **Mark-of-the-Web** (`:Zone.Identifier`) واستدعاء **`IAttachmentExecute`** لتشغيل فحص Windows Defender تلقائياً بعد الاكتمال.

## 1.5 المستوى 3 (ج): طبقة الشبكة والقياس النووي (`crates/vortex-net`)
- [x] **`P1-T14`** بناء محوّل **`HttpByteSource` + `TransportMetrics`**:
  - فوق `hyper` 1.x + `rustls` (**مع تفعيل تذاكر الجلسات TLS 1.3 Session Resumption**) + `rustls-platform-verifier` + `hickory-resolver` (DNS Cache + Happy Eyeballs v2) + Connection Pooling.
  - ضبط `socket2`: تفعيل **`TCP_NODELAY`** و**عدم لمس `SO_RCVBUF` يدوياً** للحفاظ على Windows TCP Receive Window Auto-Tuning.
  - قراءة **Kernel TCP RTT** بالميكروثانية عبر **`WSAIoctl(SIO_TCP_INFO)`** (`TCP_INFO_v1` ثم رجوع تلقائي لـ `TCP_INFO_v0` + `Windowed Min-Filter` بنافذة 60s؛ وعند الاتصال عبر بروكسي محلي نستخدم `Windowed Min-Filter` لزمن الاستجابة البروتوكولي).
- [x] **`P1-T15`** تنفيذ **الاستكشاف الذكي قبل الالتزام (`probe_and_stream`)**:
  - طلب `GET` واحد مع `Range: bytes=0-` و`Accept-Encoding: identity` والكوكيز (العادية + CHIPS)/Referer/User-Agent.
  - كشف ردود `403` / `410` / `503` الناتجة عن قفل بصمة TLS (**Cloudflare JA3/JA4**) أو التوكن أحادي الاستخدام وإرجاع `ProbeResult::FallbackToBrowser` فوراً!
  - عند النجاح: استمرار نفس الاتصال كـ Worker #1 مع ضخ في مخزن RAM محدود (16 MB) ليكون زمن البدء الفعلي `0ms`، وتحليل `Content-Disposition` (RFC 6266 / 5987 / 2047 للأسماء العربية).
- [x] **`P1-T16`** تنفيذ **دفاعات فخاخ HTTP والأمان وقواعد RFC 9110**:
  - رفض البروتوكولات الممنوعة (`file://`, `javascript:`, مسارات UNC `\\server\share`) وحماية **SSRF Redirect** + **تجريد `Cookie` و`Authorization` عند أي Cross-Origin Redirect**.
  - **خوارزمية `If-Range` الصارمة (RFC 9110 §13.1.5):** منع إرسال Weak ETag (`W/"..."`) في `If-Range`؛ استخدام Strong ETag، ثم Strong `Last-Modified` ($\text{Date}-\text{LM}\ge 1\text{s}$)، وإلا التحقق البرمجي من رؤوس `206` قبل الكتابة.
  - معالجة رد `200` بدل `206`، وعدم تطابق `Content-Range`، وتثبيت الرابط النهائي (حد 10 تحويلات).
- [x] **`P1-T17`** تنفيذ **محرك المرونة (Resilience Engine)**: تصنيف الأخطاء إلى `VTX-NET-*` / `VTX-RES-*` / `VTX-AUTH-*`، و**Decorrelated Full-Jitter Backoff** مع احترام `Retry-After`، و**Circuit Breaker** لكل خادم، و**Stall Watchdog** (30s)، مع اختبارات تكامل شاملة على `tools/test-lab`.

## 1.6 المستوى 3 (د): قلب المحرك والتزامن (`crates/vortex-engine`)
- [x] **`P1-T18`** بناء **شجرة الإشراف (Supervision Tree)** ونموذج الـ Actors: `Supervisor` (مع عزل كامل لأي Panic داخل `DownloadActor` — Bulkhead)، `SchedulerActor` (`BinaryHeap`)، `PersistenceActor` (كاتب SQLite الوحيد)، و`EventBus` (`broadcast`).
- [x] **`P1-T19`** بناء **`DownloadActor` + `Worker` + Direct Overlapped `SparseFileSink` (`IocpDispatcher`)**:
  - نقل Zero-Copy عبر `bytes::Bytes` من 4KiB-Aligned Slab Pool وقنوات MPSC محدودة (Bounded Backpressure — ذاكرة ثابتة حتى على 10 Gbps).
  - تشغيل **التقسيم الهجين بالعقود المحدودة التكيّفية وWork Stealing** (100% HTTP/1.1 Keep-Alive reuse).
  - قياس السرعة والـ ETA عبر **Dual-Horizon Time-Continuous EWMA** ($\tau_{\text{fast}}=1.5\text{s},\; \tau_{\text{slow}}=8\text{s}$).
- [x] **`P1-T20`** تنفيذ **بروتوكول المتانة ثنائي المستوى (Two-Tier Crash-Safe Checkpoint)** + **اختبار التعذيب**:
  - دورة **Durable Checkpoint** (`FlushFileBuffers` أولاً ← ثم `SQLite COMMIT` + تحديث `.vortex.meta` الذري) كل **20 ثانية** وإلزامياً عند `Pause` و`Graceful Shutdown` والاكتمال `100%`.
  - اختبار آلي يقتل العملية (`kill -9` + Failpoints بين `Flush` و`COMMIT`) **100 مرة** أثناء تحميل متعدد الاتصالات، ثم يستكمل، ويثبت تطابق **SHA-256** بنسبة 100%.

## 1.7 المستوى 3 (هـ) والمستوى 2 (استكمال): تكامل النظام وحالات الاستخدام (`vortex-platform` & `vortex-application`)
- [x] **`P1-T21`** تنفيذ حالات الاستخدام (CQRS-lite) في `vortex-application`:
  - **Commands:** `AddDownload` / `HandoffFromBrowser`, `StartDownload`, `PauseDownload`, `PauseAll`, `ResumeDownload`, `CancelDownload`, `RemoveDownload` (مع دعم Undo)، `UpdateSettings`.
  - **Queries:** `ListDownloads`, `GetDownloadDetails`, `SearchDownloads` (عبر **`nucleo-matcher`** بتسريع SIMD)، `GetHealthStatus`, `GetDiagnosticSummary`، وكشف التكرار عبر `AHashMap`.
- [x] **`P1-T22`** تنفيذ **دورة الحياة وتكامل النظام** في `vortex-platform`:
  - **Single-Instance Mutex** على Windows (تمرير وسائط التشغيل للنسخة القائمة ورفع النافذة).
  - **Startup Self-Healing** (تسوية حالة التعطل السابق ومراجعة ملفات `.vortex` اليتيمة).
  - **Graceful Shutdown Protocol**: التقاط `WM_QUERYENDSESSION`/`WM_ENDSESSION` + Tray Exit، حفظ كل الـ Checkpoints خلال ≤ 5 ثوانٍ، `PRAGMA wal_checkpoint(TRUNCATE)`، وتفريغ السجلات.
  - منع السكون أثناء التحميل (`SetThreadExecutionState`) + مراقب حالة الإنترنت التلقائي.
- [x] **`P1-T23`** تنفيذ **الفحص الصحي الذاتي ومولّد حزمة التشخيص (`DiagnosticBundleBuilder`)**: فحص Core + DB + Pipe + Bridge/Extension heartbeat + Disk space، وتوليد `.zip` منظف مع نافذة معاينة للمستخدم.

## 1.8 المستوى 3 (و) والمستوى 4 (أ): الاتصال المحلي والوسيط الرشيق (`vortex-ipc` & `apps/bridge`)
- [x] **`P1-T24`** بناء **`crates/vortex-ipc`**: خادم وعميل **Named Pipe** (`\\.\pipe\vortex-core-<user-SID>`) بـ **Windows Owner-SID DACL + `PIPE_REJECT_REMOTE_CLIENTS`** (صفر منافذ TCP)، مع Protobuf length-delimited framing (سقف 4 MiB)، وتمرير `trace_id`، وميزة `client` خفيفة لا تسحب اعتماديات المحرك.
- [x] **`P1-T25`** بناء **`apps/bridge` (`vortex-bridge.exe` < 1MB)** مع مخصّص `mimalloc`: ترجمة Native Messaging (`stdio` JSON) ↔ Named Pipe (`Protobuf`)، تشغيل `vortex.exe --background` تلقائياً إن لم يكن يعمل، وسجل دوّار مستقل (`bridge.jsonl`).

## 1.9 إضافة المتصفح (`extension/` — WXT, MV3, Brave Primary)
- [x] **`P1-T26`** تهيئة مشروع **WXT** بـ TypeScript (strict) مستهدفاً Chromium MV3 مع أمر تطوير `just dev-ext-brave` يفتح **Brave** تلقائياً والإضافة محمّلة.
- [x] **`P1-T27`** بناء **محرك قرار الالتقاط (Capture Decision Engine)**: `Reversed-Label Radix Trie` للمواقع المستثناة، `HashSet` للامتدادات وأنواع MIME، عتبة الحجم الأدنى (1 MB)، مفتاح التجاوز `Alt`، وتجاهل `blob:`/`data:` وطلبات `POST` ووضع التصفح الخفي افتراضياً.
- [x] **`P1-T28`** بناء **الالتقاط الحي بدون قطع الاتصال (Live-Stream Hold بدون `downloads.pause()`)**:
  - اعتراض **`chrome.downloads.onDeterminingFilename`** وإرجاع `true` لتأخير `suggest()` داخل حارس **`SafeSuggestGuard`** (`try/finally` + مهلة `2.0s` تضمن استدعاء `suggest()` دائماً عند أي خطأ) — **دون استدعاء `downloads.pause()` أبداً** حتى لا ينقطع مقبس TCP أو يحترق التوكن أحادي الاستخدام!
  - دمج الكوكيز العادية مع **الكوكيز المقسّمة (CHIPS عبر `partitionKey: { topLevelSite }`)**.
  - عند رد الـ Core بـ `accepted: true` (وكان المتصفح قد استلم < 80% من الملف) ← تنفيذ `cancel() + erase()`.
  - عند رد `fallback_to_browser: true` (قفل Cloudflare JA4 أو توكن أحادي الاستخدام) أو Timeout أو اكتمال ≥ 80% من ملف صغير ← استدعاء `suggest()` ليكمل المتصفح على **نفس مقبس الـ TCP الأصلي المفتوح** بصفر تحميلات ضائعة!
  - حفظ الحالة في `chrome.storage.session` + Ring-Buffer للسجلات المحلية (آخر 500 حدث).
- [x] **`P1-T29`** بناء القائمة المختصرة (`تحميل بـ Vortex`) + نافذة **Popup** + صفحة **Options** + تسجيل Native Host Manifest في `HKCU` لـ **Brave + Chrome + Edge**.

## 1.10 المستوى 4 (ب): تطبيق سطح المكتب والواجهة (`apps/desktop` — Tauri 2 + React 19 + TS)
- [x] **`P1-T30`** إعداد **`apps/desktop/src-tauri`** (Composition Root مع تفعيل **`mimalloc`**):
  - ربط كل الـ Ports بالـ Adapters وتوليد أنواع TypeScript تلقائياً عبر **`tauri-specta`**.
  - سياسة **CSP صارمة** و**Tauri Capabilities** بأقل صلاحيات.
  - **إدارة ذاكرة النافذة:** تدمير WebView2 عند الإغلاق للـ Tray (لضمان Idle < 45MB نموذجياً، < 60MB سقفاً) مع خيار "الوضع الفوري الدافئ" الاختياري للأجهزة ذات الذاكرة الكبيرة.
  - **UI Projection المخفّفة (≤ 10Hz Delta)** + أيقونة **Tray** + إشعارات Windows Toast الأصلية.
- [x] **`P1-T31`** تأسيس **بنية الواجهة المريحة للعين (`apps/desktop/ui`)**:
  - Design System بفضاء ألوان **OKLCH** المريح للعين + Mica Alt على Windows 11 + التدويل **`i18next` + ICU** للعربية (RTL بـ Logical Properties) والإنجليزية.
  - **React Error Boundaries** (جذري + لكل Feature) + شريط **Degraded Mode** + نظام عرض الأخطاء ثلاثي المستويات لترجمة `VTX-*` مع `trace_id`.
- [x] **`P1-T32`** بناء **النافذة الرئيسية**: شريط الأدوات (مع حذف قابل لـ **Undo**) + بحث فوري، القائمة الجانبية، وجدول التحميلات بـ **TanStack Virtual** (60 FPS لـ 10,000+ عنصر، هدوء بصري Progressive Action Reveal، وأرقام `tabular-nums`)، Drag & Drop، واختصارات لوحة المفاتيح.
- [x] **`P1-T33`** بناء **نافذة "إضافة تحميل"** (< 80ms Warm / < 450ms Cold مع 0ms إهدار في بدء الدفق، Enter للبدء، كشف التكرار) + **نافذة التقدم** (Canvas شريط الأجزاء 512 خانة + رسم بياني للسرعة).
- [x] **`P1-T34`** بناء **شاشة التشخيص والسجلات**: الفحص الصحي الذاتي مع زر **[🔧 إصلاح ربط المتصفح]**، عارض السجلات الحية، تفعيل **Debug Mode (30 دقيقة)**، وزر **[📦 تصدير حزمة التشخيص]** مع نافذة معاينة.

## 1.11 التحقق الشامل والتغليف للـ MVP
- [x] **`P1-T35`** اختبارات **E2E** آلية بـ Playwright على **Brave** الحقيقي + `tauri-driver`: التحميل العادي، واختبار **Single-Use Token + Cloudflare 403** والتأكد أن المتصفح يكمل على نفس الاتصال المفتوح عبر `suggest()` بدون أي انقطاع!
- [x] **`P1-T36`** اختبارات **الأداء والميزانية**: Cold Start (< 300ms للـ Tray)، نافذة الإضافة (< 80ms Warm / < 450ms Cold مع 0ms stream start)، كتابة ملف 20GB عند آخر ميجابايت في < 50ms (إثبات صفر Zero-Fill)، الذاكرة Idle (< 60MB)، 10,000 عنصر (60 FPS)، وسرعة التحميل على Test Lab (≥ 95%).
- [x] **`P1-T37`** بناء مُثبّت Windows (**NSIS** + **MSI** بدون طلب صلاحيات Admin — مُحكَم وقت الترجمة في `R5-T01` عبر `installer/windows/main.wxs` بـ `ALLUSERS=2`/`MSIINSTALLPERUSER=1`) يسجّل Native Host Manifests للمتصفحات الأربعة، مع فحص آلي في `scripts/verify-installers.ps1` و`.github/workflows/ci.yml` (`R5-T03`) يضمن أن **حجم المُثبّت `< 15 MiB`**.

### 🚦 بوابة الخروج من Phase 1 — MVP الأساسي (Core & Engine Exit Gate)
- [x] تحميل ملف 10GB+ بأقصى سرعة وبدون مرحلة تجميع ولا تجميد Zero-Fill، وتطابق SHA-256 بعد 100 قتل عشوائي (`kill -9`).
- [x] الالتقاط التلقائي من **Brave** وChrome وEdge يعمل تقنياً، والروابط أحادية الاستخدام وقفل Cloudflare JA4 تكمل في المتصفح على نفس الاتصال المفتوح بصفر فشل.
- [x] جميع اختبارات أعطال القرص (`ENOSPC`, `EACCES`, `SHARING_VIOLATION`, DB corruption, non-fatal `SetSparse=FALSE`) تمر بنظافة.
- [x] جميع ميزانيات الأداء والذاكرة وحجم المثبّت (< 15 MB) محققة، وتغطية `domain` و`engine` ≥ 90%.

---

# 🛡️🎨 Phase 1.5 — بوابة تجربة المستخدم، تأكيد التحميل الذكي، الهوية البصرية الإبداعية، والحماية من المواقع الإعلانية
**(UX Polish, Smart Capture Confirmation & Anti-Deception Hardening — إلزامية قبل Phase 2)**

> **الهدف:** معالجة كافة ملاحظات التجربة العملية واستباق مشكلات المواقع الإعلانية وسوء الاستخدام والارتقاء بالواجهة والهوية البصرية إلى مستوى منتج مكتبي عالمي، استناداً إلى الوثيقتين المرجعيتين:
> 1. [Smart-Capture-And-Anti-Abuse-Spec.md](./Smart-Capture-And-Anti-Abuse-Spec.md)
> 2. [Creative-UI-And-Brand-Overhaul-Spec.md](./Creative-UI-And-Brand-Overhaul-Spec.md)

## 1.5.1 تأكيد الالتقاط الذكي والدرع الاستباقي ضد الخداع والإعلانات (`Smart-Capture-And-Anti-Abuse-Spec.md`)
- [x] **`P1.5-T01`** تصحيح مسار الالتقاط الافتراضي في الإضافة والمحرك ليطلب **تأكيد المستخدم دائماً قبل التحميل (`autoStart: false`)**، مع منع البدء التلقائي الصامت نهائياً للملفات التنفيذية أو المشبوهة حتى عند تفعيل الوضع التلقائي للمحترفين.
- [x] **`P1.5-T02`** تنفيذ **الفاحص السحري لأول `512` بايت في الذاكرة (`Warm-Stream Magic-Byte & HTML-Trap Sniffer`)** دون استهلاك الدفق:
  - كشف صفحات الويب/الإعلانات المتنكرة كملفات (`<!DOCTYPE html>` / `<html>` مع امتداد `.zip`/`.mp4`/`.rar`).
  - كشف البرمجيات التنفيذية المتنكرة (`MZ` PE / `MSCF` / `MSI` أو الامتدادات المزدوجة مثل `movie.mp4.exe`) وتعطيل الموافقة السريعة بـ `Enter` عليها لحماية المستخدم!
  - إبراز اختلاف نطاق صفحة المصدر (`referrer_host`) عن نطاق التحميل الفعلي (`origin_host`) في التحويلات الإعلانية العابرة للأصول.
- [x] **`P1.5-T03`** بناء **طابور التأكيد المقاوم لسباق التوقيت (`Pull-Based StagedQueue`) + حارس عواصف الإعلانات (`Burst Quarantine`)**:
  - أوامر `cmd_list_staged_downloads`، `cmd_discard_staged_download` (إغلاق المقبس وتصفير الكوكيز وتحرير الـ `16 MiB` في `0ms`)، `cmd_discard_all_staged_downloads`، و`cmd_block_capture_host` (حظر الموقع المزعج بضغطة واحدة ودفع `settings.changed` حياً لـ Brave).
  - سقف صارم للدفعات المعلقة في الذاكرة (`<= 8` دفعات لمنع استنزاف الذاكرة `TH-14`) وتجميع الطلبات المتلاحقة في واجهة مراجعة موحدة مع زر **[رفض الكل]**، وتأخير حماية النقرة (`350ms Input Grace Lock`) لمنع الموافقة الخاطئة لحظة انبثاق الإعلان.
- [x] **`P1.5-T04`** تنفيذ **وضع نافذة التأكيد المدمجة عند الخمول في الـ Tray (`Compact Tray Confirmation Popup`)** لكي لا تغطي النافذة الرئيسية الكاملة شاشة متصفح المستخدم عند التقاط رابط.

## 1.5.2 تكامل Windows الأصلي وإصلاحات الاعتمادية الدقيقة في الواجهة
- [x] **`P1.5-T05`** تنفيذ أوامر **تكامل مستكشف ملفات Windows الأصلي** في `vortex-platform` و`src-tauri`:
  - منتقي مجلدات Windows 11 الأصلي (`IFileOpenDialog` مع `FOS_PICKFOLDERS` — زر **[استعراض...]**).
  - فتح المجلد مع تحديد الملف المحمّل (`SHOpenFolderAndSelectItems` — زر **[فتح المجلد]**).
  - فتح الملف المكتمل بأمان عبر `ShellExecuteW` مع سياسة حماية الملفات التنفيذية (`TH-23`).
- [x] **`P1.5-T06`** معالجة الملاحظات التقنية الاستباقية في حالة الواجهة:
  - إصلاح `togglePauseResumeById(id)` للصفوف غير المحددة، وإزالة جميع النصوص والأرقام التجريبية الاحتياطية من لوحة التقدم والإضافة، وتحجيم جدول الـ Virtualization ديناميكياً (`flex: 1`) مع عرض المساحة الحرة الفعلية على القرص المختار لحظياً.

## 1.5.3 الهوية البصرية الإبداعية وإعادة تصميم الواجهة الشاملة (`Creative-UI-And-Brand-Overhaul-Spec.md`)
- [x] **`P1.5-T07`** تصميم **شعار Vortex الشعاعي الرسمي (`Kinetic Vortex SVG Logo`)** وتوليد حزمة الأيقونات عالية الدقة (`16..256px` `.ico` و`.png`) للتطبيق، ومثبّتي `NSIS`/`MSI`، وأيقونة الـ System Tray، وإضافة متصفح Brave (`extension/public/icon/`).
- [x] **`P1.5-T08`** دمج نظام الأيقونات الشعاعية **`lucide-react`** وبناء مكون **شارات أنواع الملفات الملونة (`Semantic File-Type Badges`)** واستبدال كافة رموز الـ Emoji النصية في التطبيق بالكامل.
- [x] **`P1.5-T09`** إعادة بناء **مساحة العمل المكتبية من الحافة للحافة (`Edge-to-Edge Mica Workspace`)**:
  - شريط الأوامر العلوي مع كبسولة السرعة الحية المجمّعة (`Live Global Telemetry Pill` + منحنى Sparkline)، الشريط الجانبي بعدادات العناصر ومؤشر مساحة القرص (`Storage Gauge`)، شريط الحالة السفلي، وتجربة الحالة الفارغة الإبداعية (`Empty State Illustration` + بوابة السحب والإفلات المضيئة).
- [x] **`P1.5-T10`** بناء **النوافذ الحوارية والأدراج التفاعلية الفخمة**:
  - **نافذة تأكيد التحميل الذكية (`Smart Capture Modal`)** بشريط الدرع الأمني وفحص المساحة الحرة.
  - **درج مفتش التقدم الحي القابل للطي (`Dockable Live Inspector Drawer`)** لخريطة الـ `512` جزءاً ومنحنى السرعة بالتوازي مع القائمة الرئيسية.
  - **نافذة الإعدادات المتكاملة (`Settings Modal`)** للتحكم في سلوك التأكيد، المواقع المستثناة، عدد الاتصالات، المجلد الافتراضي، المظهر، واللغة، وتحديث تصميم شاشة التشخيص.
- [x] **`P1.5-T11`** تحديث **واجهة إضافة متصفح Brave (`Popup & Options Redesign`)** بنفس الشعار والهوية البصرية مع زر **[استثناء هذا الموقع / إعادة تفعيل الموقع]** بنقرة واحدة.
- [x] **`P1.5-T12`** اختبارات التحقق الشاملة لـ `Phase 1.5`: اختبارات الوحدة والتكامل للفاحص السحري (`Magic-Byte Sniffer`) وحارس العواصف، فحص `axe-core` لجميع الشاشات والنوافذ الجديدة (عربي RTL / إنجليزي LTR، داكن / فاتح)، تحديث اختبار E2E على Brave لمسار التأكيد/الرفض، وإعادة بناء مُثبّتي `NSIS`/`MSI` والتأكد من بقاء الحجم **`< 15 MB`**.

### 🚦 بوابة الخروج من Phase 1.5 (Mandatory Gate — مكتملة 100% ✅)
- [x] النقر على رابط تحميل في Brave يفتح نافذة تأكيد Vortex الأنيقة فوراً (لا يبدأ أي تحميل صامت بدون إذن المستخدم)، وضغط `Enter` يبدأ بـ `0ms` إهدار، وضغط `Esc` / `تجاهل` يغلق الاتصال ويحرر الذاكرة فوراً.
- [x] فخاخ صفحات الـ HTML والملفات التنفيذية المتنكرة (`movie.mp4.exe` / `MZ`) وعواصف النوافذ الإعلانية تُكشف وتُحجَب بوضوح تام في الاختبارات الآلية والعملية.
- [x] شعار Vortex المعتمد وأيقوناته عالية الدقة ظاهرة في شريط المهام والـ Tray والمثبّت وإضافة Brave، وتجربة الواجهة الجديدة تحقق معايير الإبداع والهدوء البصري وسلاسة `60 FPS` وصفر مخالفات `axe-core`.

---

# ⚡🔐 Phase 1.6 — بوابة مرونة الخوادم الواقعية، تكامل العقود الآلي، الطبقات الأمنية المتعمقة، ومنع أخطاء الاستخدام
**(Real-World Host Resilience, Zero-Drift Contract Integrity, Phase 0–1 Defense-in-Depth & Misuse Prevention — إلزامية قبل Phase 2)**

> **الهدف:** معالجة الأسباب الجذرية التي كشفها الاختبار الميداني على `pixeldrain.com` بأرقى الخوارزميات العالمية، وفرض تطابق عقود البيانات آلياً بنسبة `100%` بين Rust وTypeScript، وتطبيق **5 طبقات أمن سيبراني متعمقة (`TH-26` → `TH-33`) مخصصة بالكامل لمكونات `Phase 0` و`Phase 1`**، وبناء درع الوقاية من أخطاء الاستخدام الشائعة (`UX-M01` → `UX-M12`)، استناداً إلى الوثيقتين المرجعيتين:
> 1. [Host-Resilience-And-Contract-Integrity-Spec.md](./Host-Resilience-And-Contract-Integrity-Spec.md)
> 2. [Cybersecurity-Layers-And-Misuse-Prevention-Spec.md](./Cybersecurity-Layers-And-Misuse-Prevention-Spec.md)

## 1.6.1 المستوى 0 و1: توحيد عقود الأخطاء، تحصين النطاق ضد التزوير، واسترداد العقود الذري (`vortex-error` & `vortex-domain`)
- [x] **`P1.6-T01`** تحديث سجل الأكواد وعقد **`ApiError`** في `crates/vortex-error`:
  - إضافة الأكواد التشخيصية الدقيقة الجديدة: `VTX-RES-005` (`ConcurrencyCapped` — `SelfHealed`)، `VTX-RES-006` (`HostQuotaOrCaptcha`)، `VTX-AUTH-002` (`ClockSkewDetected`)، `VTX-DISK-005` (`FilesystemFileTooLarge` لـ `FAT32 > 4 GiB`)، `VTX-DISK-006` (`PartialFileMissingOnResume` — `UserActionRequired`)، و`VTX-SEC-003` (`AntivirusQuarantined`)، مع الإجراءات المقترحة المقابلة (`OpenReferrerInBrowser`, `SyncSystemClock`, `RestartFromBeginning`, `OpenWindowsSecurity`).
  - توحيد التسلسل السلكي لـ `ApiError` بصيغة **`camelCase` قياسية موحدة** (`suggestedActions`, `technicalDetail`, `userMessageKey`, `messageParams`, `traceId`, وتمثيل `Recoverability` المميّز `{ kind: "Transient", retryAfterMs?: SafeJsUint } | { kind: "UserActionRequired" | "Permanent" | "SelfHealed" | "IsolatedBug" }`) لتتطابق القناة C (`Tauri IPC`) حرفياً مع القناة A (`Native Messaging`) دون أي ازدواجية.
- [x] **`P1.6-T02`** ترقية سياسات النطاق والأمان في `crates/vortex-domain` (`TH-30` + استرداد العقود + `UX-M01`):
  - إضافة عملية استرداد العقود غير المكتملة **`SegmentMap::abort_and_reclaim_worker(worker_id)`** مع إثبات رياضي بـ `proptest` يضمن عودة المدى غير المكتوب $[\text{cursor}, \text{end})$ بالكامل دون ضياع بايت واحد أو تداخل.
  - تطهير محارف التزوير الاتجاهي والمخفية في `FilenameSanitizer` (**`RTLO U+202E`**، `U+202A..U+202E`، `U+2066..U+2069`، `U+200B..U+200D`، `U+FEFF`) ورفع راية تحذير أمني عند اكتشاف محاولة تلاعب بالاتجاه.
  - توسيع `ContentSecurityInspector` لكشف بصمات وامتدادات الاختراق الحديثة: `.lnk` (`4C 00 00 00 01 14 02 00`)، `.chm` (`ITSF`)، `.scf`، `.url`، `.library-ms`، `.search-ms`، `.application` / `.appref-ms` (`ClickOnce`)، `.hta`، `.wsf`، `.jse`، `.vbe`، `.reg`، `.cpl`، `.inf`، وحقن `<script` / `javascript:` داخل `.svg`، وتنبيه حاويات الأقراص `.iso`/`.img`/`.vhd`.
  - بناء مُحلّل ومحوّل الروابط الذكي الآمن (`UrlCanonicalizer` — `UX-M01`): تحويل أنماط المشاهدة العامة القياسية (`pixeldrain.com/u/<id>` ← `pixeldrain.com/api/file/<id>?download` و`github.com/.../blob/...` ← `raw.githubusercontent.com/...`) وتمييز روابط صفحات المشاهدة التفاعلية عن روابط الملفات المباشرة.

## 1.6.2 المستوى 2 و3: مرونة المحرك والشبكة والطبقة الأمنية المتعمقة للنواة والتخزين (`vortex-application`, `vortex-net`, `vortex-engine`, `vortex-io`, `vortex-storage`, `vortex-platform`, `vortex-ipc`)
- [x] **`P1.6-T03`** تحصين طبقة الشبكة في `crates/vortex-net` (`TH-26`, `TH-27` + `ALPN` + مصنّف الأخطاء):
  - ضبط **`alpn_protocols = vec![b"http/1.1".to_vec()]`** صراحةً في `rustls::ClientConfig`، ومشاركة مثيل `HttpByteSource` (مخزن تذاكر `TLS 1.3 Session Resumption` + كاش DNS) بين `probe_and_stream` وجميع عمال التحميل، مع الحفاظ على ترويسات متصفح متسقة وآمنة.
  - تنفيذ **`TransportPool` (`TH-26` — `crates/vortex-net/src/connector/`)**: فرض فحص عناوين SSRF (`Loopback`, `Link-Local 169.254/16`, `RFC1918`, `CGNAT`, `Unique-Local`) **بعد حل DNS مباشرةً وقبل `TcpStream::connect` على كل مقبس** (مع علم `allow_private_network: false` افتراضياً في الإنتاج وتفعيله في اختبارات `test-lab`)، ومنع هجمات **`DNS Rebinding`** بين `probe` و`open_range`!
  - تطبيق سقف ترويسات HTTP (`64 KiB` / `100` ترويسة + chunked trailers) ومغلّفات **`HyperBodyStream` / `BufferedProbeStream` (`TH-27`)** لقطع أي تدفق يتجاوز طول العقد المطلوب أو الحجم الكلي المعلن فوراً.
  - تنفيذ **المصنّف الذكي المحدود لأجسام الأخطاء (`Bounded <= 1 KiB Sanitized Error Classifier`)** وفحص انحراف ساعة النظام عبر ترويسة `Date` (`UX-M07` → `VTX-AUTH-002`) وتمييز `ConcurrencyCapped` (`VTX-RES-005`) عن `HostQuotaOrCaptcha` (`VTX-RES-006`) وعن `LinkExpired` (`VTX-RES-002`).
- [x] **`P1.6-T04`** ترقية مجدول العمال في `crates/vortex-engine` (`Paced Slow-Start` + `Non-Fatal Concurrency Step-Down` + `SmartHostProfileCache`):
  - استبدال الإطلاق المتزامن المفاجئ لكل العمال بخوارزمية **التدرج البطيء الموزون (`Paced Slow-Start: 1 → 2 → 4 → N`)**: انتظار تقدم `Worker #1` (`≥ 64 KiB` / `~150ms` لتذخير تذكرة TLS 1.3) ثم الترقية التدريجية بفاصل `200–250ms` مشروطة بنجاح الموجة السابقة.
  - تطبيق **البديهية الذهبية للبقاء (`Non-Fatal Worker Concurrency Step-Down`)**: إذا فشل عامل إضافي (`worker_id > 1`) بكود `403` أو `429` أو `503` أو قطع اتصال بينما يوجد عامل نشط واحد على الأقل يحقق تقدماً، **يُحظر إلغاء التحميل!** بل يُسترد عقده عبر `abort_and_reclaim_worker`، ويُقفل سقف توازي التحميل عند العدد السليم الفعلي، ويُسجَّل السقف في **`SmartHostProfileCache` (LRU بمهلة `30 min`)** مع حدث `SelfHealed (VTX-RES-005)` ليكتمل التحميل بنسبة `100%` بلا انقطاع!
  - تجميد عداد `max_retries` تلقائياً أثناء انقطاع الإنترنت الكلي (`Offline` — `UX-M10`) واستئناف التحميل فور عودة الشبكة دون استنزاف المحاولات.
- [x] **`P1.6-T05`** تحصين نواة القرص ونظام الملفات في `crates/vortex-io` و`crates/vortex-platform` (`TH-29`, `UX-M02`, `UX-M03`, `UX-M06`):
  - **درع `Anti-TOCTOU NTFS Reparse-Point` (`TH-29`):** فتح ملفات `.vortex` و`.vortex.meta` مع التحقق من عدم كونها روابط رمزية أو نقاط وصل (`FILE_FLAG_OPEN_REPARSE_POINT` + فحص `GetFinalPathNameByHandleW` داخل مجلد الحفظ المعتمد)، ومنع الكتابة فوق ملف موجود عند التسمية النهائية ما لم يطلب المستخدم `overwrite_existing = true`.
  - **فحص سقف ملفات `FAT32` المسبق (`UX-M02`):** فحص نظام الملفات عبر `GetVolumeInformationW` ورفض الملفات `> 4 GiB - 1 B` على أقراص `FAT32` فوراً قبل البدء بكود `VTX-DISK-005`.
  - **حارس سلامة الاستئناف عند حذف `.vortex` خارجياً (`UX-M03`):** التحقق عند `Resume` وعند إقلاع التطبيق من وجود ملف `.vortex` فعلياً على القرص عندما تكون `completed_ranges` غير فارغة، وإعادة ضبط التقدم بأمان (`VTX-DISK-006`) بدلاً من إنشاء ملف به فجوة أصفار تالفة.
  - **تمييز حجر مضاد الفيروسات (`UX-M06`):** ربط أخطاء Win32 `ERROR_VIRUS_INFECTED (225)` و`ERROR_VIRUS_DELETED (226)` بكود واضح `VTX-SEC-003`.
- [x] **`P1.6-T06`** تحصين الأسرار والتخزين والذاكرة في `crates/vortex-storage` و`crates/vortex-application` (`TH-28`, `TH-31`, `UX-M01`, `UX-M08`):
  - **ربط الأسرار بالأصل (`Origin-Pinned Secret Vault` — `TH-28`):** ربط الكوكيز وبيانات الاعتماد المحفوظة في DPAPI بزوج `(DownloadId, OriginKey)` لمنع إرسالها لأي أصل مغاير عند الاستئناف أو التعديل.
  - **صلاحيات مجلد البيانات الحصرية وحاصد الذاكرة (`TH-31`):** تطبيق صلاحيات NTFS للمستخدم الحالي فقط (`Owner SID`) على `%LOCALAPPDATA%\Vortex`، وضمان خلو ملفات `.vortex.meta` الجانبية من أي توكنات أو كوكيز، وتشغيل مؤقت تنظيف نشط كل `15s` لتصفير وحذف الدفعات المعلقة المنتهية (`staged_probes > 120s`).
  - منع حفظ صفحات العرض التفاعلية (`text/html`) كملفات تالفة عند الإضافة اليدوية (`UX-M01`) مع اقتراح فتحها في المتصفح، وتحسين حارس التكرار للتحميلات الجارية حالياً (`UX-M08`).
- [x] **`P1.6-T07`** تفعيل درع الإغراق المحلي في `crates/vortex-ipc` (`TH-32`):
  - فرض سقف الاتصالات المتزامنة على خادم الـ Named Pipe (`MAX_CONCURRENT_PIPE_CLIENTS = 16`)، ومهلة المصافحة الإلزامية (`2.0s` لرسالة `HelloRequest`)، ومحدد المعدل **`TokenBucket` (`100 msg/s`, `burst 40`)** لكل عميل مع إرجاع `VTX-IPC-004` وفصل المهاجم المتكرر.

## 1.6.3 المستوى 4: بوابة `tauri-specta` الآلية، عزل `WebView2`، وتحسينات منع الإرباك في الواجهة والإضافة (`apps/desktop` & `extension`)
- [x] **`P1.6-T08`** إصلاح بوابة توليد العقود الآلي في `apps/desktop/src-tauri` و`apps/desktop/ui/src/bindings/` (`Contract-First Zero-Drift Gate`):
  - ضبط `tauri-specta` باستخدام تعليقات `#[cfg_attr(feature = "specta", specta(type = f64))]` (`specta-typescript 0.0.15`) وتوليد كامل الأنواع والدوال آلياً في `apps/desktop/ui/src/bindings/generated.ts` (منع `let _ = ...export(...)` واستبدالها بفحص إلزامي يفشل في `cargo test` وCI عند أي انحراف!).
  - ربط `client.ts` بالأنواع المولّدة آلياً + إضافة المطبّع الدفاعي `normalizeApiError(raw: unknown): ApiError` عند حدود الـ IPC لضمان استحالة وصول `undefined` إلى مكونات عرض الأخطاء.
- [x] **`P1.6-T09`** تحصين نوافذ `WebView2` وإضافة المتصفح (`TH-33` + `UX-M12`):
  - إضافة حارس `on_navigation` على نافذتي `main` و`confirm` في `src-tauri` لقصر التصفح على أصل التطبيق المدمج فقط (`tauri.localhost`) ومنع أي انتقال خارجي عند سحب الملفات أو الروابط، وتعطيل `DevTools` والإكمال التلقائي للمتصفح في نسخ الـ `Release`.
  - تحديث تلميح أيقونة الـ System Tray حياً بالسرعة وعدد التحميلات الجارية (`UX-M12`)، والتحقق الصارم من `sender.id === chrome.runtime.id` مع أصل صفحات الإضافة (`chrome-extension://<id>/`) في `extension/src/entrypoints/background.ts`.
- [x] **`P1.6-T10`** ترقية واجهة سطح المكتب لمنع أخطاء الاستخدام وعرض الأخطاء الجديدة بوضوح تام (`UX-M01`, `UX-M04`, `UX-M08`, `UX-M09`, `UX-M11`):
  - في `SmartConfirmModal`: تظليل جذر اسم الملف فقط دون الامتداد عند التركيز + شريط تنبيه واستعادة فوري عند حذف الامتداد الأصلي بالخطأ (`UX-M04`)، وإبراز زر **[عرض التحميل الجاري]** عند تكرار رابط نشط (`UX-M08`)، ودعم عرض روابط صفحات الويب المحولة أو زر **[فتح الصفحة في المتصفح]** (`UX-M01`).
  - توضيح عرض الأحجام (`GiB` الثنائي مع التلميح العشري `GB` الدقيق — `UX-M09`) حتى لا يلتبس حجم مثل `1.04 GiB (1.12 GB)` على المستخدم.
  - إضافة ترجمات عربي/إنجليزي وأزرار إجراءات مباشرة للأكواد الجديدة (`VTX-RES-005..006`, `VTX-AUTH-002`, `VTX-DISK-005..006`, `VTX-SEC-003`) في `VtxErrorCard` و`LiveInspectorDrawer` مع اختبارات وحدة شاملة تمنع أي انهيار في واجهة الأخطاء.

## 1.6.4 التحقق الشامل وبوابات الجودة والأمان لـ `Phase 1.6`
- [x] **`P1.6-T11`** توسيع معمل الاختبار المعادي **`tools/test-lab`** ليحاكي خوادم الاستضافة الواقعية:
  - مسار `/concurrency-capped/{max_streams}/{size}` (يحاكي `pixeldrain.com` بقبول `1` أو `2` اتصال متزامن ورفض الزائد بـ `403` JSON).
  - مسارات محاكاة `Quota/CAPTCHA 403`، وانحراف الساعة `RequestTimeTooSkewed`، وترويسات ضخمة `> 64 KiB`، وتدفق بايتات يتجاوز `Content-Range`.
- [x] **`P1.6-T12`** كتابة حزمة اختبارات الأمان الخمس واختبارات منع سوء الاستخدام (`TH-26` → `TH-33` + `UX-M01` → `UX-M10`):
  - اختبارات آلية لـ `DNS Rebinding / Direct SSRF`، و`Origin-Pinned Secrets`، و`NTFS Symlink/Junction TOCTOU`، و`RTLO / .lnk / .svg`، و`IPC Rate-Limit 100 msg/s`، وسقف `FAT32 4 GiB`، وحذف `.vortex` قبل الاستئناف.
- [x] **`P1.6-T13`** إضافة فحص انحراف العقود الآلي (`Contract-Drift Check` لـ `generated.ts`) ضمن `just ci` و`just check-bindings` و`.github/workflows/ci.yml`.
- [x] **`P1.6-T14`** تشغيل التحقق الميداني الشامل وإعادة بناء نسخ الإصدار النهائي:
  - `just ci` بصفر تحذيرات، تغطية `domain` (`92.69%`) و`engine` (`90.67%`) و`error` (`100%`) `≥ 90%` والـ 6 حزم الأساسية (`75.94% ≥ 75%`)، اختبارات `axe-core` (`0` مخالفات)، اختبار E2E على **Brave** الحقيقي (`5/5`) شاملاً سيناريو الخادم المقيد للتوازي (`8 MiB` مع `403` على الاتصالات الإضافية واكتمال `100%` وتطابق `SHA-256`)، وبناء مُثبّتي `NSIS` (`5.82 MiB`) و`MSI` (`8.32 MiB`) بحجم **`< 15 MB`**.

### 🚦 بوابة الخروج من Phase 1.6 (Mandatory Gate Before Phase 2 — مكتملة 100% ✅)
- [x] تحميل ملف كبير من خادم يقيّد تعدد الاتصالات ويرد `403` على الاتصالات الإضافية (محاكي `Pixeldrain` وعند الاختبار الفعلي) يخفض التوازي تلقائياً بسلاسة ويكمل التحميل **`100%`** بتطابق `SHA-256` دون إجهاض الاتصال الأول السليم ودون أي خطأ للمستخدم!
- [x] ملف `generated.ts` مولّد آلياً بالكامل عبر `tauri-specta` ومفحوص ضد الانحراف في CI، ولوحة `LiveInspectorDrawer` و`VtxErrorCard` تعرض كل حالات `NeedsAttention` و`Failed` بالعربية والإنجليزية بصفر أخطاء وقت التشغيل.
- [x] نجاح جميع اختبارات الطبقات الأمنية (`TH-26` → `TH-33`) واختبارات منع أخطاء الاستخدام (`UX-M01` → `UX-M12`)، وبقاء حجم `vortex-bridge.exe` (`882.50 KiB < 1 MB`) وحزمة الواجهة (`155.16 kB < 200 KB`) والمُثبّت (`5.82 MiB NSIS` / `8.32 MiB MSI < 15 MB`).

---

# ⚡🚀 Phase 1.7 — محرك السرعة القصوى ونزع اختناقات الشبكة والقرص
**(Ultra-High-Throughput Engine, Zero-Bottleneck Overlapped IOCP I/O & Adaptive BBR/HTTP2 Acceleration — إلزامية قبل Phase 2)**

> **الهدف:** إزالة جميع اختناقات المسار الساخن (`Hot Path`) التي رُصدت بعد الاختبار الميداني لـ `Phase 1.6` والارتقاء بأداء Vortex ليحقق **`98–100%` من السقف الفيزيائي الحقيقي** للخط والخادم (بمستوى `Steam` و`IDM` وأقوى منهما) عبر كل المواقع — مع الحفاظ التام على حماية الخوادم المقيدة (`Pixeldrain`) وكافة الطبقات الأمنية (`TH-26` → `TH-33`) بـ `0%` ضريبة أداء، استناداً إلى:
> 1. [Ultra-High-Throughput-Engine-Spec.md](./Ultra-High-Throughput-Engine-Spec.md)
> 2. [ADR-021](./adr/0021-ultra-high-throughput-iocp-and-adaptive-transport.md)

## 1.7.1 المستوى 1: الرياضيات النقية للتكيّف الفوري والازدحام ونهاية اللعبة (`crates/vortex-domain`)
- [x] **`P1.7-T01`** ترقية سياسات النطاق النقية في `crates/vortex-domain` (بصفر I/O ومع اختبارات `proptest`):
  - توسيع **`compute_chunk_lease_bytes`** للتكيّف الفوري من `2 MiB` حتى **`64 MiB`** ($C = \operatorname{clamp}(\operatorname{align}_{64\text{KiB}}(\hat{v}\cdot 3\text{s}),\; 2\text{ MiB},\; 64\text{ MiB})$) على الخطوط عالية السرعة.
  - تنفيذ وحدة **`AdaptiveConcurrencyController` النقية (`BBR / Gradient2 + AIMD`)**: حساب تدرّج التأخير $g_t = \text{RTT}_{\min}/\text{RTT}_{\text{ewma}}$ (مع عتبة ضوضاء جدولة `5 ms`) ودالة المنفعة $U(N) = \hat{V}(N)\cdot \sqrt{g_t}$ وقرارات التوسع (`Auto-Scale Up` حتى `32` اتصالاً)، كبح الـ Bufferbloat (`g < 0.72`)، والنقصان الضربي (`0.5×`) عند `429`/`503`.
  - تنفيذ متباينة وضع نهاية اللعبة **`worth_hedging`** لآخر `≤ min(2%, 16 MiB)` عند هبوط سرعة عامل عن `30%` من الوسيط.

## 1.7.2 المستوى 3 (أ): نزع اختناق القرص بالكامل (`crates/vortex-io`)
- [x] **`P1.7-T02`** إعادة هندسة `SparseFileSink` في `crates/vortex-io` إلى **التجميع المستقل لكل عامل + الكتابة الموضعية المتوازية (`Per-Worker 2–4 MiB Aligned Coalescing` + `Concurrent Overlapped IOCP`)**:
  - إلغاء اختناق مخزن التجميع المشترك الوحيد (`Single CoalesceState`) و`spawn_blocking` لكل `16 KiB`؛ كل عامل يجمّع شرائح **`2 MiB`** محاذية محلياً بـ `100%` تطابق تجميع (`0` إزاحات متقطعة).
  - على Windows: فتح مقبض `.vortex` بـ **`FILE_FLAG_OVERLAPPED`** (مع استمرار حماية `TH-29`: `FILE_FLAG_OPEN_REPARSE_POINT` + `GetFinalPathNameByHandleW`) وتنفيذ عمليات `WriteFile` موضعية متوازية غير متداخلة عبر قفل قراءة مشترك `RwLock::read()` ومجموعة أحداث `OverlappedEventPool`، مع حاجز تفريغ حصري (`RwLock::write()`) يسبق `FlushFileBuffers` في دورة `20s` لضمان متانة **`ADR-008`** بنسبة `100%`.
  - إضافة عدّادات قياس ذرية (`write_syscall_count`, `total_bytes_written`) أثبتت انخفاض استدعاءات `WriteFile` و`WdFilter.sys` بأكثر من **`99%`** (`≤ 64` استدعاء لـ `64 MiB` بمتوسط `≥ 1.5 MiB`)!

## 1.7.3 المستوى 3 (ب): تحرير سرعة الشبكة، `HTTP/2` عالي الـ BDP، وتوزيع الـ Edge IPs (`crates/vortex-net`)
- [x] **`P1.7-T03`** فصل حماية الترويسات (`TH-27`) عن مخزن قراءة البيانات + إلغاء هدر دفق `probe_and_stream` في `crates/vortex-net`:
  - استبدال قيد `.max_buf_size(64 * 1024)` الخانق برفع مخزن قراءة `hyper` إلى **`512 KiB`** مع فحص صريح لمجموع أحجام الترويسات (`≤ 64 KiB`) وعددها (`≤ 100`) فور وصول الرؤوس — بقاء `TH-27` (Header-Bomb + Over-Delivery) بنسبة `100%` بصفر خنق للسرعة!
  - إضافة حد علوي ذري **`Arc<AtomicU64>` (`stop_at_offset`)** على `BufferedProbeStream` / `spawn_probe_ram_pump` يتوقف عن القراءة فور تأكيد `206 OK` لعامل فرعي عند `split_point` — صفر بايتات مزدوجة ومهدرة مع حماية كاملة لاتصال `Worker #1` على الخوادم المقيدة (`Pixeldrain`).
- [x] **`P1.7-T04`** دعم **`HTTP/2` الأصيل عالي الـ BDP (`ALPN: ["h2", "http/1.1"]`)** في `crates/vortex-net`:
  - تفعيل تفاوض `ALPN` لـ `h2` ثم `http/1.1`، وضبط `hyper::client::conn::http2::Builder` مع `TokioTimer` ونوافذ تدفق عالية الـ BDP: `initial_stream_window_size = 16 MiB`، `initial_connection_window_size = 64 MiB`، `adaptive_window(false)` *(مُحكَم في `R3-T01` لمنع `hyper 1.13` من طمس نوافذ `16/64 MiB`)*، `max_frame_size = 256 KiB`، `max_header_list_size = 64 KiB` (`TH-27`).
  - تطبيق **`Multi-Connection HTTP/2 Pool`** (`MAX_H2_CONNS_PER_ORIGIN = 8`) مع إلغاء الذيل المقصوص نظيفاً عبر `RST_STREAM` (`release_aborted`)، ورجوع تلقائي سلس لـ `HTTP/1.1` عند أي `GOAWAY` أو عدم دعم.
- [x] **`P1.7-T05`** تنفيذ **توزيع العمال على عناوين الـ CDN المتعددة (`Multi-IP Round-Robin Striping` + `Slow-IP Quarantine`)** في `crates/vortex-net`:
  - توزيع الاتصالات الجديدة عبر جميع عناوين IP الصالحة التي يرجعها `hickory-resolver` بالتناوب (`host_rr_cursors`) بعد اجتياز كل عنوان لحارس `TH-26` (`TransportPool` SSRF + Anti-DNS-Rebinding)، مع عزل مؤقت (`60s`) لأي عنوان بطيء أو فاشل.

## 1.7.4 المستوى 3 (ج): المحرك الخالي من الأقفال، ملف المضيف الذكي، `BBR/Gradient2 Auto-Scaler`، و`End-Game` (`crates/vortex-engine`)
- [x] **`P1.7-T06`** ترقية سجل قدرات المضيف إلى **`SmartHostProfileCache`** + إصلاح شرط خفض التوازي + الإطلاق الذكي في `crates/vortex-engine`:
  - **إزالة `ErrorCode::NetConnectionLost`** من `is_concurrency_rejection` (خفض التوازي وتخزين `hard_cap` يُفعَّلان حصراً عند `403`/`429`/`503` على عامل فرعي؛ أما الأخطاء العابرة فتسترد النطاق وتُعيد إطلاق عامل بديل دون تسميم الكاش!).
  - إضافة **`Half-Open Probe Recovery`** بعد `5 دقائق` للسقوف المؤقتة، وتخزين **`proven_optimal_workers`** و`prefers_h2` بحيث تنطلق التحميلات اللاحقة على المضيفين السريعين المثبتين بالتوازي الكامل في `t = 0ms` (مع حجز مسبق متزامن لعقد `Worker #1` لضمان ملكية الدفق المفتوح)، بينما يستخدم المضيف الجديد غير المعروف **`W1 → W2 probe → parallel burst 3..N`**!
- [x] **`P1.7-T07`** دمج متحكم **`BBR / Gradient2 + AIMD Auto-Scaler (1..32)`** (عبر `WSAIoctl(SIO_TCP_INFO)`) ووضع **`End-Game Mode (Hedged Requests)`** في `DownloadActor`:
  - تشغيل حلقة التوسع التكيّفي كل `1.5s` لرفع التوازي ديناميكياً حتى `32` اتصالاً على المواقع التي تخنق الاتصال الواحد طالما $g_t \ge 0.80$ والإنتاجية ترتفع `≥ 8%`، وتهدئة فورية عند بداية Bufferbloat ($g_t < 0.72$).
  - إطلاق طلبات `Hedged Requests` على آخر `2%` / `≤ 16 MiB` عند تباطؤ عامل متأخر (`< 30%` من الوسيط) مع إيقافها تلقائياً على المضيفين ذوي `hard_cap == Some(1)` (مثل `Pixeldrain`).
- [x] **`P1.7-T08`** بناء **المسار الساخن الخالي من الأقفال (`Lock-Free Hot Path`) والضغط العكسي الموزون بالبايتات (`Byte-Weighted Backpressure 32 MiB`)** في `crates/vortex-engine`:
  - استبدال قفل `shared_map` على كل `16 KiB` بـ `WorkerLiveTracker` ذري (`AtomicU64`) وتحديث الخريطة لكل شريحة `2 MiB` فقط (تخفيض `128×` لأقفال الخريطة)، وضبط `rate_ticker` على `50ms` (`20Hz`).
  - تطبيق قياس السرعة الفوري للعامل خلال أول `250ms` و`1 MiB` لتكييف حجم العقد التالي مبكراً حتى `64 MiB`.
  - استبدال قناة الكاتب المفرد (`1 MiB`) بكتابة متوازية مباشرة محكومة بـ `Byte-Weighted Semaphore` بسعة `32 MiB` لكل تحميل يمنع انهيار TCP Window تماماً.

## 1.7.5 المستوى 2 و4 والتحقق الميداني الشامل (`vortex-application`, `apps/desktop`, `tools/test-lab`, `tools/bench`)
- [x] **`P1.7-T09`** تحديث إعدادات التطبيق ولوحة المفتش الحي وعقود `tauri-specta` (`Zero-Drift`):
  - إضافة خيار `auto_scale_connections: true` وتفعيل `enable_http2: true` في `AppConfig` و`bootstrap.rs` و`SettingsModal`.
  - عرض البروتوكول النشط (`HTTP/2` / `HTTP/1.1`) وعدد الاتصالات التكيّفي الحي وحالة التوسع (`Auto` / `Host-Capped` / `Fixed`) داخل `LiveInspectorDrawer`، وتجديد `generated.ts` والتحقق منه بـ `export_specta_typescript_bindings_to_ui`.
- [x] **`P1.7-T10`** توسيع **`tools/test-lab`** بمسارات محاكاة السرعة الفائقة والـ HTTP/2:
  - مسارات `/per-conn-cap/{bps}/{size}` و`/transient-reset-once/{size}` و`/tail-straggler/{size}` + مستمع **HTTP/2** عالي الـ BDP (`TestLabServer::spawn_h2()`, `16/64 MiB` نوافذ و`256 KiB` إطارات و`/header-bomb`)!
- [x] **`P1.7-T11`** بناء حزمة اختبارات الأداء والتجميع وعدم التراجع (`crates/vortex-engine/tests/throughput_and_bbr.rs` + `tools/bench/tests/mvp_budgets.rs`):
  - إثبات آلي أن تحميل `64 MiB` بـ `8` عمال ينفذ **`≤ 64` استدعاء `WriteFile`** بمتوسط **`≥ 1.5 MiB`** لكل كتابة، وأن `NetConnectionLost` لا يسمم الكاش، وأن `BBR/Gradient2` يتوسع على `/per-conn-cap` (`2 → 4+`)، وأن `End-Game` ينقذ `/tail-straggler` في `< 2.1s` بـ `100% SHA-256`، وأن `HTTP/2` ينقل `16 MiB` ويرفض `Header Bomb` (`TH-27`)، وكفاءة السرعة على `test-lab` **`≥ 95%`** (`3/3` في `mvp_budgets`).
- [x] **`P1.7-T12`** تشغيل بوابة الإصدار النهائي الشاملة لـ `Phase 1.7`:
  - `cargo fmt --check` و`cargo clippy -D warnings` و`vortex-arch-check` و`cargo deny` و`cargo audit` و`pnpm audit` كلها خضراء، تغطية `vortex-error` (`100%`) و`vortex-domain` (`92.69%`) و`vortex-engine` (`90.40%`) `≥ 90%` والـ 6 حزم الأساسية (`77.63% ≥ 75%`)، `22/22` اختبار TS، ونجاح **Brave + Tauri E2E (`5/5` في `15.20s` شاملاً `Pixeldrain 8 MiB` في `2.30s`)** وبناء مُثبّتي `NSIS` (`6.03 MiB`) و`MSI` (`8.62 MiB`) بحجم **`< 15 MB`** و`vortex-bridge.exe` (`882.50 KiB < 1 MB`) والواجهة (`155.67 kB` gzip `< 200 KB`)!

### 🚦 بوابة الخروج من Phase 1.7 (Mandatory Speed & Stability Gate Before Phase 2 — مكتملة 100% ✅)
- [x] استعادة كاملة للسرعة القصوى على جميع المواقع السريعة (وصول `≥ 95–100%` من السقف الفيزيائي للخط والخادم بـ `HTTP/2` / `HTTP/1.1` + `Multi-IP Striping` + `BBR/Gradient2 Auto-Scaling` حتى `32` اتصالاً + `End-Game Hedging`).
- [x] تجميع القرص `Per-Worker 2 MiB` يعمل بنسبة نجاح **`≈ 100%`** مع كتابة متوازية `FILE_FLAG_OVERLAPPED` وانخفاض استدعاءات `WriteFile` بأكثر من **`99%`** وبصفر كسر لمتانة `ADR-008` (اختبار `100× kill -9` يمر `100%` بتطابق `SHA-256`).
- [x] حماية الخوادم المقيدة (`Pixeldrain` باتصال `1`) وجميع الطبقات الأمنية (`TH-26` → `TH-33`) و`generated.ts` و`Brave E2E` (`5/5`) وميزانيات الحجم (`882.50 KiB < 1 MB` / `155.67 kB < 200 KB` / `6.03 MiB NSIS` & `8.62 MiB MSI < 15 MB`) كلها خضراء `100%`!

---

# 📈⚡ Phase 1.8 — استقرار السرعة القصوى ومنع التذبذب وتوقفات القرص
**(Steady Line-Rate, Zero-Stall Pipelined I/O, Non-Blocking Checkpoints & BBRv3 Cruise — `v0.1.1` إلزامية قبل Phase 2)**

> **الهدف:** القضاء النهائي على التذبذب الدوري للسرعة (`Sawtooth Oscillation: 12 → 21 → 18 → 12 MB/s`) الذي رُصد ميدانياً في `v0.1.0` وتحويل التدفق إلى **خط مستقيم ثابت عند السقف الفيزيائي الكامل (`CV < 8%`)** مع **صفر تجميد لـ `DownloadActor` أو العمال أثناء الـ Checkpoint**، والحفاظ الكامل على متانة `ADR-008` وحماية `Pixeldrain` وجميع الطبقات الأمنية `TH-01` → `TH-33`، استناداً إلى:
> 1. [Steady-Line-Rate-And-Zero-Stall-Spec.md](./Steady-Line-Rate-And-Zero-Stall-Spec.md)
> 2. [ADR-022](./adr/0022-zero-stall-pipelined-io-and-steady-line-rate.md)

## 1.8.1 المستوى 1: الرياضيات النقية للعقود الطويلة، `BBRv3 PROBE_CRUISE`، و`SlidingWindowSpeed` (`crates/vortex-domain`)
- [x] **`P1.8-T01`** ترقية سياسات العقود وتقدير السرعة في `crates/vortex-domain/src/segmentation.rs` (بصفر I/O ومع `proptest`):
  - رفع مدة العقد المستهدفة في HTTP/1.1 (`TARGET_CHUNK_DURATION_SECS`) من `3.0s` إلى **`12.0s`**، وإضافة `HTTP2_TARGET_CHUNK_DURATION_SECS = 25.0s` ودالة `compute_chunk_lease_bytes_for_protocol(speed_bps, is_http2, worker_id, is_first_lease, total_size)` مع **معامل إزاحة الطور الحتمي** $\phi(w) = 0.72 + 0.08 \cdot ((w - 1) \bmod 8)$ على العقد الأول (`≥ 16 MiB`) لمنع تجديد العقود في نفس اللحظة، وتصحيح حد `compute_equal_work_split_point` (`>= unleased.start()`) لتوزيع الأجزاء بتوازن تام.
  - إضافة **`SegmentationPolicy::advance_active_lease`** و`rollback_prefetched_lease` للتقدم من `active_lease_end` إلى العقد التالي دون انتظار تحديث `ActiveSegment::cursor` (الذي يظل مؤشراً صارماً لما كُتب على القرص فقط حفاظاً على استرداد `abort_and_reclaim_worker`!).
  - إضافة هيكل **`SlidingWindowSpeed`** (`50` دلو × `50ms` = `2.5s` Ring Buffer، تعقيد `O(1)` وصفر تخصيص Heap) مع الإبقاء التام على `DualHorizonEwma` (`τ_slow = 8.0s` لحساب ETA) واختبارات Unit + `proptest`.
- [x] **`P1.8-T02`** ترقية `AdaptiveConcurrencyController` إلى **`Google BBRv3 PROBE_CRUISE`** + إضافة `RttEwma` في `crates/vortex-domain/src/concurrency.rs`:
  - إضافة `StepDownReason::ProbeSaturationRollback` وحالة استكشاف `WarmupSettle (1 tick = 1.5s)` ← `EvaluateProbe`: إذا فشل التوسع (`N_prev → N_new`) في تحقيق مكسب سرعة فعلي **`≥ +5%`** مع منفعة صحية (`≥ +2%` و`g ≥ 0.80`)، يتراجع فوراً إلى `N_prev` ويدخل **`SteadyCruise` لمدة `20` نبضة (`30s`)** بلا مطاردة اتصالات، مع خروج مبكر حصراً عند `hard_cap` أو `429/503` أو Bufferbloat (`g < 0.72`) أو هبوط سرعة مستدام `> 18%` لنبضتين متتاليتين.
  - إضافة مرشّح **`RttEwma`** ($\alpha = 0.25$) النقي لتنعيم قراءات `WSAIoctl` المجمّعة، وتغطية كامل آلة الحالات بـ Unit + `proptest`.

## 1.8.2 المستوى 2 و3 (أ/ب): عقود الـ Ports، التثبيت المتزامن في `vortex-io`، والقياس الحي + عزل الـ IP البطيء في `vortex-net`
- [x] **`P1.8-T03`** تحديث السمات المعمارية في `crates/vortex-application/src/ports.rs` (بتوافق خلفي 100%):
  - إضافة **`FileSink::flush_durable_concurrent(&self, sidecar, trace_id)`** (تستدعي افتراضياً `flush_durable` للمحاكيات).
  - إضافة **`TransportMetrics::remote_ip: Option<IpAddr>`** ودالة **`ByteSource::report_slow_peer(&self, _ip: IpAddr) {}`** (افتراضياً no-op).
- [x] **`P1.8-T04`** تنفيذ **`SparseFileSink::flush_durable_concurrent`** في `crates/vortex-io/src/sink.rs`:
  - استخدام قفل القراءة المشترك **`inner.read()`** بدلاً من القفل الحصري `inner.write()` أثناء استدعاء `file.sync_data()` (`FlushFileBuffers`) وكتابة `.vortex.meta` الذرية حتى تستمر كتابات العمال المتوازية (`write_at`) بدون حجب في فضاء المستخدم، مع الإبقاء الحصري لـ `inner.write()` في `prepare` و`flush_durable` (`Pause`/`Shutdown`/`Finalize`) و`read_at` و`verify_hash` و`finalize`!
  - اختبار تكامل يثبت تنفيذ `write_at` متوازياً أثناء `flush_durable_concurrent` مع سلامة `ADR-008` و`TH-29`.
- [x] **`P1.8-T05`** تفعيل قياس `WSAIoctl` الحي وتمرير `remote_ip` وعزل الـ Edge IP البطيء في `crates/vortex-net`:
  - حفظ `remote_ip: Option<IpAddr>` من `TcpStream::peer_addr()` داخل `SocketMetricsProbe` (`metrics.rs`) وتضمينه في `TransportMetrics`.
  - التحقق من أن `HyperBodyStream::transport_metrics()` و`BufferedProbeStream::transport_metrics()` يسحبان قراءة حية فورية من `SocketMetricsProbe::sample(now_ms)` (`WSAIoctl(SIO_TCP_INFO)`).
  - ربط `HttpByteSource::report_slow_peer(ip)` بدالة `TransportPool::quarantine_ip(ip)` (`60s` TTL) مع اختبار وحدة وتكامل.

## 1.8.3 المستوى 3 (ج): المحرك غير الحاجب، أنبوب الكتابة المزدوج، استباق `HTTP/2`، والقياس الحي (`crates/vortex-engine`)
- [x] **`P1.8-T06`** تنفيذ **نقطة التثبيت الخلفية غير الحاجبة باللقطة الزمنية (`Epoch-Snapshot Non-Blocking Background Checkpointer`)** في `crates/vortex-engine/src/worker/checkpoint.rs` و`crates/vortex-engine/src/worker/session.rs`:
  - استبدال `execute_durable_checkpoint(...).await` الحاجب داخل حلقة `DownloadActor` بمهمة خلفية منفردة الطيران (`CheckpointCoordinator` / `in_flight: Option<JoinHandle<AppResult<RangeSet>>>`) تنفّذ `flush_durable_concurrent` ← `mid_checkpoint_hook` ← `persistence.commit_checkpoint` على اللقطة `candidate = download.segments.completed.clone()` المأخوذة قبل `T0`.
  - تطبيق **إيقاع تفريغ الصفحات المتسخة (`Adaptive Dirty-Page Pacing`)**: تشغيل التثبيت الخلفي عند انقضاء `cfg.checkpoint_interval_secs` (`5..=120s`, الافتراضي `20s`, مُحترم بلا قيد `10s` منذ `C2-035`) مع وجود بايتات متسخة، أو عند بلوغ الصفحات المتسخة `128 MiB` بعد `4s` على الأقل (`AbortOnDrop` + تسييج epoch أحادي `S_bg <= S_final`).
  - ضمان حاجز التفريغ الأحادي قبل `Pause` / `Graceful Shutdown` / `Cancel` / `Finalize`: انتظار اكتمال أي `checkpoint_task` طائر أولاً ثم تنفيذ التثبيت الحصري المتزامن — متانة `ADR-008` مضمونة `100%`!
- [x] **`P1.8-T07`** تنفيذ **أنبوب الكتابة غير المتزامن مزدوج المخازن (`depth = 2`)** + **استباق تيار `HTTP/2` عند `85%`** في `crates/vortex-engine/src/worker/io_pipeline.rs` و`crates/vortex-engine/src/worker/range_loop.rs`:
  - تزويد كل عامل بطابور `inflight_writes: VecDeque<PendingDiskWrite>` (`MAX_INFLIGHT_WRITES_PER_WORKER = 2`, محكوم بالـ Semaphore العالمي `32 MiB`) يطلق `sink.write_at` بالتوازي ويُثبّت `record_written` بترتيب FIFO صارم مع حمل الكتابات الطائرة عبر حدود العقود المتتالية باستخدام `advance_active_lease`, وتفريغ حتمي `drain_inflight_writes` عند استبدال النطاق أو `Pause`/`Cancel`/الأخطاء.
  - إضافة **الاستباق التنبؤي لـ `HTTP/2` (`85% Lookahead Stream Prefetch`)**: عند وصول عامل H2 (ليس `continuous_probe` وليس على مضيف مقفول `hard_cap == Some(1)`) إلى `85%` من عقده مع بقاء ذيل غير مؤجّر، يحجز العقد التالي ذرياً ويطلق `open_range` مسبقاً على نفس اتصال H2 (`0.0 ms` فجوة RTT)، مع إلغاء واسترداد نظيف عند أي `Pause`/`Cancel`/خطأ!
- [x] **`P1.8-T08`** دمج **مسح `RTT` الحي كل `500ms` + `BBRv3 PROBE_CRUISE` + عزل الـ Edge IP البطيء + عدّاد `2.5s SlidingWindowSpeed`** في `crates/vortex-engine/src/worker/scaling.rs` و`crates/vortex-engine/src/worker/session.rs`:
  - إضافة `latest_rtt_us` و`min_rtt_us` (`AtomicU64`) في `WorkerLiveTracker` تُحدَّث كل `500ms` من `stream.transport_metrics()` بصفر أقفال، وحساب الوسيط عبر العمال + `RttEwma` لتغذية `AdaptiveConcurrencyController`.
  - إضافة مراقبة **عزل الـ Edge IP البطيء** كل `500ms`: إذا بقي عامل `< 25%` من وسيط الأقران لمدة `≥ 4s` (مع `active >= 3` ووسيط `≥ 512 KiB/s` و`hard_cap != Some(1)`) يُستدعى `byte_source.report_slow_peer(ip)`.
  - تغذية `ProgressSnapshotDto.speed_fast_bps` و`DownloadState::Downloading.speed_fast_bps` و`bbr_ticker` من `SlidingWindowSpeed` (`2.5s`) مع إبقاء `DualHorizonEwma` (`8.0s`) لحساب `eta_secs`.

## 1.8.4 الاختبارات الآلية لثبات السرعة وبوابة التحقق الشاملة (`tools/test-lab`, `vortex-engine`, `v0.1.1`)
- [x] **`P1.8-T09`** توسيع `tools/test-lab` بمسار محاكاة سقف الخط الإجمالي `/aggregate-cap/{bps}/{size}` وعداد `h2_peak_streams` وبناء حزمة اختبارات **`crates/vortex-engine/tests/steady_line_rate.rs` (`6/6` ✅)** وتمرير بوابة `v0.1.1`:
  - إثبات آلي لجميع الشروط **`V1` → `V6`**: ثبات السرعة `CV < 8%` (`p10 / p50 ≥ 0.88`)، صفر توقف خلال `400ms` `FlushFileBuffers` مع الحفاظ الكامل على `ADR-008`، تداخل الكتابة المزدوجة (`peak_inflight == 2`)، استباق `HTTP/2 85%` (`h2_peak_streams >= 3`)، عزل Edge IP البطيء، واستئناف `Pause` وسط الـ Checkpoint الخلفي.
  - اجتياز بوابة عدم التراجع الكاملة **`V7`**: `cargo fmt --check`, `cargo clippy -D warnings`, `vortex-arch-check`, `cargo deny`, `cargo audit`, `pnpm audit`, `prettier`, `tsc`, `eslint`, `specta` zero-drift، تغطية `vortex-error 100%` / `vortex-domain 92.55%` / `vortex-engine 90.05%` / 6-core `79.02%`، `100× kill -9`، `mvp_budgets 3/3`، `throughput_and_bbr 5/5`، `22/22` TS، ونجاح مُثبّتي `NSIS 6.07 MiB` و`MSI 8.67 MiB` (`< 15 MB`) و`vortex-bridge.exe 882.50 KiB` (`< 1 MB`)!
- [x] **`P1.8-T10`** تفكيك معياري بدون أي تغيير سلوكي (`Zero-Behavior-Change Modularization`) لوحدة العمال الأحادية إلى **`crates/vortex-engine/src/worker/`** (`7` ملفات: `mod.rs`, `session.rs`, `scaling.rs`, `checkpoint.rs`, `io_pipeline.rs`, `range_loop.rs`, `tests.rs`):
  - إبقاء جميع الوحدات الإنتاجية الست ضمن سقف `300–650` سطر لكل ملف، إزالة جميع استثناءات `too_many_lines` و`too_many_arguments` الإنتاجية، والحفاظ بنسبة `100%` على الواجهة العامة (`WORKER_COALESCE_BYTES`, `MAX_INFLIGHT_WRITES_PER_WORKER`, `MidCheckpointHook`, `ActorControlMsg`, `EngineContext`, `run_download_actor`) بصفر تعديلات في `lib.rs` أو `supervisor.rs`، مع مزامنة شاملة لكل ملفات التوثيق (`docs/` و`README.md`).
- [x] **`P1.8-T11`** Child Worker & End-Game Hedge Panic Isolation (`VTX-BUG-001`) + Default English (`"en"` LTR) Bilingual UI Policy:
  - Polled `state.worker_joins.join_next()` inside `worker/session.rs` `biased;` `tokio::select!` loop and inspected `JoinError::is_panic()` in `worker/checkpoint.rs` post-loop drain, isolating child range-worker and End-Game hedge panics immediately to `DownloadState::Failed { error: VTX-BUG-001 }` with zero retries and zero sibling impact (verified via 2 deterministic bulkhead tests in `torture_and_bulkhead.rs`).
  - Switched default UI locale to English (`"en"` LTR) in `AppConfig::default()`, `apps/desktop/ui/index.html`, `apps/desktop/ui/src/shared/i18n/index.ts`, and `apps/desktop/ui/src/bindings/client.ts` while preserving 100% Bilingual `en` <-> `ar` RTL support.

### 🚦 بوابة الخروج من Phase 1.8 (Mandatory Steady Line-Rate Gate Before Phase 2 — `v0.1.1` — مكتملة 100% ✅)
- [x] منحنى سرعة التحميل على خط مُشبع (`10 MiB/s` في `test-lab` عبر `/aggregate-cap`) مستقر أفقياً بمعامل تباين **`CV < 8%`** (`p10 / p50 ≥ 0.88`) بدون هبوطات دورية عند `3s` أو `20s`.
- [x] نقطة التثبيت الدورية (`Epoch-Snapshot Non-Blocking Checkpointer`) تعمل بزمن توقف **`0.0 ms`** للعمال ولـ `DownloadActor`، مع نجاح `100%` لاختبارات `Failpoints` و`100× kill -9` وتطابق `SHA-256` (`ADR-008` محفوظة بالكامل).
- [x] استباق `HTTP/2 85%`، وتراجع `BBRv3 PROBE_CRUISE`، وعزل Edge IP البطيء، وحماية `Pixeldrain` 1-stream (`2.30s` في Brave E2E)، وكافة الطبقات الأمنية `TH-01` → `TH-33`، وميزانيات الحجم (`882.50 KiB < 1 MB` / `155.67 kB < 200 KB` / `6.07 MiB NSIS` & `8.67 MiB MSI < 15 MB`) كلها خضراء `100%`!

---

## Phase 1.9 — Forensic Audit Root-Cause Remediation (Waves 0–5 | 339 Defects | HARD GATE)

> **Execution Control Contract:** Single lightweight blocking execution plan translating `docs/remediation/00-MASTER-REMEDIATION-PLAN.md` (`339 / 339` verified defects across `BP01`–`BP05`, `C1: 93`, `C2: 60`, `C3: 81`, `C4: 57`, `C5: 48`) into **`52` file-cohesive, shift-sized atomic tasks (`R0-T01` → `R5-T14`)** and **`6` locked Wave Exit Gates** strictly respecting the 5-level crate DAG (`L0 → L1 → L2 → L3 → L4 → Modularization/Installers/Docs`).

> **Cross-Blueprint Errata & Execution Guardrails (Mandatory for Every Shift):**
> 1. **Hard Gate:** Do NOT start `P2-T16..P2-T23` or the Charcoal/Copper UI visual overhaul until every `Phase 1.9` task (`R0-T01` → `R5-T14`) and every Wave Exit Gate (`Wave 0` → `Wave 5`) passes green.
> 2. **Context Discipline:** Each shift reads `docs/HANDOFF.md` + its single `R*-T*` row in `docs/Tasks.md` + **ONLY** the referenced `BP0x §2.x` section(s) — never load all 6 blueprints at once.
> 3. **No Unlisted Deps / Canonical Types:** Use `std::collections::HashMap` (do NOT add `rustc-hash`/`FxHashMap`); use **ONLY** real `ErrorCode` variants from `crates/vortex-error/src/codes.rs` (disregarding shortened prose aliases in blueprint summaries); avoid `unreachable!` in `ValidatedUuidStr::to_uuid` (`BP04 §2.1.3` — return `Result` or safe parse); implement `specta::Type` on `SafeJsInt` via `<i32 as specta::Type>::definition(types)`.
> 4. **Stack & Command Truth:** Desktop UI is **React 19** + Zustand + TanStack Virtual + vanilla CSS Logical Properties (disregard any incidental `"SolidJS"` mention in `BP02 §3.2`). Use `cargo run -p vortex-arch-check --locked` (not `xtask`), `git grep` (not `rg`), PowerShell 5.1 `;` chaining (never POSIX `&&`), and real root scripts (`pnpm build:ext:firefox`, `pnpm --dir apps/desktop/ui test`, `pnpm --dir extension test`).
> 5. **Reviewer Numeric/Policy Fixes:** Enforce **`56`** high-risk executable extensions (`BP01 §2.2.3`) and **`2,048` B** `ApiError.technical_detail` cap (`BP01 §2.1.3`); align `deny.toml` `[licenses].allow` strictly to licenses actually present in `Cargo.lock` when setting `unused-allowed-license = "deny"`; and do NOT invent a personal email in `CODE_OF_CONDUCT.md` (use GitHub Private Reporting or ask the user for the exact contact email).
> 6. **Red → Green Rule:** Every `P0`/`P1` fix starts with a deterministic failing regression test reproducing the defect (virtual clock / `tokio::time::pause()` / real contract assertions) before modifying production code.
> 7. **Doc/FFmpeg Truth:** Canonical `HWND_MESSAGE` location (`C3-072`/`C5-045`/`ADR-017`) is `crates/vortex-platform/src/lifecycle.rs:267-280`. Retain `--enable-libmp3lame` + `--enable-libopus` with LAME/Opus/GPLv3 notices & CCS tarballs in `tools/ffmpeg-min-build` (`BP05 §2.2`). Real tracked doc names are `docs/Smart-Capture-And-Anti-Abuse-Spec.md` and `docs/Creative-UI-And-Brand-Overhaul-Spec.md`.

### Wave 0 — Immediate Unblockers, Supply-Chain Lockdowns & Static Analysis (`12` Defects | `3` Shifts)

- [x] **`R0-T01`** **Rust Standalone `vortex-bridge` Unblocker, Toolchain Pin, `deny.toml` & Cargo Feature/Lockfile Hardening** *(Tier: `Neon high`)*
  - **Scope:** `crates/vortex-ipc/{Cargo.toml,src/{validation,lib}.rs,tests/link_refresh_ipc.rs}`, `rust-toolchain.toml`, `deny.toml`, `Cargo.toml`, `Cargo.lock`, `crates/vortex-{engine,net,storage,io,platform}/Cargo.toml`, `apps/bridge/Cargo.toml`.
  - **Defects (`4`):** `C3-059`, `C5-001`, `C5-002`, `C5-004`
  - **Blueprints & Gates:** `BP04 §2.1.3, §2.1.7` (`W0-R4-01`); `BP05 §2.1.3, §2.1.7` (`W0-G01`, `W0-G02`, `BP05 §5.1`)
  - **Verify (PS 5.1):** `cargo check -p vortex-bridge --locked; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo check -p vortex-ipc --no-default-features --features client --locked; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo test -p vortex-ipc --test link_refresh_ipc --locked; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo deny check advisories licenses bans sources`
- [x] **`R0-T02`** **JS/TS Toolchain, ESLint FSD/`invoke()` & CSS Logical RTL Linters, Prettier/LF Hygiene & SHA-Pinned CI Workflows** *(Tier: `Neon high`)*
  - **Scope:** `package.json`, `pnpm-workspace.yaml`, `pnpm-lock.yaml`, `apps/desktop/ui/package.json`, `extension/package.json`, `tsconfig.base.json`, `packages/protocol/tsconfig.json`, `extension/tsconfig.json`, `tsconfig.e2e.json`, `eslint.config.mjs`, `eslint.config.d.mts`, `scripts/check-css-logical.mjs`, `.gitignore`, `.gitattributes`, `.editorconfig`, `.prettierignore`, `crates/vortex-ipc/src/server.rs` (LF only), 19 Prettier-drifted files, `.github/workflows/{ci,bench,security}.yml`.
  - **Defects (`6`):** `C5-003`, `C5-005`, `C5-006`, `C5-008`, `C5-009`, `C5-012`
  - **Blueprints & Gates:** `BP05 §2.1.3, §2.1.4, §2.1.5, §2.1.7` (`W0-G03`, `W0-G04`, `W0-G05`, `W0-G06`, `BP05 §5.1`)
  - **Verify (PS 5.1):** `pnpm format:check; if ($LASTEXITCODE -ne 0) { exit 1 }; pnpm lint; if ($LASTEXITCODE -ne 0) { exit 1 }; node scripts/check-css-logical.mjs; if ($LASTEXITCODE -ne 0) { exit 1 }; pnpm typecheck`
- [x] **`R0-T03`** **Token-Lexed `tools/arch-check` Fitness Function, `<= 650` Prod LOC Ratchet Allowlist & Full Unit Suite** *(Tier: `Neon high`)*
  - **Scope:** `tools/arch-check/{Cargo.toml,src/{main,lexer,manifest,size_gate,rules}.rs}`.
  - **Defects (`2`):** `C5-019`, `C5-020`
  - **Blueprints & Gates:** `BP05 §2.1.6, §2.1.7` (`W0-G07`, `BP05 §5.1`)
  - **Verify (PS 5.1):** `cargo test -p vortex-arch-check --locked; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo run -p vortex-arch-check --locked`
- [x] **Wave 0 Exit Gate (`12 / 12` Defects Green — Unblocks Wave 1):**
  ```powershell
  cargo fmt --all -- --check; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm format:check; if ($LASTEXITCODE -ne 0) { exit 1 }
  cargo check -p vortex-bridge --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
  cargo check -p vortex-ipc --no-default-features --features client --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
  cargo clippy --workspace --all-targets --all-features --locked -- -D warnings; if ($LASTEXITCODE -ne 0) { exit 1 }
  cargo test -p vortex-arch-check --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
  cargo run -p vortex-arch-check --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
  cargo deny check advisories licenses bans sources; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm lint; if ($LASTEXITCODE -ne 0) { exit 1 }
  node scripts/check-css-logical.mjs; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm typecheck; if ($LASTEXITCODE -ne 0) { exit 1 }
  ```

### Wave 1 — `L0`–`L2` Core Foundations & `@vortex/protocol` Wire Contracts (`77` Defects | `11` Shifts)

- [x] **`R1-T01`** **Level 0 `vortex-error` Single-Source Taxonomy (`define_error_codes!`), Validated `ApiError` & Deterministic `TraceId`** *(Tier: `Neon high`)*
  - **Scope:** `crates/vortex-error/src/{lib,codes,api_error,trace_id,sanitize}.rs`, `crates/vortex-error/tests/public_api.rs`.
  - **Defects (`8`):** `C1-001`, `C1-002`, `C1-003`, `C1-005`, `C1-006`, `C1-007`, `C1-008`, `C1-009`
  - **Blueprints & Gates:** `BP01 §2.1` (`BP01 §4.1`); `BP02 §2.1.6`; `BP04 §2.1.4, §2.1.7` (`W1-R4-01`, `W1-R4-02`, `BP04 §5.2`)
  - **Verify (PS 5.1):** `cargo nextest run -p vortex-error --all-features --locked; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo clippy -p vortex-error --all-targets --all-features --locked -- -D warnings`
  - **Cross-Wave Note:** Enforce `2,048` B `technical_detail` cap (`BP01 §2.1.3`) and keep `codes.rs <= 350` Prod LOC so Wave 5 (`C1-010`) only prunes test-only visibility.
- [x] **`R1-T02`** **Level 1A `vortex-observability` Zero-Leakage Redaction Engine, Bounded `< 2 MiB` `FlightRecorder` & Adversarial Suite** *(Tier: `Neon high`)*
  - **Scope:** `crates/vortex-observability/src/redaction/{mod,scanner,url_scrub,header_scrub,path_scrub}.rs`, `crates/vortex-observability/src/flight_recorder.rs`, `crates/vortex-observability/tests/zero_leakage.rs`.
  - **Defects (`10`):** `C1-022`, `C1-023`, `C1-024`, `C1-025`, `C1-026`, `C1-027`, `C1-028`, `C1-029`, `C1-030`, `C1-032`
  - **Blueprints & Gates:** `BP01 §2.1` (`BP01 §4.1`); `BP02 §2.1.5` (`W1-T07`, `W1-T08`)
  - **Verify (PS 5.1):** `cargo nextest run -p vortex-observability --all-features --locked; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo test -p vortex-observability --no-default-features --locked`
  - **Cross-Wave Note:** Pre-split `redaction.rs` (`530` LOC) into `redaction/*` (`<= 250` LOC/file) per `BP01 §2.1.4`; Wave 5 (`C1-031`, `C1-033`) finalizes dedup and visibility.
- [x] **`R1-T03`** **Level 1A `vortex-observability` Crash-Safe Rotation, Condvar `NonBlockingLogSink`, Debug Timer, Panic Hook & Seqlock `LocalMetrics`** *(Tier: `Neon extra high`)*
  - **Scope:** `crates/vortex-observability/src/{rotation,logging,metrics,lib}.rs`, `crates/vortex-observability/tests/{panic_hook_isolation,public_api}.rs`.
  - **Defects (`10`):** `C1-011`, `C1-012`, `C1-013`, `C1-014`, `C1-015`, `C1-016`, `C1-017`, `C1-018`, `C1-019`, `C1-020`
  - **Blueprints & Gates:** `BP01 §2.1` (`BP01 §4.1`); `BP02 §2.1.1..§2.1.4` (`W1-T01`..`W1-T06`)
  - **Verify (PS 5.1):** `cargo nextest run -p vortex-observability --all-features --locked; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo clippy -p vortex-observability --all-targets --all-features --locked -- -D warnings`
  - **Cross-Wave Note:** Keep `logging.rs`/`rotation.rs` clean for Wave 5 `flate2`/`thiserror` feature gating (`C1-021`) so `vortex-bridge.exe` drops `~140 KiB`.
- [x] **`R1-T04`** **Level 1B `vortex-domain` Value Objects, Deterministic `Clock`/Events, Checksums & RFC 9110 `ETag`/`If-Range` Validators** *(Tier: `Neon high`)*
  - **Scope:** `crates/vortex-domain/src/{value_objects.rs,clock.rs,events.rs}` (plus `download.rs:124-130` `TraceId` propagation).
  - **Defects (`8`):** `C1-034`, `C1-035`, `C1-036`, `C1-037`, `C1-038`, `C1-039`, `C1-041`, `C1-042`
  - **Blueprints & Gates:** `BP01 §2.2` (`BP01 §4.1`); `BP02 §2.1.6` (`W1-T09`, `W1-T10`); `BP03 §2.1.3, §2.1.4, §2.1.9` (`W1-R3-01`, `W1-R3-02`); `BP04 §2.1.5, §2.1.7` (`W1-R4-03`)
  - **Verify (PS 5.1):** `cargo nextest run -p vortex-domain --all-features --locked; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo clippy -p vortex-domain --all-targets --all-features --locked -- -D warnings`
  - **Cross-Wave Note:** `value_objects.rs` (`961` LOC) is scheduled for final submodule decomposition in Wave 5 (`C1-040`, `C1-043`, `C1-044`); keep new helpers modular (`<= 80` LOC fns) within Wave 0's ratchet allowlist.
- [x] **`R1-T05`** **Level 1B `vortex-domain` Canonical Security Classifiers (`56` Exec Exts, `4 KiB` Sniffer, NAT64/SIIT SSRF, PSL, Sanitizer, URL & Clipboard)** *(Tier: `Neon extra high`)*
  - **Scope:** `crates/vortex-domain/src/security/*`, `crates/vortex-domain/src/sanitization/*`, `crates/vortex-domain/src/{url_canonicalizer,clipboard}.rs`, `crates/vortex-domain/tests/adversarial_security.rs`.
  - **Defects (`8`):** `C1-062`, `C1-063`, `C1-064`, `C1-065`, `C1-066`, `C1-067`, `C1-068`, `C1-069`
  - **Blueprints & Gates:** `BP01 §2.2` (`BP01 §4.1`); `BP03 §2.1.8, §2.1.9` (`BP03 §5.1`)
  - **Verify (PS 5.1):** `cargo nextest run -p vortex-domain --all-features --locked; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo clippy -p vortex-domain --all-targets --all-features --locked -- -D warnings`
  - **Cross-Wave Note:** Pre-split `security.rs` & `sanitization.rs` into `< 250`-LOC submodules per `BP01 §2.2.4` (enforcing `56` exec exts); Wave 5 (`C1-070`) finalizes category dedup & hygiene.
- [x] **`R1-T06`** **Level 1B `vortex-domain` `Download` Aggregate FSM, `SegmentMap`, `RangeSet` & Adaptive `SegmentationPolicy`** *(Tier: `Neon extra high`)*
  - **Scope:** `crates/vortex-domain/src/{download.rs,range_set.rs,segmentation.rs}`.
  - **Defects (`7`):** `C1-045`, `C1-046`, `C1-047`, `C1-048`, `C1-049`, `C1-050`, `C1-051`
  - **Blueprints & Gates:** `BP01 §2.2` (`BP01 §4.1`); `BP03 §2.1.5, §2.1.6, §2.1.9` (`W1-R3-03`, `W1-R3-04`, `W1-R3-05`)
  - **Verify (PS 5.1):** `cargo nextest run -p vortex-domain --all-features --locked; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo clippy -p vortex-domain --all-targets --all-features --locked -- -D warnings`
  - **Cross-Wave Note:** `download.rs` (`1,153` LOC) & `segmentation.rs` (`612` LOC) finish modular split and `< 320 B` `Download` boxing in Wave 5 (`C1-052`, `C1-053`); stay within Wave 0's ratchet allowlist.
- [x] **`R1-T07`** **Level 1B `vortex-domain` Kathleen Nichols `WindowedMinFilter`, `BBRv3` Controller, `Queue` DST/Heap & Exhaustive `proptest`** *(Tier: `Neon extra high`)*
  - **Scope:** `crates/vortex-domain/src/{concurrency.rs,queue.rs}`, `crates/vortex-domain/tests/domain_exhaustive.rs`.
  - **Defects (`6`):** `C1-054`, `C1-055`, `C1-056`, `C1-057`, `C1-058`, `C1-060`
  - **Blueprints & Gates:** `BP03 §2.1.6, §2.1.7, §2.1.9` (`W1-R3-06`, `W1-R3-07`, `W1-R3-08`, `W1-R3-09`, `BP03 §5.1`)
  - **Verify (PS 5.1):** `cargo nextest run -p vortex-domain --all-features --locked; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo clippy -p vortex-domain --all-targets --all-features --locked -- -D warnings`
  - **Cross-Wave Note:** `concurrency.rs` (`591` LOC) & `queue.rs` (`564` LOC) undergo final submodule split in Wave 5 (`C1-059`, `C1-061`); keep new phase evaluators `<= 80` LOC.
- [x] **`R1-T08`** **Level 2 `vortex-application` Hexagonal Ports, `OriginPinnedCredentials`, Validated `AppConfig`, Safe-Int Specta DTOs & Zero-Box `ProtocolRouter`** *(Tier: `Neon extra high`)*
  - **Scope:** `crates/vortex-application/src/{ports.rs,origin_credentials.rs,config.rs,dto.rs,media_port.rs,router.rs}`, `crates/vortex-application/tests/{security_ports_contract,specta_contracts}.rs`.
  - **Defects (`6`):** `C1-071`, `C1-072`, `C1-073`, `C1-074`, `C1-076`, `C1-077`
  - **Blueprints & Gates:** `BP01 §2.1, §2.3` (`BP01 §4.1`); `BP03 §2.1.8, §2.1.9`; `BP04 §2.1.5, §2.1.7` (`W1-R4-04`, `W1-R4-05`)
  - **Verify (PS 5.1):** `cargo nextest run -p vortex-application --all-features --locked; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo clippy -p vortex-application --all-targets --all-features --locked -- -D warnings`
  - **Cross-Wave Note:** `ports.rs` (`1,031` LOC) & `dto.rs` (`508` LOC) are decomposed into ISP sub-traits & boxed `AppEvent` in Wave 5 (`C1-075`, `C1-078`); implement `SafeJsInt` via `<i32 as specta::Type>::definition(types)`.
- [x] **`R1-T09`** **Level 2 `vortex-application` Core `use_cases.rs` (`TH-28` Pinning, Undo Rollback, `< 1.4s` Handoff, `spawn_blocking` & Indexed Queries)** *(Tier: `Neon extra high`)*
  - **Scope:** `crates/vortex-application/src/use_cases.rs`, `crates/vortex-application/tests/{th28_credential_pinning,use_cases_contracts}.rs`.
  - **Defects (`6`):** `C1-079`, `C1-080`, `C1-081`, `C1-082`, `C1-083`, `C1-085`
  - **Blueprints & Gates:** `BP01 §2.3` (`BP01 §4.1`); `BP02 §2.1.7..§2.1.9` (`W1-T11`..`W1-T13`); `BP03 §2.1.8, §2.1.9`; `BP04 §2.1.5, §2.1.7` (`W1-R4-06`)
  - **Verify (PS 5.1):** `cargo nextest run -p vortex-application --all-features --locked; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo clippy -p vortex-application --all-targets --all-features --locked -- -D warnings`
  - **Cross-Wave Note:** `use_cases.rs` (`1,839` LOC `#2` God-File) is decomposed into bounded-context modules in Wave 5 (`C1-084`, `C1-086`); keep edits clean and respect Wave 0's ratchet allowlist.
- [x] **`R1-T10`** **Level 2 `vortex-application` `LinkRefresh`, `Queue`, `Media` & `ClipboardMonitor` Services + Unit Test Suites** *(Tier: `Neon extra high`)*
  - **Scope:** `crates/vortex-application/src/{link_refresh,link_refresh_session,queue_use_cases,media_use_cases,clipboard_monitor}.rs`.
  - **Defects (`6`):** `C1-087`, `C1-088`, `C1-089`, `C1-090`, `C1-091`, `C1-092`
  - **Blueprints & Gates:** `BP01 §2.3` (`BP01 §4.1`); `BP02 §2.1.10..§2.1.12` (`W1-T14`..`W1-T16`); `BP03 §2.1.8, §2.1.9` (`W1-R3-10`)
  - **Verify (PS 5.1):** `cargo nextest run -p vortex-application --all-features --locked; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo clippy -p vortex-application --all-targets --all-features --locked -- -D warnings`
  - **Cross-Wave Note:** `link_refresh.rs` (`614` LOC) finishes modular split & visibility cleanup in Wave 5 (`C1-093`).
- [x] **`R1-T11`** **`@vortex/protocol` UTF-8 Validators, Runtime Taxonomy & Channel A `json_bridge` `Option`/`Recoverability` Wire Parity** *(Tier: `Neon high`)*
  - **Scope:** `packages/protocol/src/{index.ts,protocol.test.ts}`, `crates/vortex-ipc/src/{json_bridge,json_bridge_link_refresh}.rs`.
  - **Defects (`2`):** `C4-034`, `C4-035`
  - **Blueprints & Gates:** `BP04 §2.1.4, §2.1.6, §2.1.7` (`W1-R4-07`, `W1-R4-08`, `BP04 §5.2`)
  - **Verify (PS 5.1):** `pnpm --filter @vortex/protocol test; if ($LASTEXITCODE -ne 0) { exit 1 }; pnpm --filter @vortex/protocol typecheck; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo test -p vortex-ipc --all-features --locked`
  - **Cross-Wave Note:** `json_bridge.rs` (`596` LOC) receives Wave 3 RPC additions (`R3-T09`) and Wave 5 modular split (`C3-066`); scope Wave 1 edits strictly to `skip_serializing_if` & unified `ApiError`/`Recoverability` wire JSON.
- [x] **Wave 1 Exit Gate (`77 / 77` Defects Green — Unblocks Wave 2):**
  ```powershell
  cargo nextest run -p vortex-error -p vortex-observability -p vortex-domain -p vortex-application --all-features --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
  cargo test -p vortex-observability --no-default-features --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm --filter @vortex/protocol test; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm --filter @vortex/protocol typecheck; if ($LASTEXITCODE -ne 0) { exit 1 }
  cargo clippy -p vortex-error -p vortex-observability -p vortex-domain -p vortex-application --all-targets --all-features --locked -- -D warnings; if ($LASTEXITCODE -ne 0) { exit 1 }
  cargo run -p vortex-arch-check --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
  ```

### Wave 2 — `L3` Storage, Disk I/O & Engine Core (`53` Defects | `7` Shifts)

- [x] **`R2-T01`** **Level 3 `vortex-storage` SQLite WAL Reader Pool, `schema v3`, Safe Self-Healing, Volatile DPAPI/AEAD Secrets & Serialized `ConfigManager`** *(Tier: `Neon extra high`)*
  - **Scope:** `crates/vortex-storage/src/{db,repos,sidecar_recovery,secrets,config_manager}.rs`, `crates/vortex-storage/tests/secrets_crypto_and_cascade.rs`.
  - **Defects (`7`):** `C2-053`, `C2-054`, `C2-055`, `C2-056`, `C2-057`, `C2-058`, `C2-059`
  - **Blueprints & Gates:** `BP01 §2.3` (`BP01 §4.2`); `BP02 §2.4.1..§2.4.5` (`W2-T23`..`W2-T27`)
  - **Verify (PS 5.1):** `cargo nextest run -p vortex-storage --all-features --locked; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo clippy -p vortex-storage --all-targets --all-features --locked -- -D warnings`
  - **Cross-Wave Note:** Decompose `881`-LOC `repos.rs` (`C2-059`) into `<= 500` Prod LOC modules here per `BP02 §2.4`; Wave 5 (`C2-060`) only prunes dead exports & aligns manifests.
- [x] **`R2-T02`** **Level 3 `vortex-io` Win32 IOCP Overlapped FFI, Fail-Closed `TH-29` Handle Guard, `AlignedSlabPool`, Delete Duplicate `motw.rs` & Gated `failpoints`** *(Tier: `Neon extra high`)*
  - **Scope:** `crates/vortex-io/src/{sink,iocp,fs_guard,sidecar_io,space,integrity,failpoints,slab,lib}.rs`, delete `crates/vortex-io/src/motw.rs`, `crates/vortex-io/Cargo.toml`, `crates/vortex-io/tests/{ntfs_reparse_and_toctou,no_duplicate_motw_guard}.rs`.
  - **Defects (`8`):** `C2-044`, `C2-045`, `C2-046`, `C2-047`, `C2-048`, `C2-049`, `C2-050`, `C2-051`
  - **Blueprints & Gates:** `BP01 §2.4` (`BP01 §4.2`); `BP02 §2.3.1..§2.3.5` (`W2-T18`..`W2-T22`); `BP03 §2.2.6, §2.2.7` (`BP03 §5.2`)
  - **Verify (PS 5.1):** `cargo nextest run -p vortex-io --all-features --locked; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo test -p vortex-io --no-default-features --locked; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo clippy -p vortex-io --all-targets --all-features --locked -- -D warnings`
  - **Cross-Wave Note:** Pre-split `1,148`-LOC `sink.rs` into `sink`/`iocp`/`fs_guard`/`sidecar_io` (`<= 500` Prod LOC each) per `BP01`/`BP02`/`BP03`; Wave 5 (`C2-052`) prunes dead exports & gates test helpers.
- [x] **`R2-T03`** **Level 3 `vortex-engine` Deadlock-Free Supervision, Dual-Plane `EventBus`, `HierarchicalRateLimiter` & `SmartHostProfileCache`** *(Tier: `Neon extra high`)*
  - **Scope:** `crates/vortex-engine/src/{supervisor,actors,rate_limiter,host_capability}.rs`.
  - **Defects (`11`):** `C2-001`, `C2-002`, `C2-003`, `C2-004`, `C2-005`, `C2-006`, `C2-007`, `C2-008`, `C2-009`, `C2-010`, `C2-011`
  - **Blueprints & Gates:** `BP02 §2.2.2..§2.2.5` (`W2-T01`..`W2-T06`); `BP03 §2.2.3, §2.2.4, §2.2.7` (`W2-R3-01`..`W2-R3-04`)
  - **Verify (PS 5.1):** `cargo nextest run -p vortex-engine --lib --all-features --locked; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo clippy -p vortex-engine --all-targets --all-features --locked -- -D warnings`
  - **Cross-Wave Note:** `supervisor.rs` (`612` LOC) is decomposed in Wave 5 (`C2-012`, `C2-013`); keep edits cohesive and within Wave 0's ratchet allowlist.
- [x] **`R2-T04`** **Level 3 `vortex-engine` `MultiQueueScheduler` Two-Phase Promotion, Background Metered Watcher, `30s` Post-Action Safety & Parallel Queue Control** *(Tier: `Neon extra high`)*
  - **Scope:** `crates/vortex-engine/src/{scheduler,supervisor_scheduler}.rs` (plus control-timeout/metered wiring in `supervisor.rs:413-485` & `worker/session.rs:230-250`).
  - **Defects (`5`):** `C2-014`, `C2-017`, `C2-018`, `C2-019`, `C2-020`
  - **Blueprints & Gates:** `BP02 §2.2.3, §2.2.9, §2.2.10` (`W2-T07`, `W2-T09`, `W2-T10`); `BP03 §2.2.4, §2.2.7` (`W2-R3-06`, `W2-R3-07`)
  - **Verify (PS 5.1):** `cargo nextest run -p vortex-engine --lib --all-features --locked; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo clippy -p vortex-engine --all-targets --all-features --locked -- -D warnings`
  - **Cross-Wave Note:** `scheduler.rs` (`647` LOC) & `supervisor_scheduler.rs` (`527` LOC) receive final modular split in Wave 5 (`C2-027`, `C2-028`).
- [x] **`R2-T05`** **Level 3 `vortex-engine` `worker/{session,scaling,endgame}` (`BBRv3` CAS Scaling, Victim-Cancelling End-Game, Seqlock Tracker & Livelock/Deadlock Fixes)** *(Tier: `Neon extra high`)*
  - **Scope:** `crates/vortex-engine/src/worker/{session,scaling,endgame}.rs` (plus `worker/mod.rs:344-428` closed-`ctrl_rx` guard & `scheduler.rs:365-430` aging).
  - **Defects (`9`):** `C2-015`, `C2-016`, `C2-021`, `C2-022`, `C2-023`, `C2-024`, `C2-025`, `C2-026`, `C2-030`
  - **Blueprints & Gates:** `BP02 §2.2.6, §2.2.11` (`W2-T08`, `W2-T11`, `W2-T12`); `BP03 §2.2.5, §2.2.7` (`W2-R3-05`, `W2-R3-08`..`W2-R3-11`)
  - **Verify (PS 5.1):** `cargo nextest run -p vortex-engine --lib --all-features --locked; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo clippy -p vortex-engine --all-targets --all-features --locked -- -D warnings`
  - **Cross-Wave Note:** `worker/session.rs` (`650` LOC) & `worker/scaling.rs` (`648` LOC) undergo final split in Wave 5 (`C2-027`); extract `worker/endgame.rs` here per `BP03 §2.2.7`.
- [x] **`R2-T06`** **Level 3 `vortex-engine` `worker/{mod,checkpoint,io_pipeline,range_loop}` (`TH-28`, Pre-Rename MotW, Ordered Slabs, `100%` Keep-Alive, Global `32 MiB` Budget & Gated Failpoints)** *(Tier: `Neon extra high`)*
  - **Scope:** `crates/vortex-engine/src/worker/{mod,checkpoint,io_pipeline,range_loop}.rs`, `crates/vortex-engine/src/lib.rs`, `crates/vortex-engine/tests/{th28_redirect_range_isolation,pre_rename_motw_and_quarantine}.rs`.
  - **Defects (`10`):** `C2-029`, `C2-031`, `C2-032`, `C2-033`, `C2-034`, `C2-035`, `C2-036`, `C2-037`, `C2-038`, `C2-040`
  - **Blueprints & Gates:** `BP01 §2.3, §2.4` (`BP01 §4.2`); `BP02 §2.2.7, §2.2.8, §2.2.12` (`W2-T13`..`W2-T16`); `BP03 §2.2.6, §2.2.7` (`W2-R3-12`, `W2-R3-13`)
  - **Verify (PS 5.1):** `cargo nextest run -p vortex-engine --locked; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo nextest run -p vortex-engine --all-features --locked; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo clippy -p vortex-engine --all-targets --all-features --locked -- -D warnings`
  - **Cross-Wave Note:** `worker/mod.rs` (`626` LOC) & `worker/range_loop.rs` (`645` LOC) finish modular split in Wave 5 (`C2-039`).
- [x] **`R2-T07`** **Level 3 `vortex-engine` Deterministic Integration/Torture Harness Overhaul & Missing Scheduler/Checkpoint/Pipeline Unit Suites** *(Tier: `Neon high`)*
  - **Scope:** `crates/vortex-engine/tests/*.rs`, `crates/vortex-engine/src/{scheduler,supervisor_scheduler,worker/checkpoint,worker/io_pipeline,worker/tests}.rs`.
  - **Defects (`3`):** `C2-041`, `C2-042`, `C2-043`
  - **Blueprints & Gates:** `BP02 §2.2.3, §2.2.8, §2.2.12` (`W2-T17`); `BP03 §2.2.6, §2.2.7` (`BP03 §5.2`)
  - **Verify (PS 5.1):** `cargo nextest run -p vortex-engine --all-features --locked; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo clippy -p vortex-engine --all-targets --all-features --locked -- -D warnings`
- [x] **Wave 2 Exit Gate (`53 / 53` Defects Green — Unblocks Wave 3):**
  ```powershell
  cargo nextest run -p vortex-storage -p vortex-io -p vortex-engine --all-features --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
  cargo test -p vortex-io --no-default-features --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
  cargo test -p vortex-engine --no-default-features --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
  cargo clippy -p vortex-storage -p vortex-io -p vortex-engine --all-targets --all-features --locked -- -D warnings; if ($LASTEXITCODE -ne 0) { exit 1 }
  cargo run -p vortex-arch-check --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
  ```

### Wave 3 — `L3` Network, FTP/FTPS, `ffmpeg-min`, Media, IPC/Bridge & Win32 Platform (`69` Defects | `11` Shifts)

- [x] **`R3-T01`** **Level 3 `vortex-net` `connector.rs` & `metrics.rs` (SSRF Pool Re-Check, Safe `WSAIoctl` Socket, `16/64 MiB` H2, `BoundedLruMap` & Happy Eyeballs v2)** *(Tier: `Neon extra high`)*
  - **Scope:** `crates/vortex-net/src/{connector,metrics,lru_pin}.rs`, `crates/vortex-net/tests/{ssrf_pool_isolation,dns_rebinding_lru}.rs`.
  - **Defects (`7`):** `C3-001`, `C3-002`, `C3-004`, `C3-005`, `C3-008`, `C3-011`, `C3-015`
  - **Blueprints & Gates:** `BP01 §2.5` (`BP01 §4.3`); `BP02 §2.6.1` (`W3-T01`); `BP03 §2.3.3..§2.3.6` (`W3-R3-01`, `W3-R3-02`, `W3-R3-06`)
  - **Verify (PS 5.1):** `cargo nextest run -p vortex-net --all-features --locked; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo clippy -p vortex-net --all-targets --all-features --locked -- -D warnings`
  - **Cross-Wave Note:** `connector.rs` (`774` LOC) finishes modular split in Wave 5 (`C3-016`, `C3-017`); pre-extract `lru_pin.rs` per `BP01 §2.5.4`.
- [x] **`R3-T02`** **Level 3 `vortex-net` `client.rs`, `headers.rs`, `digest.rs` & `resilience.rs` (Redirect Policy, `TH-27` Bounds, `16 MiB` Probe Pump, Circuit Breaker & RFC Parsers)** *(Tier: `Neon high`)*
  - **Scope:** `crates/vortex-net/src/{client,redirect_policy,probe_pump,error_classify,headers,digest,resilience}.rs`, `crates/vortex-net/tests/{redirect_hardening,header_and_range_bounds}.rs`.
  - **Defects (`8`):** `C3-003`, `C3-006`, `C3-007`, `C3-009`, `C3-010`, `C3-012`, `C3-013`, `C3-014`
  - **Blueprints & Gates:** `BP01 §2.5` (`BP01 §4.3`); `BP03 §2.3.4..§2.3.6` (`W3-R3-03`..`W3-R3-05`, `W3-R3-07`..`W3-R3-09`)
  - **Verify (PS 5.1):** `cargo nextest run -p vortex-net --all-features --locked; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo clippy -p vortex-net --all-targets --all-features --locked -- -D warnings`
  - **Cross-Wave Note:** `client.rs` (`1,136` LOC) finishes modular split in Wave 5 (`C3-016`, `C3-017`); pre-extract `redirect_policy.rs`, `probe_pump.rs` & `error_classify.rs` per `BP01`/`BP03`.
- [x] **`R3-T03`** **Level 3 `vortex-proto-ftp` STARTTLS Injection Defense, `226`/`ABOR` Fidelity, Per-Session FTPS Resumption, Control Pool & E2E** *(Tier: `Neon extra high`)*
  - **Scope:** `crates/vortex-proto-ftp/src/{client,protocol,ssrf,transfer_stream,tls_session}.rs`, `crates/vortex-proto-ftp/tests/{ftps_starttls_injection,control_reply_framing,ftp_ssrf_and_secret_hygiene,ftps_e2e}.rs`.
  - **Defects (`8`):** `C3-018`, `C3-019`, `C3-020`, `C3-021`, `C3-022`, `C3-023`, `C3-024`, `C3-025`
  - **Blueprints & Gates:** `BP01 §2.5` (`BP01 §4.3`); `BP03 §2.4.3..§2.4.6` (`W3-R3-10`..`W3-R3-13`)
  - **Verify (PS 5.1):** `cargo nextest run -p vortex-proto-ftp --all-features --locked; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo clippy -p vortex-proto-ftp --all-targets --all-features --locked -- -D warnings`
  - **Cross-Wave Note:** `client.rs` (`899` LOC) & `protocol.rs` (`595` LOC) undergo final submodule split in Wave 5 (`C3-026`, `C3-027`).
- [x] **`R3-T04`** **Reproducible GPLv3-Only `tools/ffmpeg-min-build` Recipe (`ffmetadata`/`opus`/`mov_text`/`ttml`, LAME/Opus/CCS) & Compliance Gate** *(Tier: `Neon high`)*
  - **Scope:** `tools/ffmpeg-min-build/{build-ffmpeg-min.sh,verify-gpl-compliance.ps1,versions.env,README.md}`, `crates/vortex-media/tests/toolchain_verification.rs`, `justfile`, `.github/workflows/{ci,security}.yml`.
  - **Defects (`2`):** `C5-025`, `C5-026`
  - **Blueprints & Gates:** `BP05 §2.2.3, §2.2.4` (`W3-G01`, `W3-G02`, `BP05 §5.2`)
  - **Verify (PS 5.1):** `powershell -NoLogo -ExecutionPolicy Bypass -File tools/ffmpeg-min-build/verify-gpl-compliance.ps1; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo test -p vortex-media --test toolchain_verification --locked`
- [x] **`R3-T05`** **Level 3 `vortex-media` Signed Ed25519 Toolchain, `TH-29` Handle Guard, Job-Object `yt-dlp` Sandbox & Ephemeral Cookies** *(Tier: `Neon extra high`)*
  - **Scope:** `crates/vortex-media/src/{toolchain,fs_guard,trust_state,manifest,ytdlp,cookies,models}.rs`, `crates/vortex-media/tests/{toolchain_th29_and_ed25519,ytdlp_sandbox_and_ssrf,ephemeral_cookies_security,manifest_validation}.rs`.
  - **Defects (`7`):** `C3-028`, `C3-029`, `C3-030`, `C3-032`, `C3-033`, `C3-034`, `C3-035`
  - **Blueprints & Gates:** `BP01 §2.4, §2.5` (`BP01 §4.3`); `BP02 §2.6.2` (`W3-T02`)
  - **Verify (PS 5.1):** `cargo nextest run -p vortex-media --all-features --locked; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo clippy -p vortex-media --all-targets --all-features --locked -- -D warnings`
  - **Cross-Wave Note:** `toolchain.rs` (`1,325` LOC `#4` God-File) & `ytdlp.rs` (`503` LOC) finish modular split & drop duplicate `sha2` in Wave 5 (`C3-031`, `C3-041`, `C3-042`); pre-extract `fs_guard.rs` & `trust_state.rs` per `BP01`.
- [x] **`R3-T06`** **Level 3 `vortex-media` HLS/DASH Parsers, Lazy `u128` DASH Engine, Fail-Closed `ADR-011` DRM Guard & `32 MiB` Encrypted Segment Fetcher** *(Tier: `Neon extra high`)*
  - **Scope:** `crates/vortex-media/src/{hls,hls_crypto,segment_fetcher,dash,dash_xml,dash_segments}.rs`, `crates/vortex-media/tests/{hls_credential_and_key_security,dash_drm_guard}.rs`.
  - **Defects (`6`):** `C3-043`, `C3-044`, `C3-045`, `C3-046`, `C3-047`, `C3-048`
  - **Blueprints & Gates:** `BP01 §2.3, §2.5` (`BP01 §4.3`); `BP03 §2.5.4, §2.5.5, §2.5.7` (`W3-R3-18`..`W3-R3-21`)
  - **Verify (PS 5.1):** `cargo nextest run -p vortex-media --all-features --locked; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo clippy -p vortex-media --all-targets --all-features --locked -- -D warnings`
  - **Cross-Wave Note:** `hls.rs` (`584` LOC) & `segment_fetcher.rs` (`550` LOC) undergo final submodule split in Wave 5 (`C3-054`, `C3-055`).
- [x] **`R3-T07`** **Level 3 `vortex-media` First-Class Supervision, Auth-Partitioned `InspectionCache`, Playlists, Subtitles & Multi-Period Catalogs** *(Tier: `Neon high`)*
  - **Scope:** `crates/vortex-media/src/{port_adapter,supervisor_bridge,port_mapping,catalog,stream_catalog}.rs`, `crates/vortex-media/tests/{first_class_supervision,inspection_cache_and_direct_ext}.rs`.
  - **Defects (`5`):** `C3-036`, `C3-037`, `C3-038`, `C3-039`, `C3-040`
  - **Blueprints & Gates:** `BP01 §2.5` (`BP01 §4.3`); `BP03 §2.5.3, §2.5.7` (`W3-R3-14`..`W3-R3-17`)
  - **Verify (PS 5.1):** `cargo nextest run -p vortex-media --all-features --locked; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo clippy -p vortex-media --all-targets --all-features --locked -- -D warnings`
  - **Cross-Wave Note:** `catalog.rs`, `stream_catalog.rs` & `port_adapter.rs` finish modular split in Wave 5 (`C3-041`); `C3-039`'s WebM-to-Opus `-f opus` `muxer.rs` step completes immediately in `R3-T08`.
- [x] **`R3-T08`** **Level 3 `vortex-media` Track Transfer `TH-28`, Sandboxed `FFmpeg` Muxer (`-c:s mov_text`/`-f opus`), Dynamic `2×` Space & Contract Shims** *(Tier: `Neon extra high`)*
  - **Scope:** `crates/vortex-media/src/{track_transfer,muxer,orchestrator,streaming}.rs`, `crates/vortex-media/tests/{ffmpeg_sandbox_hardening,track_transfer_security,muxer_and_streaming_contracts,support/contract_shims}.rs`.
  - **Defects (`5`):** `C3-049`, `C3-050`, `C3-051`, `C3-052`, `C3-053`
  - **Blueprints & Gates:** `BP01 §2.3, §2.5` (`BP01 §4.3`); `BP03 §2.5.6, §2.5.7` (`W3-R3-22`..`W3-R3-24`)
  - **Verify (PS 5.1):** `cargo nextest run -p vortex-media --all-features --locked; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo clippy -p vortex-media --all-targets --all-features --locked -- -D warnings`
  - **Cross-Wave Note:** `orchestrator.rs` (`642` LOC) & `muxer.rs` (`628` LOC) receive final submodule split in Wave 5 (`C3-054`, `C3-055`).
- [x] **`R3-T09`** **Level 3 `vortex-ipc` & `apps/bridge` Cancel-Safe `LengthDelimitedCodec`, RPC Multiplexing, `CancelIoEx`, `SQOS`/`TH-32`, `DownloadBatch` & `21/21` Golden Fixtures** *(Tier: `Neon extra high`)*
  - **Scope:** `crates/vortex-ipc/src/{server,client,framing,rate_limit,validation,json_bridge,json_bridge_media,media_rpc,link_refresh_rpc}.rs`, `crates/vortex-ipc/tests/{golden_wire,golden/*,bridge_and_pipe_roundtrip,link_refresh_ipc,media_ipc_roundtrip,pipe_sqos_and_sid_security,handshake_and_rate_limit_dos,ipc_validation_and_secret_hygiene}.rs`, `apps/bridge/src/main.rs`.
  - **Defects (`9`):** `C3-056`, `C3-057`, `C3-058`, `C3-060`, `C3-061`, `C3-062`, `C3-063`, `C3-064`, `C3-065`
  - **Blueprints & Gates:** `BP01 §2.6` (`BP01 §4.3`); `BP02 §2.5.1..§2.5.4` (`W3-T03`..`W3-T06`); `BP04 §2.1.6, §2.1.7` (`W3-R4-01`, `W3-R4-02`, `BP04 §5.3`)
  - **Verify (PS 5.1):** `cargo check -p vortex-bridge --locked; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo nextest run -p vortex-ipc -p vortex-bridge --all-features --locked; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo clippy -p vortex-ipc -p vortex-bridge --all-targets --all-features --locked -- -D warnings`
  - **Cross-Wave Note:** `vortex-ipc/src/{server,json_bridge}.rs` & `apps/bridge/src/main.rs` undergo final modular split & `< 760 KB` bridge trim in Wave 5 (`C3-066`, `C3-067`).
- [x] **`R3-T10`** **Level 3 `vortex-platform` Win32 SID/Handle DACLs, Dedicated STA COM Shell, Fail-Closed `IAttachmentExecute` MotW/AV, Native Manifests & Live Security Suite** *(Tier: `Neon extra high`)*
  - **Scope:** `crates/vortex-platform/src/{windows_os,win32_security,com_sta,motw}.rs`, `crates/vortex-platform/tests/{platform_and_cqrs,win32_security_invariants,native_host_manifest_tamper,motw_fail_closed_and_ads}.rs`.
  - **Defects (`5`):** `C3-068`, `C3-069`, `C3-071`, `C3-074`, `C3-079`
  - **Blueprints & Gates:** `BP01 §2.4` (`BP01 §4.3`)
  - **Verify (PS 5.1):** `cargo nextest run -p vortex-platform --all-features --locked; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo clippy -p vortex-platform --all-targets --all-features --locked -- -D warnings`
  - **Cross-Wave Note:** `windows_os.rs` (`1,215` LOC `#6` God-File) completes decomposition into `win32/*` in Wave 5 (`C3-080`, `C3-081`); pre-extract `win32_security.rs` & `com_sta.rs` per `BP01 §2.4.4`.
- [x] **`R3-T11`** **Level 3 `vortex-platform` Top-Level `WM_QUERYENDSESSION` Window (`lifecycle.rs:267-280`), Safe Self-Healing, Power/MTA Threads, Zeroized Clipboard & Diagnostics ZIP** *(Tier: `Neon extra high`)*
  - **Scope:** `crates/vortex-platform/src/{lifecycle,power_worker,power_network,clipboard,diagnostics}.rs`, `crates/vortex-platform/src/windows_os.rs` (sleep/power delegations), `crates/vortex-platform/tests/diagnostic_bundle_zero_leakage.rs`.
  - **Defects (`7`):** `C3-070`, `C3-072`, `C3-073`, `C3-075`, `C3-076`, `C3-077`, `C3-078`
  - **Blueprints & Gates:** `BP01 §2.1, §2.3` (`BP01 §4.3`); `BP02 §2.1.3, §2.4.3, §2.6.3, §2.6.4, §2.7.1` (`W3-T07`..`W3-T11`)
  - **Verify (PS 5.1):** `cargo nextest run -p vortex-platform --all-features --locked; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo clippy -p vortex-platform --all-targets --all-features --locked -- -D warnings`
  - **Cross-Wave Note:** `diagnostics.rs` (`502` LOC) & remaining `windows_os.rs` split finalize in Wave 5 (`C3-080`, `C3-081`).
- [x] **Wave 3 Exit Gate (`69 / 69` Defects Green — Unblocks Wave 4):**
  ```powershell
  cargo check -p vortex-bridge --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
  cargo nextest run -p vortex-net -p vortex-proto-ftp -p vortex-media -p vortex-ipc -p vortex-bridge -p vortex-platform --all-features --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
  powershell -NoLogo -ExecutionPolicy Bypass -File tools/ffmpeg-min-build/verify-gpl-compliance.ps1; if ($LASTEXITCODE -ne 0) { exit 1 }
  cargo clippy -p vortex-net -p vortex-proto-ftp -p vortex-media -p vortex-ipc -p vortex-bridge -p vortex-platform --all-targets --all-features --locked -- -D warnings; if ($LASTEXITCODE -ne 0) { exit 1 }
  cargo run -p vortex-arch-check --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
  ```

### Wave 4 — `L4` Desktop Tauri Shell, Design Tokens, React 19 UI & Dual-Browser MV3 Extension (`44` Defects | `6` Shifts)

- [x] **`R4-T01`** **Level 4 `apps/desktop/src-tauri` WebView2 Origin Lock, Split Capabilities/CSP, `WindowAuthorizationGuard`, Lag-Safe Events & Exit Flush** *(Tier: `Neon extra high`)*
  - **Scope:** `apps/desktop/src-tauri/src/{main,bootstrap,commands,queue_commands,link_refresh_commands,authz,events}.rs`, `apps/desktop/src-tauri/tauri.conf.json`, replace `capabilities/default.json` with `capabilities/{main,confirm}.json`, `apps/desktop/src-tauri/tests/capabilities_and_csp_audit.rs`.
  - **Defects (`8`):** `C4-001`, `C4-002`, `C4-003`, `C4-004`, `C4-005`, `C4-006`, `C4-007`, `C4-008`
  - **Blueprints & Gates:** `BP01 §2.7` (`BP01 §4.4`); `BP02 §2.7.2` (`W4-T01`, `W4-T02`); `BP04 §2.2.3, §2.2.4, §2.2.6` (`W4-R4-02`, `W4-R4-03`)
  - **Verify (PS 5.1):** `cargo nextest run -p vortex-desktop --all-features --locked; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo clippy -p vortex-desktop --all-targets --all-features --locked -- -D warnings`
  - **Cross-Wave Note:** `commands.rs` (`619` LOC) & `bootstrap`/`main` finish modular split in Wave 5 (`C4-014`, `C4-015`).
- [x] **`R4-T02`** **`tauri-specta` Non-Split Generated Bindings, Typed Events, Failing `AssertExact` Gate & `DEV`-Only Mock Tree-Shake** *(Tier: `Neon high`)*
  - **Scope:** `apps/desktop/ui/src/bindings/{generated,client,errors,events,devMock,contracts.test,errorNormalizer.test}.ts`, `apps/desktop/ui/src/segmentMap.ts`, `apps/desktop/ui/vite.config.ts`, `apps/desktop/src-tauri/src/{commands,queue_commands,main}.rs` (Specta registration & read-only drift test).
  - **Defects (`4`):** `C4-010`, `C4-011`, `C4-012`, `C4-013`
  - **Blueprints & Gates:** `BP04 §2.2.5, §2.2.6` (`W4-R4-04`..`W4-R4-07`, `BP04 §5.4`)
  - **Verify (PS 5.1):** `cargo test -p vortex-desktop export_specta_typescript_bindings_to_ui --locked; if ($LASTEXITCODE -ne 0) { exit 1 }; pnpm --dir apps/desktop/ui typecheck; if ($LASTEXITCODE -ne 0) { exit 1 }; pnpm --dir apps/desktop/ui test`
  - **Cross-Wave Note:** Split `1,197`-LOC `bindings/client.ts` into `bindings/{client,errors,events,devMock}.ts` (`<= 280` LOC each) here per `BP04 §2.2.6`; Wave 5 (`C4-014`) verifies final LOC & unit coverage.
- [x] **`R4-T03`** **`@vortex/design-tokens` WCAG 2.2 AA Contrast, `29/29` Bilingual `i18n`, Honest `UX-M09` Formatters, Shared UI & `56`-Ext `TH-23` Launch Guard** *(Tier: `Neon high`)*
  - **Scope:** `packages/design-tokens/{tokens.css,src/{index,contrast.test}.ts}`, `apps/desktop/ui/{index.html,src/styles.css}`, `apps/desktop/ui/src/shared/{i18n/index.ts,lib/format.ts,security/{executable-policy.ts,ExecutableLaunchDialog.tsx},ui/{ErrorBoundaries,VtxErrorCard,FileTypeBadge,SpeedChartCanvas,SpeedSparkline,VortexLogo}.tsx}`.
  - **Defects (`7`):** `C4-016`, `C4-018`, `C4-028`, `C4-029`, `C4-030`, `C4-031`, `C4-033`
  - **Blueprints & Gates:** `BP01 §2.7` (`BP01 §4.4`); `BP04 §2.3.5, §2.3.6` (`W4-R4-08`, `W4-R4-15`..`W4-R4-18`, `W4-R4-20`)
  - **Verify (PS 5.1):** `pnpm --filter @vortex/design-tokens test; if ($LASTEXITCODE -ne 0) { exit 1 }; pnpm --dir apps/desktop/ui typecheck; if ($LASTEXITCODE -ne 0) { exit 1 }; pnpm --dir apps/desktop/ui test`
  - **Cross-Wave Note:** `styles.css` (`1,510` LOC `#3` God-File) & `shared/i18n/index.ts` (`638` LOC) undergo final modular split in Wave 5 (`C4-017`, `C4-036`, `C4-037`); avoid adding inline styles.
- [x] **`R4-T04`** **Level 4 `apps/desktop/ui` React 19 Lifecycle, `10 Hz` Zustand Isolation, WAI-ARIA `role="grid"`, `SmartConfirmModal` `TH-20`, `16/16` Actions & Mounted `axe-core` Suites** *(Tier: `Neon high`)*
  - **Scope:** `apps/desktop/ui/src/{main,App,SegmentBarCanvas}.tsx`, `apps/desktop/ui/src/features/{downloads/{store.ts,VirtualizedDownloadsTable.tsx},capture/{SmartConfirmModal.tsx,useGraceLock.ts,ClipboardBanner.tsx},progress/{LiveInspectorDrawer.tsx,LinkRefreshPanel.tsx},settings/SettingsModal.tsx,diagnostics/DiagnosticsPanel.tsx}`, `apps/desktop/ui/src/{a11y,clipboardBanner,errorCard,virtualization}.test.tsx`.
  - **Defects (`9`):** `C1-004`, `C4-019`, `C4-020`, `C4-021`, `C4-022`, `C4-023`, `C4-024`, `C4-025`, `C4-032`
  - **Blueprints & Gates:** `BP01 §2.7` (`BP01 §4.4`); `BP04 §2.3.3..§2.3.6` (`W4-R4-01`, `W4-R4-09`..`W4-R4-14`, `W4-R4-19`)
  - **Verify (PS 5.1):** `pnpm --dir apps/desktop/ui typecheck; if ($LASTEXITCODE -ne 0) { exit 1 }; pnpm --dir apps/desktop/ui test; if ($LASTEXITCODE -ne 0) { exit 1 }; pnpm build:ui`
  - **Cross-Wave Note:** `App.tsx` (`836` LOC) & `SmartConfirmModal.tsx` (`701` LOC) undergo final FSD decomposition in Wave 5 (`C4-026`, `C4-027`); keep new helpers `<= 80` LOC.
- [x] **`R4-T05`** **Level 4 `extension/` MV3 Cold-Wake Hydration Barrier, `storeId`/Confused-Deputy/Link-Refresh Security, `SafeSuggestGuard`, Firefox MV3 & Batch** *(Tier: `Neon extra high`)*
  - **Scope:** `extension/wxt.config.ts`, `extension/src/entrypoints/{background,content}.ts`, `extension/src/lib/{cookies,cookie-isolation,sender-guard,background-router,live-handoff,safe-suggest-guard,firefox-capture,capture-engine,context-menus,batch-dispatch,batch-grabber,aho-corasick,link-refresh-state,ring-buffer}.ts`.
  - **Defects (`9`):** `C4-038`, `C4-039`, `C4-040`, `C4-043`, `C4-044`, `C4-045`, `C4-046`, `C4-047`, `C4-050`
  - **Blueprints & Gates:** `BP01 §2.7` (`BP01 §4.4`); `BP02 §2.7.3` (`W4-T03`); `BP04 §2.4.3..§2.4.5, §2.4.7` (`W4-R4-21`, `W4-R4-22`, `W4-R4-25`..`W4-R4-27`)
  - **Verify (PS 5.1):** `pnpm --dir extension typecheck; if ($LASTEXITCODE -ne 0) { exit 1 }; pnpm --dir extension test; if ($LASTEXITCODE -ne 0) { exit 1 }; pnpm build:ext; if ($LASTEXITCODE -ne 0) { exit 1 }; pnpm build:ext:firefox`
  - **Cross-Wave Note:** `background-router.ts` (`585` LOC) & `live-handoff.ts` (`584` LOC) finish modular split & type-guard cleanup in Wave 5 (`C4-048`, `C4-049`).
- [x] **`R4-T06`** **Level 4 `extension/` Popup/Options Core Sync & WCAG 2.2 AA, Media Catalog, Link-Refresh UX, Closed Shadow DOM Video Pill & W3C Test Harness** *(Tier: `Neon high`)*
  - **Scope:** `extension/src/entrypoints/{popup,options}/{main.ts,style.css,index.html}`, `extension/src/lib/{media-detector,tab-media-catalog,media-target-selector,link-refresh-banner,i18n}.ts`, `extension/src/lib/video-pill/{pill-controller,pill-ui,pill-styles,pill-icons,pill-geometry,pill-format}.ts`, `extension/tests/*`.
  - **Defects (`7`):** `C4-041`, `C4-042`, `C4-051`, `C4-052`, `C4-053`, `C4-054`, `C4-055`
  - **Blueprints & Gates:** `BP04 §2.4.4, §2.4.6, §2.4.7` (`W4-R4-23`, `W4-R4-24`, `W4-R4-28`..`W4-R4-32`)
  - **Verify (PS 5.1):** `pnpm --dir extension typecheck; if ($LASTEXITCODE -ne 0) { exit 1 }; pnpm --dir extension test; if ($LASTEXITCODE -ne 0) { exit 1 }; pnpm build:ext; if ($LASTEXITCODE -ne 0) { exit 1 }; pnpm build:ext:firefox`
  - **Cross-Wave Note:** `popup/main.ts` (`537` LOC), `pill-controller.ts` (`572` LOC) & `pill-ui.ts` (`569` LOC) finish modular split in Wave 5 (`C4-048`, `C4-056`, `C4-057`).
- [x] **Wave 4 Exit Gate (`44 / 44` Defects Green — Unblocks Wave 5):**
  ```powershell
  cargo test -p vortex-desktop export_specta_typescript_bindings_to_ui --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
  cargo nextest run -p vortex-desktop --all-features --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm test; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm typecheck; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm lint; if ($LASTEXITCODE -ne 0) { exit 1 }
  node scripts/check-css-logical.mjs; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm build:ui; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm build:ext; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm build:ext:firefox; if ($LASTEXITCODE -ne 0) { exit 1 }
  ```

### Wave 5 — Installers/E2E, `test-lab`/`bench`/CI, Layer Modularization & Automated Zero-Stale-Docs Truth Sync (`84` Defects | `14` Shifts)

- [x] **`R5-T01`** **Wave 5A Unified Windows Native Messaging, Compile-Time Signable No-UAC WiX MSI, Brand Assets, Orphan Purge & Safe 4-Browser E2E** *(Tier: `Neon high`)*
  - **Scope:** `installer/windows/{main.wxs,native-hosts.wxs,nsis-hooks.nsh,com.vortex.bridge.json,com.vortex.bridge.firefox.json}`, `scripts/verify-installers.ps1`, delete `scripts/generate-icons.mjs`, `assets/vortex-logo.svg`, `apps/desktop/src-tauri/{tauri.conf.json,icons/*,gen/schemas/*}`, `crates/vortex-platform/src/windows_os.rs` (registry), `apps/desktop/src-tauri/src/bootstrap.rs`, `tests/e2e/brave-and-desktop.e2e.ts`, `tsconfig.e2e.json`, `vitest.e2e.config.ts`.
  - **Defects (`6`):** `C4-009`, `C5-010`, `C5-011`, `C5-016`, `C5-017`, `C5-018`
  - **Blueprints & Gates:** `BP05 §2.3.3..§2.3.6` (`W5-G01`..`W5-G04`, `BP05 §5.3`)
  - **Verify (PS 5.1):** `powershell -NoLogo -ExecutionPolicy Bypass -File scripts/verify-installers.ps1; if ($LASTEXITCODE -ne 0) { exit 1 }; tsc -p tsconfig.e2e.json --noEmit`
- [x] **`R5-T02`** **Wave 5A `tools/test-lab` `#1` God-File Split + `100%` `35/35`+`H2` Self-Tests & `tools/bench` Portable Budgets + Criterion Hot-Path Suite** *(Tier: `Neon high`)*
  - **Scope:** `tools/test-lab/{Cargo.toml,src/{lib,main,state,range,streaming,h2,routes/*}.rs,tests/self_test.rs}`, `tools/bench/{Cargo.toml,tests/mvp_budgets.rs,benches/{observability_redaction,engine_hot_paths,ipc_and_io}.rs}`.
  - **Defects (`4`):** `C5-021`, `C5-022`, `C5-023`, `C5-024`
  - **Blueprints & Gates:** `BP05 §2.4.3, §2.4.4, §2.4.6, §2.5.3` (`W5-G05`..`W5-G07`, `BP05 §5.3`)
  - **Verify (PS 5.1):** `cargo nextest run -p vortex-test-lab --locked; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo test -p vortex-bench --test mvp_budgets --release --locked; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo bench -p vortex-bench --no-run --locked`
- [x] **`R5-T03`** **Wave 5A Full 14-Crate CI Parity, `justfile`, `ci.yml`/`bench.yml`/`security.yml`, `dependabot.yml` & GitHub Governance** *(Tier: `Neon high`)*
  - **Scope:** `justfile`, `.github/workflows/{ci,bench,security}.yml`, `.github/dependabot.yml`, `.github/{CODEOWNERS,PULL_REQUEST_TEMPLATE.md,ISSUE_TEMPLATE/{bug_report,feature_request,config}.yml}`.
  - **Defects (`4`):** `C5-007`, `C5-013`, `C5-014`, `C5-015`
  - **Blueprints & Gates:** `BP05 §2.4.5, §2.4.6` (`W5-G08`..`W5-G10`, `BP05 §5.3`)
  - **Verify (PS 5.1):** `cargo run -p vortex-arch-check --locked; if ($LASTEXITCODE -ne 0) { exit 1 }; just --summary`
- [x] **`R5-T04`** **Wave 5B `L0`–`L1` Modularization & `P3` Pruning (`vortex-error`, `vortex-observability` `flate2` Gate & `vortex-domain` `< 320 B` `Download` Boxing)** *(Tier: `Neon high`)*
  - **Scope:** `crates/vortex-error/**`, `crates/vortex-observability/**`, `crates/vortex-domain/**`.
  - **Defects (`12`):** `C1-010`, `C1-021`, `C1-031`, `C1-033`, `C1-040`, `C1-043`, `C1-044`, `C1-052`, `C1-053`, `C1-059`, `C1-061`, `C1-070`
  - **Blueprints & Gates:** `BP05 §2.5.3, §2.5.4` (`BP05 §5.3` `INV-MOD01`..`INV-MOD04`)
  - **Verify (PS 5.1):** `cargo nextest run -p vortex-error -p vortex-observability -p vortex-domain --all-features --locked; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo test -p vortex-observability --no-default-features --locked; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo clippy -p vortex-error -p vortex-observability -p vortex-domain --all-targets --all-features --locked -- -D warnings`
- [x] **`R5-T05`** **Wave 5B `L2` `vortex-application` `#2` God-File `use_cases.rs`, ISP `ports.rs`, Boxed `AppEvent <= 96 B` & `P3` Pruning** *(Tier: `Neon high`)*
  - **Scope:** `crates/vortex-application/{Cargo.toml,src/{lib,ports/*,dto/*,use_cases/*,link_refresh/*,queue_use_cases,clipboard_monitor,config,media_port}.rs}`.
  - **Defects (`5`):** `C1-075`, `C1-078`, `C1-084`, `C1-086`, `C1-093`
  - **Blueprints & Gates:** `BP05 §2.5.3, §2.5.4` (`BP05 §5.3` `INV-MOD01`..`INV-MOD04`)
  - **Verify (PS 5.1):** `cargo nextest run -p vortex-application --all-features --locked; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo clippy -p vortex-application --all-targets --all-features --locked -- -D warnings`
- [x] **`R5-T06`** **Wave 5B `L3` Engine/IO/Storage Modularization (`vortex-engine` `supervisor`/`scheduler`/`worker/*`) & `P3` Pruning (`vortex-io`, `vortex-storage`)** *(Tier: `Neon high`)*
  - **Scope:** `crates/vortex-engine/**`, `crates/vortex-io/**`, `crates/vortex-storage/**`.
  - **Defects (`7`):** `C2-012`, `C2-013`, `C2-027`, `C2-028`, `C2-039`, `C2-052`, `C2-060`
  - **Blueprints & Gates:** `BP05 §2.5.3, §2.5.4` (`BP05 §5.3` `INV-MOD01`, `INV-MOD04`)
  - **Verify (PS 5.1):** `cargo nextest run -p vortex-engine -p vortex-io -p vortex-storage --all-features --locked; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo clippy -p vortex-engine -p vortex-io -p vortex-storage --all-targets --all-features --locked -- -D warnings`
- [x] **`R5-T07`** **Wave 5B `L3` Transport Modularization & `P3` Pruning (`vortex-net` `client`/`connector` & `vortex-proto-ftp` `client`/`protocol`)** *(Tier: `Neon high`)*
  - **Scope:** `crates/vortex-net/**`, `crates/vortex-proto-ftp/**`.
  - **Defects (`4`):** `C3-016`, `C3-017`, `C3-026`, `C3-027`
  - **Blueprints & Gates:** `BP05 §2.5.3, §2.5.4` (`BP05 §5.3` `INV-MOD01`, `INV-MOD04`)
  - **Verify (PS 5.1):** `cargo nextest run -p vortex-net -p vortex-proto-ftp --all-features --locked; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo clippy -p vortex-net -p vortex-proto-ftp --all-targets --all-features --locked -- -D warnings`
- [x] **`R5-T08`** **Wave 5B `L3` `vortex-media` Modularization (`#4` God-File `toolchain.rs`, `8` `WARN-SIZE` Streaming Modules) & `P3` Pruning** *(Tier: `Neon high`)*
  - **Scope:** `crates/vortex-media/{Cargo.toml,src/{lib,toolchain/*,ytdlp/*,catalog/*,stream_catalog/*,port_adapter/*,hls/*,segment_fetcher/*,orchestrator/*,muxer/*,media_paths,cookies,dash,dash_xml,models}.rs,tests/media_port_adapter.rs}`.
  - **Defects (`5`):** `C3-031`, `C3-041`, `C3-042`, `C3-054`, `C3-055`
  - **Blueprints & Gates:** `BP05 §2.5.3, §2.5.4` (`BP05 §5.3` `INV-MOD01`, `INV-MOD04`)
  - **Verify (PS 5.1):** `cargo nextest run -p vortex-media --all-features --locked; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo clippy -p vortex-media --all-targets --all-features --locked -- -D warnings`
- [x] **`R5-T09`** **Wave 5B `L3` `vortex-ipc`/`apps/bridge` & `vortex-platform` (`#6` God-File `windows_os.rs` → `win32/*`, `< 760 KB` Bridge) Modularization & `P3` Pruning** *(Tier: `Neon high`)*
  - **Scope:** `crates/vortex-ipc/**`, `apps/bridge/**`, `crates/vortex-platform/**`.
  - **Defects (`4`):** `C3-066`, `C3-067`, `C3-080`, `C3-081`
  - **Blueprints & Gates:** `BP05 §2.5.3, §2.5.4` (`BP05 §5.3` `INV-MOD01`, `INV-MOD04`)
  - **Verify (PS 5.1):** `cargo check -p vortex-bridge --locked; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo nextest run -p vortex-ipc -p vortex-bridge -p vortex-platform --all-features --locked; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo clippy -p vortex-ipc -p vortex-bridge -p vortex-platform --all-targets --all-features --locked -- -D warnings`
- [x] **`R5-T10`** **Wave 5B `L4` Desktop Modularization (`src-tauri`, `#3` God-File `styles.css`, `App.tsx`, `SmartConfirmModal`, `i18n` & FSD Barrels) & `P3` Pruning** *(Tier: `Neon high`)*
  - **Scope:** `apps/desktop/src-tauri/{Cargo.toml,src/{commands/*,bootstrap/*,main/*}.rs}`, `apps/desktop/ui/{package.json,index.html,src/{styles/*,App*,bindings/*,features/*,shared/*}}`, `packages/{design-tokens,protocol}/{package.json,src/index.ts}`.
  - **Defects (`7`):** `C4-014`, `C4-015`, `C4-017`, `C4-026`, `C4-027`, `C4-036`, `C4-037`
  - **Blueprints & Gates:** `BP05 §2.5.3, §2.5.4` (`BP05 §5.3` `INV-MOD01`, `INV-MOD03`, `INV-MOD04`)
  - **Verify (PS 5.1):** `cargo nextest run -p vortex-desktop --all-features --locked; if ($LASTEXITCODE -ne 0) { exit 1 }; pnpm --dir apps/desktop/ui test; if ($LASTEXITCODE -ne 0) { exit 1 }; pnpm --filter @vortex/design-tokens test; if ($LASTEXITCODE -ne 0) { exit 1 }; pnpm --filter @vortex/protocol test; if ($LASTEXITCODE -ne 0) { exit 1 }; pnpm build:ui`
- [x] **`R5-T11`** **Wave 5B `L4` `extension/` Modularization, Type-Guard Cleanup, `P3` Pruning & Final `0`-Entry `arch-check` `<= 650` Prod LOC Gate Activation** *(Tier: `Neon high`)*
  - **Scope:** `extension/{package.json,wxt.config.ts,src/**,tests/test-barrel.ts}`, `tools/arch-check/src/size_gate.rs` (`GOD_FILE_ALLOWLIST = &[]`).
  - **Defects (`4`):** `C4-048`, `C4-049`, `C4-056`, `C4-057`
  - **Blueprints & Gates:** `BP05 §2.5.3, §2.5.4` (`BP05 §5.3` `INV-MOD01`, `INV-MOD04`)
  - **Verify (PS 5.1):** `pnpm --dir extension typecheck; if ($LASTEXITCODE -ne 0) { exit 1 }; pnpm --dir extension test; if ($LASTEXITCODE -ne 0) { exit 1 }; pnpm build:ext; if ($LASTEXITCODE -ne 0) { exit 1 }; pnpm build:ext:firefox; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo run -p vortex-arch-check --locked`
- [x] **`R5-T12`** **Wave 5C Root Governance Docs (`README`, `CHANGELOG`, `CODE_OF_CONDUCT`, `SECURITY`, `CONTRIBUTING`) & Core Architecture/Control Docs Truth Sync** *(Tier: `Neon high`)*
  - **Scope:** `README.md`, `CHANGELOG.md`, `CODE_OF_CONDUCT.md` *(use GitHub Private Reporting or ask user for contact email — never invent one)*, `SECURITY.md`, `CONTRIBUTING.md`, `docs/Vortex-Architecture-Design.md`, `docs/Engineering-Standards.md`, `docs/Tasks.md`, `docs/HANDOFF.md`.
  - **Defects (`8`):** `C5-027`, `C5-028`, `C5-029`, `C5-030`, `C5-031`, `C5-032`, `C5-033`, `C5-034`
  - **Blueprints & Gates:** `BP05 §2.6.3` (`D5-G01`..`D5-G06`, `BP05 §5.3`)
  - **Verify (PS 5.1):** `git grep -nE "\bCopyDiag\b|RestartFromScratch|log_frontend_event|tracing-appender" README.md CONTRIBUTING.md docs/Vortex-Architecture-Design.md docs/Engineering-Standards.md docs/HANDOFF.md; if ($LASTEXITCODE -eq 0) { exit 1 } else { $global:LASTEXITCODE = 0 }`
- [x] **`R5-T13`** **Wave 5C Protocol, Threat Model, Security, Resilience, Performance & UI Specifications Truth Sync** *(Tier: `Neon high`)*
  - **Scope:** `docs/Protocol-Spec.md`, `docs/Threat-Model.md`, `docs/Cybersecurity-Layers-And-Misuse-Prevention-Spec.md`, `docs/Smart-Capture-And-Anti-Abuse-Spec.md`, `docs/Host-Resilience-And-Contract-Integrity-Spec.md`, `docs/Ultra-High-Throughput-Engine-Spec.md`, `docs/Steady-Line-Rate-And-Zero-Stall-Spec.md`, `docs/Design-System.md`, `docs/Creative-UI-And-Brand-Overhaul-Spec.md`.
  - **Defects (`6`):** `C5-035`, `C5-036`, `C5-037`, `C5-038`, `C5-039`, `C5-040`
  - **Blueprints & Gates:** `BP05 §2.6.3` (`D5-G07`..`D5-G11`, `BP05 §5.3`)
  - **Verify (PS 5.1):** `git grep -nE "UnsupportedCapability|cmd_confirm_staged_download|VortexConnector::call|ProgressPanel\.tsx" docs/Protocol-Spec.md docs/Threat-Model.md docs/Cybersecurity-Layers-And-Misuse-Prevention-Spec.md docs/Smart-Capture-And-Anti-Abuse-Spec.md docs/Host-Resilience-And-Contract-Integrity-Spec.md; if ($LASTEXITCODE -eq 0) { exit 1 } else { $global:LASTEXITCODE = 0 }`
- [x] **`R5-T14`** **Wave 5C `docs/adr/README.md` + `ADR-0001..0022` Truth Sync & Automated `scripts/check-docs-truth.ps1` Final CI Gate** *(Tier: `Neon high`)*
  - **Scope:** `docs/adr/README.md`, `docs/adr/0001-*.md` through `docs/adr/0022-*.md` *(canonical `crates/vortex-platform/src/lifecycle.rs:267-280` for `C5-045`/`ADR-017`)*, new `scripts/check-docs-truth.ps1`, wire into `justfile` & `.github/workflows/ci.yml`.
  - **Defects (`8`):** `C5-041`, `C5-042`, `C5-043`, `C5-044`, `C5-045`, `C5-046`, `C5-047`, `C5-048`
  - **Blueprints & Gates:** `BP05 §2.6.3, §2.6.4` (`D5-G12`..`D5-G18`, `BP05 §5.3`)
  - **Verify (PS 5.1):** `powershell -NoLogo -ExecutionPolicy Bypass -File scripts/check-docs-truth.ps1`
- [x] **Wave 5 Final Master Exit Gate (`84 / 84` Wave 5 Defects | `339 / 339` Remediation Complete — Unblocks Stage `PR-1` / `P2-T16`):**
  ```powershell
  cargo fmt --all -- --check; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm format:check; if ($LASTEXITCODE -ne 0) { exit 1 }
  cargo check -p vortex-bridge --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
  cargo check -p vortex-ipc --no-default-features --features client --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
  cargo clippy --workspace --all-targets --all-features --locked -- -D warnings; if ($LASTEXITCODE -ne 0) { exit 1 }
  cargo run -p vortex-arch-check --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
  cargo test -p vortex-desktop export_specta_typescript_bindings_to_ui --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
  cargo nextest run --workspace --all-features --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
  cargo bench -p vortex-bench --no-run --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
  cargo deny check advisories licenses bans sources; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm lint; if ($LASTEXITCODE -ne 0) { exit 1 }
  node scripts/check-css-logical.mjs; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm typecheck; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm test; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm build:ui; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm build:ext; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm build:ext:firefox; if ($LASTEXITCODE -ne 0) { exit 1 }
  powershell -NoLogo -ExecutionPolicy Bypass -File tools/ffmpeg-min-build/verify-gpl-compliance.ps1; if ($LASTEXITCODE -ne 0) { exit 1 }
  powershell -NoLogo -ExecutionPolicy Bypass -File scripts/verify-installers.ps1; if ($LASTEXITCODE -ne 0) { exit 1 }
  powershell -NoLogo -ExecutionPolicy Bypass -File scripts/check-docs-truth.ps1; if ($LASTEXITCODE -ne 0) { exit 1 }
  ```

---

# 🌟 Phase 2 — الإصدار العام الكامل (v1.0 — YouTube 4K + Full IDM Superiority)

> **الهدف:** التفوّق الساحق على IDM في كل الميزات اليومية — وعلى رأسها تحميل فيديوهات وقوائم تشغيل **YouTube** بجودات `4K/8K 60fps` والترجمات والصوت النقي — مع الجدولة، وتحديث الروابط المنتهية، ودعم Firefox، والتحصين الأمني الكامل وتوقيع الكود.

## 2.1 استكمال ذكاء المحرك (Engine Intelligence — ما تبقّى بعد ترقية Phase 1.7)
- [~] **`P2-T01`** *(↪ نُقلت وتُنفَّذ مبكراً في **`Phase 1.7` (`P1.7-T01` + `P1.7-T07`)**)* — **End-Game Mode (Hedged Requests)**.
- [~] **`P2-T02`** *(↪ نُقلت وتُنفَّذ مبكراً في **`Phase 1.7` (`P1.7-T01` + `P1.7-T06` + `P1.7-T07`)**)* — **التحكم التكيّفي في التوازي (`BBR / Gradient2 + AIMD` عبر `WSAIoctl`) + `SmartHostProfileCache`**.
- [x] **`P2-T03`** تنفيذ **محدد السرعة الهرمي (`HierarchicalRateLimiter`)**: شجرة Token Bucket (`Global → Queue → Download` بسعة اندفاع `max(limit_bps / 4, 64 KiB)` ومسار سريع بلا أقفال `AtomicU64 == 0` عند عدم التقييد) تطبق ضغطاً عكسياً قبل القراءة من الـ Socket (`read_chunk_paced` + `refund`/`reconcile`) مع تحديث فوري عبر `ConfigPort::subscribe()` وتنسيق كامل مع `BBRv3` (`user_throttled`) وحجر العقد البطيئة (`crates/vortex-engine/src/rate_limiter.rs`).
- [x] **`P2-T04`** تنفيذ **محرك التحقق فائق السرعة (`IntegrityVerifier`)**: دعم **BLAKE3** (SIMD AVX2/AVX-512 + `rayon` عبر `update_rayon` ومخازن قراءة `4 MiB` آمنة 100% بلا `unsafe`/`mmap` لتفادي أقفال مقابض Windows)، **SHA-256** (SHA-NI hardware)، **SHA-1**، **MD5** (`crates/vortex-io/src/integrity.rs`)، الالتقاط التلقائي لهيدرز `Repr-Digest` (RFC 9530) / `Digest` / `Content-MD5` المحمي ضد نطاقات `206` الجزئية (`crates/vortex-net/src/digest.rs`)، محلل `Checksum::parse_user_input` و`parse_checksum_manifest` لملفات `.sha256`/`SHA256SUMS`/`.b3sum`، التحقق الذري **قبل** `sink.finalize()` (`VTX-INTG-001` بلا تسمية ملف تالف)، و`cmd_verify_download_checksum` + حقل لصق وتحقق Hash ثنائي اللغة في الواجهة.

## 2.2 البروتوكولات ومحرك YouTube والفيديو المتكامل (`ADR-020`)
- [~] **`P2-T05`** *(↪ نُقلت وتُنفَّذ مبكراً في **`Phase 1.7` (`P1.7-T04`)**)* — **دعم `HTTP/2` عالي الـ BDP عبر `hyper` (`16/64 MiB` نوافذ + `RST_STREAM` + Multi-Connection H2)**.
- [x] **`P2-T06`** بناء **`crates/vortex-proto-ftp`** (`#![forbid(unsafe_code)]`، معزول 100% عن `vortex-net`) لدعم **FTP / FTPS** (وضع Passive عبر `EPSV` ثم `PASV` + دعم `SIZE`/`MDTM`/`REST`/`RETR` + Explicit `AUTH TLS`/`PBSZ 0`/`PROT P` وImplicit FTPS مباشرةً فوق `tokio` و`tokio-rustls 0.26` و`rustls-platform-verifier` بصفر اعتماديات خارجية مكررة)، مع نقل مصنف `TH-26` النقي (`is_forbidden_ssrf_ip`) إلى `vortex-domain` وحظر هجمات `PASV` FTP-Bounce قبل فتح مقبس البيانات (`VTX-SEC-001`)، وموجّه البروتوكولات `ProtocolRouterByteSource` في `vortex-application` مربوطاً في `bootstrap.rs` وواجهة `SmartConfirmModal`.
- [x] **`P2-T07`** بناء **مدير أدوات الوسائط عند الطلب (`MediaToolchainManager`)** ووصفة **`tools/ffmpeg-min-build/`** — Completed (`crates/vortex-media`: `#![forbid(unsafe_code)]`, Level 3, zero new external crates via `ring 0.17` reuse; detached `Ed25519` manifest verification pre-network, monotonic `manifest_epoch` anti-downgrade `state.json`, SPDX license allowlist rejecting `nonfree`, safe-Rust `TH-29` reparse/junction guard, optional `PlatformIntegration::enforce_owner_only_dir_acl`, single-flight bounded streaming `SHA-256` with atomic staging commit & `.verified.json` receipt, pre-exec `verify_installed`, reproducible GPLv3-only `tools/ffmpeg-min-build/` recipe + `verify-gpl-compliance.ps1`; `+8` offline tests).
  - بناء نسخة **FFmpeg مصغّرة (~12–15 MB) متوافقة 100% مع `GPL-3.0-or-later`** (`--enable-gpl --enable-version3` فقط، مع **حظر قاطع لـ `--enable-nonfree`** مثل `libfdk-aac`) تقتصر على الـ Muxers/Demuxers ومشفرات الصوت الحرة (`libmp3lame`, `aac`, `libopus`)، ونشر وصفة بنائها التزاماً ببنود GPLv3.
  - تنزيل `yt-dlp` و`ffmpeg-min` **عند الطلب فقط (On-Demand)** عند أول تحميل فيديو (أو بخطوة اختيارية في Onboarding) إلى `%LOCALAPPDATA%\Vortex\toolchains\` بتحقق أمني مزدوج (**توقيع Ed25519 للمانيفست + بصمة SHA-256 للملفات**) — ليبقى المُثبّت الأساسي دائماً **< 15 MB**!
- [x] **`P2-T08`** بناء **`crates/vortex-media`** لدعم **YouTube ومنصات الفيديو العامة + HLS (`.m3u8`) + DASH (`.mpd`)** — **مكتمل بالكامل (`P2-T08a` + `P2-T08b` ✅)**:
  - **`P2-T08a` (YouTube & General-Site 3-Stage Hybrid — Shift #8):** `crates/vortex-media/src/{models,catalog,cookies,ytdlp,muxer,track_transfer,orchestrator}.rs` (`#![forbid(unsafe_code)]`, `0` new external crates): per-request `max_chunk_lease_bytes` (`9 MiB` YouTube anti-throttle cap threaded through `ResourceRequest`, `Resource`, `HttpByteSource::probe_and_stream`, `BufferedProbeStream`, and `vortex-engine/src/worker/range_loop.rs` leaving `None` unchanged), shell-free `CREATE_NO_WINDOW` `yt-dlp` metadata & `--flat-playlist` resolver with pre-exec `verify_installed`, `TH-19` argument-injection guards (`VTX-SEC-001`), RAII zero-wipe `EphemeralCookieFile` (`TH-28`/`TH-31`), bounded stdout (`8/16 MiB`), `ADR-011` DRM guard (`VTX-SEC-002`), upfront `2x + 256 MiB` `VolumeSpaceLedger` check (`VTX-DISK-001`), parallel `9 MiB`-capped track transfers, atomic `FFmpeg -c copy` / `-movflags +faststart` / `libmp3lame -q:a 0` muxing (`FFMETADATA1` chapters + `en`/`ar` subtitles), `TestLab` `/max-range-policed/{max_range_bytes}/{size}`, and `+6` Rust tests.
  - **`P2-T08b` (Native HLS `.m3u8` & DASH `.mpd` + `AES-128` — Shift #9):** `crates/vortex-media/src/{hls,hls_crypto,dash,dash_xml,dash_segments,stream_catalog,segment_fetcher,streaming}.rs` (all `<= 650` LOC, `#![forbid(unsafe_code)]`, minimal RustCrypto `aes 0.9` + `cbc 0.2` with `zeroize` & locked `quick-xml 0.42`): Master/Media HLS parser (`#EXT-X-STREAM-INF`, `#EXT-X-MEDIA`, `#EXT-X-MAP`, `#EXT-X-BYTERANGE`, `#EXT-X-MEDIA-SEQUENCE`, `#EXT-X-ENDLIST`) + static DASH `.mpd` parser (`BaseURL`, `SegmentList`, `SegmentTemplate` with `$RepresentationID$`/`$Number$`/`$Time$`/`$Bandwidth$` & `SegmentTimeline`), strict `<= 4 MiB` / `<= 20,000` segment & live-stream rejection guards (`VTX-SEC-001`), `FilenameSanitizer::validate_http_url` + `TH-26` SSRF enforcement, immediate `VTX-SEC-002` DRM rejection (`SAMPLE-AES*`, FairPlay, Widevine, PlayReady, `cenc`/`cbcs`/`default_KID`), single-flight `AesKeyCache` (`Zeroizing<[u8; 16]>`, exact 16-byte check, zero key persistence), bounded sliding-window parallel segment assembler (`1..=8` workers) + `FFmpeg -c copy` atomic mux integration on `MediaDownloadOrchestrator`, and `+5` E2E tests (`hls_dash_pipeline.rs`).

## 2.3 إضافة المتصفح v1.0 (يوتيوب + الكبسولة العائمة + Firefox — مكتملة 100% ✅)
- [x] **`P2-T09`** تنفيذ **مكتشف الوسائط وصفحات YouTube/SPA** + ربط IPC الكامل `media.*` + دعم اللغة الثنائية (`en` LTR افتراضياً / `ar` RTL) — **مكتمل (Shift #10 ✅):**
  - Backward-compatible `proto/vortex_ipc.proto` (`ADR-010`, Golden Wire 100% green): added `MediaInspectRequest`/`MediaInspectResp`/`MediaDownloadAck`/`MediaSubtitleOption`, optional `height`/`fps`/`media_kind`/`size_bytes`/`tab_id`/`referrer`/`title`, and optional `language` sync on `HelloAck` & `SettingsChanged`; mirrored 1:1 in `packages/protocol` and `crates/vortex-ipc/src/{json_bridge,json_bridge_media,validation,media_rpc,server}.rs`.
  - Level 2 `MediaEnginePort` (`crates/vortex-application/src/{media_port,media_use_cases}.rs`) adapted in Level 3 `crates/vortex-media/src/{port_adapter,port_mapping}.rs` (`VortexMediaEngineAdapter`, `#![forbid(unsafe_code)]`) and wired in `apps/desktop/src-tauri/src/bootstrap.rs` (5-level DAG verified by `vortex-arch-check`), supporting HLS/DASH/YouTube/Playlist/Direct inspection & profile dispatch with `SecretString` normal+CHIPS cookies and bounded secret-free inspection cache.
  - MV3 Extension passive non-blocking `chrome.webRequest.onHeadersReceived` HLS (`.m3u8`) / DASH (`.mpd`) / large `video/*`+`audio/*` sniffer (filtering `.ts`/`.m4s`/`video/mp2t`/`googlevideo.com` chunk noise) + YouTube watch/shorts/`youtu.be`/playlist SPA detector (`extension/src/lib/{media-detector,tab-media-catalog,background-router}.ts`, `content.ts`, `background.ts`), bounded per-tab LRU in `chrome.storage.session` with zero cookie persistence (`TH-08`/`TH-28`), strict `TH-33` sender/origin validation, action badge count + Popup quality/subtitle inspector, and zero-bloat bilingual `en` (default LTR) + `ar` (RTL) UI (`extension/src/lib/i18n.ts`) synced with Core `hello.ack`/`settings.changed`.
- [x] **`P2-T10`** بناء **كبسولة "⬇ تحميل بـ Vortex" العائمة والأنيقة** داخل Content Script معزول بـ **Closed Shadow DOM** — **مكتمل (Shift #11 ✅):**
  - Implemented strict Closed Shadow DOM floating video pill under `extension/src/lib/video-pill/{pill-styles,pill-icons,pill-format,pill-ui,pill-geometry,pill-controller,index}.ts` wired into `extension/src/entrypoints/content.ts`: neutral fixed host (`z-index: 2147483646; pointer-events: none`) with `host.attachShadow({ mode: "closed" })` never exposed on DOM/window (`TH-13`), OKLCH calm glassmorphism tokens, `tabular-nums`, `prefers-reduced-motion`, **100% CSS Logical Properties** (zero physical `left`/`right`), inline `createElementNS` Kinetic Vortex SVG mark + icons (zero `innerHTML` / zero external URLs for YouTube Trusted Types CSP & Brave Shields compatibility).
  - Zero-jank `<video>` targeting (`>= 240x135`, `MutationObserver` + `IntersectionObserver` + `ResizeObserver` + `requestAnimationFrame`-coalesced positioning only while visible, zero `setInterval`), `2,500 ms` idle auto-hide (stays open on pill hover or expanded popover), immediate fullscreen/PiP hide, clean SPA URL-change reset, and lazy mounting (never mounts on `< 240x135` thumbnails or `excludedHosts`).
  - Enforced `event.isTrusted` on every interactive action (`click`, `pointerdown`, `change`, `keydown`), wired tab-scoped `vortex.pill{GetState,Inspect,Download,ExcludeSite}` routes in `extension/src/lib/{background-router,media-target-selector}.ts` (`TH-33`/`TH-19` validated, on-demand normal+CHIPS cookies kept strictly in SW, live `vortex.settingsChanged` tab broadcast from `background.ts`), ranked quality + `en`/`ar` subtitle picker with inline `VTX-SEC-002` DRM error & `"Added to Vortex ✓"` confirmation, bilingual `en` (default LTR) / `ar` (RTL) sync (`i18n.ts`), production bundle **`170.34 kB`** (`< 200 KB`), and `+7` Vitest tests (`extension/tests/video_pill.test.ts`).
- [x] **`P2-T11`** تنفيذ **التقاط كل الروابط في الصفحة (Batch Grabber)** باستخدام **Aho-Corasick** + **وضع تحديث الرابط (`linkRefresh.begin` / `linkRefresh.candidate`)** — **مكتمل (Shift #12 ✅):**
  - Implemented zero-dependency typed-array (`Int32Array` + `Uint8Array`) Aho-Corasick DFA with failure & compressed dictionary-suffix links (`extension/src/lib/aho-corasick.ts`) and single-pass page/selection link scanner (`extension/src/lib/batch-grabber.ts`, `scanLinksInScope`), matching `http://`/`https://` prefixes + `CaptureRules.extensions` in `O(n + matches)` with zero hot-loop allocations across `<a href>`, `<area href>`, `<video src>`, `<audio src>`, `<source src>`, and plain-text `Selection` URLs, with relative URL resolution, order-preserving deduplication, strict `TH-03` `http:`/`https:` allowlist (blocking `file:`, `javascript:`, `data:`, `blob:`, `mailto:`, UNC paths), `ReversedLabelRadixTrie` host exclusion, and `MAX_BATCH_LINKS = 500` cap (`TH-14`).
  - Wired 3 idempotent MV3 context menus (`vortex-download-link`, `vortex-grab-all-links`, `vortex-grab-selected-links` in `extension/src/lib/context-menus.ts`) with live `"en"` <-> `"ar"` title sync (`CONTEXT_MENU_LABELS` in `i18n.ts`), origin-safe `download.batch` builder/dispatcher (`extension/src/lib/batch-dispatch.ts`, `autoStart: false`, per-target-URL normal+CHIPS cookie isolation `TH-04`/`TH-28`, strictly `< 900 KiB` Native Messaging envelope ceiling), `vortex.scanLinks` handler in `content.ts`, and `event.isTrusted`-guarded `[Grab Page Links]` action in Popup.
  - Implemented session-persisted Link-Refresh mode (`extension/src/lib/{link-refresh-state,link-refresh-banner}.ts`, `live-handoff.ts`, `background-router.ts`, `background.ts`, `popup/`): handles Core `linkRefresh.begin` push (`10-minute` TTL, max `16` entries, zero cookies persisted `TH-08`/`TH-28`, `TH-03` http/https referrer tab open/focus, `"↻"` badge, calm bilingual `en` LTR / `ar` RTL Popup banner with `isTrusted`-guarded Cancel), intercepts re-clicked downloads inside `onDeterminingFilename` (`SafeSuggestGuard` `2.0s` hold, zero `downloads.pause()`, hard size-mismatch rejection + origin/MIME/ext or sanitized basename/stem matching), emits `linkRefresh.candidate` with on-demand normal+CHIPS cookies, and handles correlated `download.handoffAck` (`accepted: true` cancels/erases & clears state; `fallbackToBrowser: true`/error/timeout calls `suggest()`), production bundle **`183.62 kB`** (`< 200 KB`), and `+7` Vitest tests (`extension/tests/batch_and_link_refresh.test.ts`).
- [x] **`P2-T12`** دعم **Firefox MV3** مع مسار التقاط مخصص يستخدم `browser.webRequest.onHeadersReceived` الحاجب (`blocking` المدعوم رسمياً في Firefox MV3) للحفاظ على الاتصال الأصلي والتوكنات أحادية الاستخدام تماماً مثل Chromium — **مكتمل (Shift #13 ✅):**
  - Configured dual-target WXT MV3 builds in `extension/wxt.config.ts` (`pnpm build:ext` -> `.output/chrome-mv3` **`194.27 KiB`**, `pnpm build:ext:firefox` -> `.output/firefox-mv3` **`196.15 KiB`**, both strictly `< 200 KiB` with `+0` npm deps): Firefox-only `browser_specific_settings.gecko` (`id: "vortex@vortex-dm.org"`, `strict_min_version: "128.0"`), Firefox-only `"webRequestBlocking"` permission & MV3 Event Page (`background.scripts`), and Chromium-only `manifest.key`, plus `dev-ext-firefox`/`build-ext-all` recipes in `justfile`.
  - Implemented `extension/src/lib/firefox-capture.ts` (`460` LOC post-Wave-5B, compile-time tree-shaken out of `chrome-mv3` via `import.meta.env.BROWSER === "firefox"`): blocking `browser.webRequest.onHeadersReceived` (`main_frame`/`sub_frame`, `["blocking", "responseHeaders"]`) filtering `200 OK` `GET` responses (synchronously returning `{}` for `3xx`/`206`/`4xx`/`5xx`, `POST`, `Alt` bypass, `< 1 MiB`, `excludedHosts`, Incognito, `.m3u8`/`.mpd` manifests, and rendered HTML pages), checking `LinkRefreshRegistry` (`linkRefresh.candidate`) before `CaptureDecisionEngine` (`download.handoff`), and holding the open TCP/HTTP socket via a `2.0s`-bounded `try/finally` Promise (`{ cancel: true }` on accept; `{}` on `fallbackToBrowser`/error/timeout with zero token burn).
  - Hardened cross-browser compatibility: Firefox-safe defensive `partitionKey` `try/catch` + optional `storeId` in `extension/src/lib/cookies.ts`, `moz-extension://<uuid>/` + `sender.id === runtimeId` (`TH-33`) validation in `extension/src/lib/sender-guard.ts` & `extension/src/lib/background-router/`, runtime `clientKind` detection (`"extension-firefox"` vs `"extension-brave"`/`"extension-chrome"`/`"extension-edge"`) & `port.error` disconnect handling in `extension/src/lib/live-handoff/`, dedicated Firefox Native Messaging manifest (`com.vortex.bridge.firefox.json` with `"allowed_extensions": ["vortex@vortex-dm.org"]` and NO `"allowed_origins"`) wired in `crates/vortex-platform/src/win32/{manifest,registry}.rs`, `installer/windows/{com.vortex.bridge.firefox.json,native-hosts.wxs,nsis-hooks.nsh}`, `apps/desktop/src-tauri/tauri.conf.json`, and `scripts/verify-installers.ps1`, plus `+7` Vitest tests (`extension/tests/firefox_mv3.test.ts`) and `+1` Rust schema unit test.

## 2.4 ميزات المحترفين وتجربة المستخدم الكاملة
- [x] **`P2-T13`** تنفيذ **نظام الطوابير والجدولة المتعددة (`MultiQueueScheduler`)** — **مكتمل (Shift #14 ✅):**
  - **Pure Domain (`crates/vortex-domain/src/queue.rs`, `#![forbid(unsafe_code)]`):** `Weekday` + `QueueSchedule` (same-day and overnight midnight-spanning windows such as `22:00 -> 06:00` evaluated deterministically via `Clock` across day boundaries and `Sun -> Mon` wrap), `Queue` (`max_parallel: 1..=32`, `speed_limit_bps`, `enabled`, `Queue::ensure_deletable` protecting `"main"`), safe `PostCompleteAction` enum (`None`, `ExitVortex`, `SleepSystem`, `ShutdownSystem` — zero shell command strings eliminating `TH-19`), and `QueuePriorityHeap` (`BinaryHeap<(Priority, Reverse<u64>, DownloadId)>`, `SADD §9`).
  - **SQLite `v1 -> v2` Migration, Config & Windows OS Hooks (`vortex-storage`, `vortex-application`, `vortex-platform`):** versioned `MIGRATION_V2_SQL` (`queues.speed_limit_bps`, `queues.enabled`, `idx_downloads_queue_priority`) with automatic pre-migration online backup & full queue CRUD (`SqliteQueueRepository::delete` protecting `"main"` and atomically reassigning downloads to `"main"`), `AppConfig::pause_on_metered_network` (default `false`), and `crates/vortex-platform/src/power_network.rs` (`INetworkCostManager::GetCost` STA/MTA-safe metered detection, `SetSuspendState(false, false, false)`, and `SE_SHUTDOWN_NAME`-checked `InitiateSystemShutdownExW` returning typed `VortexError` without panics).
  - **Live Engine Scheduler, `30s` Cancellable Post-Action & Tauri Specta Commands (`vortex-engine`, `vortex-application`, `apps/desktop/src-tauri`):** `MultiQueueScheduler` (`crates/vortex-engine/src/scheduler.rs`) + `supervisor_scheduler.rs` enforcing per-queue `max_parallel` alongside global `max_concurrent_downloads`, `(Priority DESC, FIFO)` promotion, `HierarchicalRateLimiter` per-queue speed sync, `0`-retry auto-pause/auto-resume on window close & metered networks, mandatory `Arc<dyn Clock>` `30s` countdown broadcasting `AppEvent::PostActionCountdown` / `PostActionCancelled` / `MeteredNetworkChanged` (forwarded to `vortex://post-action-countdown` / `vortex://post-action-cancelled` / `vortex://metered-network-changed`), `ApplicationService` queue use cases (`crates/vortex-application/src/queue_use_cases.rs`), and 8 typed Specta commands (`cmd_list_queues`, `cmd_upsert_queue`, `cmd_delete_queue`, `cmd_assign_download_queue`, `cmd_set_download_priority`, `cmd_start_queue`, `cmd_stop_queue`, `cmd_cancel_post_action`) with regenerated `apps/desktop/ui/src/bindings/generated.ts` + `client.ts` (`+13` Rust unit/`proptest`/`FakeClock` integration tests; `200/200` Rust & `50/50` TS/Vitest passing).
- [x] **`P2-T14`** تنفيذ **تدفق تحديث الرابط المنتهي (Link Refresh)** مع **فحص تطابق أول 64 KiB** قبل الاستكمال — **مكتمل (Shift #15 ✅):**
  - **Pure Domain Transition & `64 KiB` Prefix Window (`crates/vortex-domain/src/download.rs`, `#![forbid(unsafe_code)]`):** Added `LINK_REFRESH_PREFIX_BYTES = 65_536`, `link_refresh_prefix_window(&RangeSet)` (verifying `[0, min(64 KiB, contiguous_end))` when byte `0` is completed or `[s, s + min(64 KiB, e - s))` on non-zero first completed segments), `Download::can_refresh_link()` (`NeedsAttention | Paused | Failed`), and `Download::apply_link_refresh(LinkRefreshUpdate)` updating URL/final URL/referrer/UA/headers/refreshed `ResumeValidators` while preserving `SegmentMap::completed` 100% intact and emitting `DomainEvent::LinkRefreshed`.
  - **Core Orchestrator, `64 KiB` Verifier & `TH-28` Origin-Pinned Rotation (`crates/vortex-application/src/{link_refresh,link_refresh_session}.rs`, `vortex-io`, `vortex-engine`):** Implemented `LinkRefreshCoordinator` (`10 min` `Clock`-driven TTL, cap `32`), `begin_link_refresh` (`TH-03` `http(s)://` referrer launch + `AppEvent::LinkRefreshRequested` IPC broadcast), `verify_and_apply_candidate` (`VTX-DISK-006` `.vortex` existence guard via `FileSinkFactory::read_existing_slice` / `FileSink::read_at`, `206` Range + `total_size` check, constant-time `64 KiB` byte-prefix check reusing warm probe stream at offset `0` or bounded `open_range` at `offset > 0`, `VTX-RES-003` zero-mutation abort on single-byte mismatch, `TH-28` origin-pinned `SecretStore` secret purge/rotation, SQLite persistence, and warm auto-resume).
  - **IPC Server, Tauri Specta & Bilingual Desktop UI (`vortex-ipc`, `apps/desktop`, `tools/test-lab`):** Advertised `"link-refresh"` in `CORE_CAPABILITIES`, added Channel A JSON ↔ Protobuf v3 codecs (`json_bridge_link_refresh.rs`) + server push (`linkRefresh.begin`) & `linkRefresh.candidate` handler (`link_refresh_rpc.rs`, correlated `DownloadHandoffAck` accept vs `fallback_to_browser: true` inside `1,500ms` budget), exposed 3 Specta commands (`link_refresh_commands.rs`: `cmd_begin_link_refresh`, `cmd_apply_manual_link_refresh`, `cmd_cancel_link_refresh`) with regenerated `generated.ts`/`client.ts`, wired bilingual EN/AR `[Refresh Link]` row + `VtxErrorCard` + `LinkRefreshPanel.tsx` manual-URL paste fallback, and added `TestLab` `/expiring-token/{token}/{size}` + `+11` Rust tests & `+1` bilingual UI/`axe-core` test (`211/211` Rust & `51/51` TS/Vitest passing).
- [x] **`P2-T15`** تنفيذ **مراقب الحافظة الآمن (Clipboard Monitor)** — **مكتمل (Shift #16 ✅):**
  - **Pure Domain Classifier (`crates/vortex-domain/src/clipboard.rs`, `#![forbid(unsafe_code)]`):** Bounded `<= 8 KiB` classification rejecting empty/whitespace/prose/multiline code, enforcing `FilenameSanitizer` `TH-03` (`http`/`https`/`ftp`/`ftps` only, blocking `file`/`javascript`/`data`/`blob`, UNC `\\`, and `user:pass@` credentials), applying `UrlCanonicalizer` (`UX-M01`), rejecting `localhost`/`.local`/`is_forbidden_ssrf_ip` (`TH-26`) & case-insensitive exact/subdomain `excluded_hosts`, and returning `ClipboardUrlMatch::{DirectFile, MediaUrl, Ignore}` (YouTube watch/shorts/playlist/`youtu.be`/`music.youtube` & `.m3u8`/`.mpd` over `http`/`https`).
  - **Win32 Privacy-First Adapter (`crates/vortex-platform/src/clipboard.rs`, `ports.rs`, `windows_os.rs`):** Added `PlatformIntegration::{clipboard_sequence_number, read_clipboard_unprotected_text}`, enabled existing `windows-sys` `Win32_System_DataExchange` & `Win32_System_Memory`, fast-path `GetClipboardSequenceNumber()`, non-blocking `OpenClipboard(NULL)` with RAII `CloseClipboard` guard, mandatory `OnceLock`-cached ADR-019 gate strictly BEFORE `GetClipboardData(CF_UNICODETEXT)` (aborting on `ExcludeClipboardContentFromMonitorProcessing`, `ClipboardViewerIgnore`, or `CanIncludeInClipboardHistory` null / `< 4B` / `u32 == 0`), and bounded UTF-16 read via RAII `GlobalLock`/`GlobalUnlock` guard into zeroized `SecretString` with ZERO raw clipboard logging.
  - **Monitor Service, Tauri Forwarding & Bilingual UI (`crates/vortex-application/src/clipboard_monitor.rs`, `apps/desktop`):** `AppConfig::clipboard_monitor_enabled` (default `true`), startup & `false -> true` hot-reload baseline seeding (0 stale popups), `750ms` `tokio::select!` loop with root `CancellationToken` + `ConfigPort::subscribe()`, random-keyed `blake3::keyed_hash` `64`-entry / `120s` `Clock`-TTL LRU (zero raw retention), active/queued/staged duplicate skipping, `AppEvent::ClipboardUrlDetected` (`autoStart: false`) forwarded on `vortex://clipboard-url-detected`, regenerated `generated.ts` + `client.ts`, EN/AR toggle in `SettingsModal.tsx`, calm OKLCH Logical-Properties `ClipboardBanner.tsx` (`[Add Download]` prefills Add-Download modal, `[Dismiss]`), and `+13` Rust + `+2` Vitest/`axe-core` tests (`224/224` Rust & `53/53` TS/Vitest passing).
> **🚀 Post-Remediation `v1.0` Sequencing Note (`Phase 1.9` `Waves 0–5` CLOSED ✅ — Stages `PR-1` → `PR-4` Unblocked):**
> Per `docs/remediation/00-MASTER-REMEDIATION-PLAN.md §3.8` and [V1-UI-Overhaul-Master-Blueprint.md](./V1-UI-Overhaul-Master-Blueprint.md), remaining Phase 2 tasks execute in clean dependency-ordered stages with zero throwaway UI styling, zero conflicting file ownership, and zero post-signing MSI mutation:
> **`Stage PR-1` (`P2-T16`: Full Proxy & Auth)** → **`Stage PR-2A` (`UI-01` → `REL-01` + `V1 UI & Release Master Exit Gate`: Charcoal/Burnt-Orange Brand & UI Overhaul across all 5 visual plates + Unified `v1.0.0` Versioning)** → **`Stage PR-2B` (`P2-T17`: Additive Power-User Overlays built on `UI-01..UI-08`)** → **`Stage PR-3` (`P2-T18`: Full WCAG 2.2 AA & Bilingual Visual Regression)** → **`Stage PR-4` (`P2-T19` → `P2-T23`: Fuzzing, Chaos/Mutants, Crash Minidumps, Signed Auto-Updater & Public `v1.0` Signing/Release)**.

- [ ] **`P2-T16`** **`[Stage PR-1 — Post-Wave-5]`** تنفيذ **البروكسي والمصادقة الكاملة**: HTTP / HTTPS / SOCKS5 + اكتشاف بروكسي النظام وملفات PAC + مصادقة Basic / Digest / NTLM / Bearer محفوظة في Windows Credential Manager.

### 2.4.1 `Stage PR-2A` — `v1.0.0` Brand, UI Overhaul & Unified Versioning Execution Ledger (`UI-01` → `REL-01`)

> **Authoritative Blueprint:** Every shift in `Stage PR-2A` executes strictly against [V1-UI-Overhaul-Master-Blueprint.md](./V1-UI-Overhaul-Master-Blueprint.md) (`§1`–`§9`), preserving Desktop UI `< 200 KiB` gzip, `chrome-mv3 < 200 KiB`, `firefox-mv3 < 200 KiB`, `vortex-bridge.exe < 760 KB`, `Download = 312 B`, `AppEvent = 48 B`, `0` JSX `style={{...}}`, `100%` CSS Logical Properties, and `<= 650` Prod LOC (`0`-entry `GOD_FILE_ALLOWLIST`).

- [x] **`UI-01`** **Mathematical Charcoal/Burnt-Orange Design Tokens & CSS `@layer` Foundation** *(Deps: Wave 5 Exit Gate ✅ | Tier: `Neon high` | Blueprint: [V1-UI-Overhaul-Master-Blueprint.md §3 & §8](./V1-UI-Overhaul-Master-Blueprint.md#shift-ui-01--mathematical-charcoalburnt-orange-design-tokens--css-layer-foundation))*
  - **Scope:** `packages/design-tokens/tokens.css`, `packages/design-tokens/src/{index.ts,contrast.ts,contrast.test.ts}`, `apps/desktop/ui/src/styles/{index,base,layout,controls,badges,overlays}.css`.
  - **Deliverables & Invariants:** Warm-Charcoal Dark (`#161616`/`#1A1A1A`/`#1E1E1E`/`#262626`/`#2E2E2E`) & Crisp Off-White Light (`#F8F8F7`/`#F1F1EF`/`#FFFFFF`/`#F4F4F2`/`#E4E4E2`) palettes; 3-role copper token split (`--vtx-brand-accent: #D95B26` non-text `>= 3.54:1`, `--vtx-cta-bg: #BF4819` + `--vtx-cta-fg: #FFFFFF` `5.05:1`, Dark `--vtx-brand-primary: #F07844` `5.39:1` on `#262626` & `6.44:1` with `#161616`, Dark `--vtx-text-muted: #999993` `5.28:1`); `>= 34` verified WCAG 2.2 AA pairs in `contrast.test.ts`; `@layer tokens, reset, base, layout, controls, components, utilities, overrides;` cascade; `DOWNLOAD_ROW_HEIGHT_PX === 56`; `100%` CSS Logical Properties.
  - **Verify (PS 5.1):** `pnpm --filter @vortex/design-tokens typecheck; if ($LASTEXITCODE -ne 0) { exit 1 }; pnpm --filter @vortex/design-tokens test; if ($LASTEXITCODE -ne 0) { exit 1 }; node scripts/check-css-logical.mjs; if ($LASTEXITCODE -ne 0) { exit 1 }; pnpm --dir apps/desktop/ui test; if ($LASTEXITCODE -ne 0) { exit 1 }; pnpm build:ui; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo run -p vortex-arch-check --locked`
- [x] **`UI-02`** **Bespoke `1.5px` Inline SVG Icon System (Drop `lucide-react`), Copper Brand Mark & Canvas 2D Visualizers** *(Deps: `UI-01` | Tier: `Neon high` | Blueprint: [V1-UI-Overhaul-Master-Blueprint.md §4 & §8](./V1-UI-Overhaul-Master-Blueprint.md#shift-ui-02--bespoke-15px-inline-svg-icons-drop-lucide-react-copper-brand-mark--canvas-2d-engine))*
  - **Scope:** Create `apps/desktop/ui/src/shared/ui/{icons.tsx,ringBuffer.ts,monotoneCubic.ts}`; modify `apps/desktop/ui/package.json`, `pnpm-lock.yaml`, `assets/vortex-logo.svg`, `packages/design-tokens/src/index.ts`, `apps/desktop/ui/src/shared/ui/{VortexLogo,FileTypeBadge,SegmentBarCanvas,SpeedChartCanvas,SpeedSparkline}.tsx`, `apps/desktop/ui/src/shared/ui/{shared-ui.css,sharedUi.test.tsx}`, and mechanical icon import replacement across `apps/desktop/ui/src/{features,shared}/**/*.tsx`.
  - **Deliverables & Invariants:** `28` `1.5px`-stroke inline SVG primitives (`< 2.0 KiB` gzipped, RTL directional flip support) replacing `lucide-react` (`~6–7 KiB` gzipped bundle savings); 1:1 Charcoal/Copper `assets/vortex-logo.svg` <-> `VortexLogo.tsx` sync preserving `installer_and_brand_audit.rs` invariants; `O(1)` zero-allocation `Float32RingBuffer`; Fritsch–Carlson monotone cubic curve (`>= 0` clamped + `3.0s` peak-hold hysteresis); Multi-Lane `SegmentBarCanvas` (`variant="lanes"`) + `SpeedChartCanvas` + `SpeedSparkline` DPR `ResizeObserver` + `rAF` coalescing.
  - **Verify (PS 5.1):** `pnpm typecheck; if ($LASTEXITCODE -ne 0) { exit 1 }; pnpm lint; if ($LASTEXITCODE -ne 0) { exit 1 }; pnpm --dir apps/desktop/ui test; if ($LASTEXITCODE -ne 0) { exit 1 }; pnpm build:ui; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo nextest run -p vortex-desktop --test installer_and_brand_audit --locked; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo run -p vortex-arch-check --locked`
- [x] **`UI-03`** **Backend Read-Only `RuntimeOverviewDto` & Desktop Media Specta Contracts (`46 -> 49` Commands)** *(Deps: `UI-01` | Tier: `Neon high` | Blueprint: [V1-UI-Overhaul-Master-Blueprint.md §5 & §8](./V1-UI-Overhaul-Master-Blueprint.md#shift-ui-03--backend-read-only-runtimeoverviewdto--desktop-media-specta-contracts))*
  - **Scope:** Create `apps/desktop/src-tauri/src/commands/media.rs`; modify `crates/vortex-application/src/{dto/system.rs,ports/platform.rs,use_cases/queries.rs}`, `crates/vortex-platform/src/{windows_os.rs,win32/path.rs}`, `crates/vortex-ipc/src/server/{mod.rs,handshake.rs}`, `apps/desktop/src-tauri/src/commands/{mod.rs,system.rs}`, `apps/desktop/src-tauri/tests/capabilities_and_csp_audit.rs`, `apps/desktop/ui/src/bindings/{generated,client,devMock,devMockFixtures,contracts.test}.ts`.
  - **Deliverables & Invariants:** `5s`-cached Win32 `GetDiskFreeSpaceExW` `(free_bytes, total_bytes)` + atomic live Named Pipe client count/kind + staged `vortex-bridge.exe` byte size + `32 MiB` slab budget in `cmd_get_runtime_overview`; Desktop `MediaEnginePort` wrappers `cmd_inspect_media_url` & `cmd_start_media_download`; mandatory line-1 `authorize_window` (`49` commands == `49` guards in `capabilities_and_csp_audit.rs`); `Download = 312 B`, `AppEvent = 48 B`, deterministic non-split `generated.ts`.
  - **Verify (PS 5.1):** `cargo test -p vortex-desktop export_specta_typescript_bindings_to_ui --locked; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo nextest run -p vortex-application -p vortex-platform -p vortex-ipc -p vortex-desktop --all-features --locked; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo clippy --workspace --all-targets --all-features --locked -- -D warnings; if ($LASTEXITCODE -ne 0) { exit 1 }; pnpm --dir apps/desktop/ui typecheck; if ($LASTEXITCODE -ne 0) { exit 1 }; pnpm --dir apps/desktop/ui test; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo run -p vortex-arch-check --locked`
- [ ] **`UI-04`** **Desktop Main Workspace Overhaul (Sheet 1: Integrated `TopBar`, Queues & Storage Rail, `56px` Virtualized `role="grid"` + Batch Bar, Multi-Lane `LiveInspectorDrawer` & `StatusBar`)** *(Deps: `UI-02`, `UI-03` | Tier: `Neon high` | Blueprint: [V1-UI-Overhaul-Master-Blueprint.md §6.1 & §8](./V1-UI-Overhaul-Master-Blueprint.md#shift-ui-04--desktop-main-workspace-overhaul-sheet-1-topbar-queues--storage-rail-56px-grid--batch-bar-multi-lane-inspector--status-bar))*
  - **Scope:** Create `apps/desktop/ui/src/features/downloads/BatchSelectionBar.tsx`; modify `apps/desktop/ui/src/{App.tsx,useAppWorkspaceState.ts}`, `apps/desktop/ui/src/features/downloads/{WorkspaceChrome.tsx,TopBarTelemetryPill.tsx,VirtualizedDownloadsTable.tsx,DownloadGridRow.tsx,store.ts,telemetrySelectors.ts,downloads.css,index.ts}`, `apps/desktop/ui/src/features/progress/{LiveInspectorDrawer.tsx,InspectorMetricsGrid.tsx,InspectorIntegrityPanel.tsx,progress.css,index.ts}`, `apps/desktop/ui/src/{virtualization,telemetryIsolation,inspector}.test.tsx`.
  - **Deliverables & Invariants:** `Float32RingBuffer` + `globalActiveStreams` in `store.ts`; React 19 `useDeferredValue(searchInput)` & `startTransition` tab/view filters; `WorkspaceSidebar` live `Queues` rail (`cmd_list_queues`) + `<progress>` `StorageGauge`; `56px` `DownloadGridRow` with progressive multi-select checkbox, `BatchSelectionBar`, inline `Needs Attention` `[Refresh Link]` pill, and `TH-23` sole prominent `[Reveal in Folder]` row CTA on completed executables; horizontal split `LiveInspectorDrawer` (`Multi-Segment Map` + truthful `[HTTP/2]`/`[Auto-Scale]`/`[SHA-256]` chips + `Throughput` chart) & truthful `StatusBar`; `0` `<App />` re-renders at `10 Hz`.
  - **Verify (PS 5.1):** `pnpm --dir apps/desktop/ui typecheck; if ($LASTEXITCODE -ne 0) { exit 1 }; pnpm lint; if ($LASTEXITCODE -ne 0) { exit 1 }; pnpm --dir apps/desktop/ui test; if ($LASTEXITCODE -ne 0) { exit 1 }; pnpm build:ui; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo run -p vortex-arch-check --locked`
- [ ] **`UI-05`** **`SmartConfirmModal` (`580px` YouTube/HLS Media Quality Picker + `TH-23` Executable Security Shield) & `ExecutableLaunchDialog` Overhaul (Sheet 3 / Plate 2)** *(Deps: `UI-03`, `UI-04` | Tier: `Neon high` | Blueprint: [V1-UI-Overhaul-Master-Blueprint.md §6.2 & §8](./V1-UI-Overhaul-Master-Blueprint.md#shift-ui-05--smartconfirmmodal-580px-media-quality-picker--th-23-executable-security-shield--executablelaunchdialog-sheet-3--plate-2))*
  - **Scope:** Create `apps/desktop/ui/src/features/capture/ConfirmMediaQualitySection.tsx`; modify `apps/desktop/ui/src/AppStandaloneConfirm.tsx`, `apps/desktop/ui/src/features/capture/{SmartConfirmModal.tsx,ConfirmModalSections.tsx,ConfirmPathControls.tsx,SecurityShieldBanner.tsx,useConfirmState.ts,capture.css,index.ts}`, `apps/desktop/ui/src/shared/security/ExecutableLaunchDialog.tsx`, `apps/desktop/ui/src/features/capture/__tests__/SmartConfirmModal.security.test.tsx`, `apps/desktop/ui/src/shared/security/executable-policy.test.tsx`.
  - **Deliverables & Invariants:** `ConfirmMediaQualitySection` (`cmd_inspect_media_url` + `cmd_start_media_download`, CSP/privacy-safe local vector media slate with `0` third-party tracking requests per `ADR-014`, `role="radiogroup"` quality cards with `3px` `#D95B26` `border-inline-start` bar, subtitle selector); `TH-23` crimson `SecurityShieldBanner` + mandatory risk-acknowledgment checkbox + `350ms` `useSynchronousGraceLock` (`TH-20`) + `Enter` lock + high-contrast neutral `[Save Safely]`; `ExecutableLaunchDialog` (`role="alertdialog"`, auto-focused `[Cancel]`, `confirm_high_risk: true`).
  - **Verify (PS 5.1):** `pnpm --dir apps/desktop/ui typecheck; if ($LASTEXITCODE -ne 0) { exit 1 }; pnpm lint; if ($LASTEXITCODE -ne 0) { exit 1 }; pnpm --dir apps/desktop/ui test; if ($LASTEXITCODE -ne 0) { exit 1 }; pnpm build:ui; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo run -p vortex-arch-check --locked`
- [ ] **`UI-06`** **`SettingsModal` (`640px` Horizontal Tabs + `About`/GPLv3) & `DiagnosticsPanel` (`640px` `2x2` Health Grid + Live Flight Recorder) Overhaul (Sheet 4 / Plate 3)** *(Deps: `UI-04` | Tier: `Neon high` | Blueprint: [V1-UI-Overhaul-Master-Blueprint.md §6.3 & §8](./V1-UI-Overhaul-Master-Blueprint.md#shift-ui-06--settingsmodal-640px-horizontal-tabs--aboutgplv3--diagnosticspanel-640px-2x2-health-grid--live-flight-recorder-sheet-4--plate-3))*
  - **Scope:** Create `apps/desktop/ui/src/features/settings/AboutSettingsTab.tsx`, `apps/desktop/ui/src/features/diagnostics/FlightRecorderViewer.tsx`; modify `apps/desktop/ui/src/features/settings/{SettingsModal.tsx,GeneralSettingsTab.tsx,PerformanceSettingsTab.tsx,CaptureSettingsTab.tsx,settings.css,index.ts}`, `apps/desktop/ui/src/features/diagnostics/{DiagnosticsPanel.tsx,HealthGrid.tsx,BundlePreviewRegion.tsx,diagnostics.css,index.ts}`, `apps/desktop/ui/src/settingsAndDiagnostics.test.tsx`.
  - **Deliverables & Invariants:** Horizontal underline WAI-ARIA `tablist` (`General`, `Performance & Limits`, `Capture & Hosts` with interactive host chips, `About` with `v1.0.0`, GPLv3 §5(d) notice & Ed25519 media toolchain status), `[Restore Defaults]`, rollback-on-cancel theme/language preview, frozen `21`-field `AppConfig` schema v1 preserved; `DiagnosticsPanel` `2x2` `HealthGrid` + `#161616` `FlightRecorderViewer` (search/level filter, `[Copy Redacted Logs]`, pause-on-hover/scroll `2s` polling, `dir="ltr"`) + token-verified `BundlePreviewRegion` `.zip` export.
  - **Verify (PS 5.1):** `pnpm --dir apps/desktop/ui typecheck; if ($LASTEXITCODE -ne 0) { exit 1 }; pnpm lint; if ($LASTEXITCODE -ne 0) { exit 1 }; pnpm --dir apps/desktop/ui test; if ($LASTEXITCODE -ne 0) { exit 1 }; pnpm build:ui; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo run -p vortex-arch-check --locked`
- [ ] **`UI-07`** **Contextual Micro-Flows (`ClipboardBanner`, `LinkRefreshPanel`, `DegradedModeBanner`, `PermanentDeleteDialog`) & Complete Arabic RTL Mirror (Sheet 5 / Plate 4)** *(Deps: `UI-05`, `UI-06` | Tier: `Neon high` | Blueprint: [V1-UI-Overhaul-Master-Blueprint.md §6.4 & §8](./V1-UI-Overhaul-Master-Blueprint.md#shift-ui-07--contextual-micro-flows--complete-arabic-rtl-bidirectional-mirror-sheet-5--plate-4))*
  - **Scope:** `apps/desktop/ui/src/features/capture/ClipboardBanner.tsx`, `apps/desktop/ui/src/features/progress/LinkRefreshPanel.tsx`, `apps/desktop/ui/src/shared/ui/VtxErrorCard.tsx`, `apps/desktop/ui/src/features/downloads/WorkspaceDialogs.tsx`, `apps/desktop/ui/src/shared/i18n/locales/{en,ar}.ts`, `apps/desktop/ui/src/{a11y,clipboardBanner,errorCard}.test.tsx`, `apps/desktop/ui/src/shared/i18n/i18n.test.ts`.
  - **Deliverables & Invariants:** Charcoal/Copper polish across all 4 micro-flow surfaces; 1:1 EN/AR translation parity with 6-form ICU Arabic plurals; mounted `axe-core` WCAG 2.2 AA & RTL mirror audits across `(dark, light) x (en, ar)` with `.vtx-ltr-isolate` (`dir="ltr"`) verified on every technical token; Desktop UI gzipped JS+CSS `< 200 KiB`.
  - **Verify (PS 5.1):** `pnpm --dir apps/desktop/ui typecheck; if ($LASTEXITCODE -ne 0) { exit 1 }; pnpm lint; if ($LASTEXITCODE -ne 0) { exit 1 }; node scripts/check-css-logical.mjs; if ($LASTEXITCODE -ne 0) { exit 1 }; pnpm --dir apps/desktop/ui test; if ($LASTEXITCODE -ne 0) { exit 1 }; pnpm build:ui; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo run -p vortex-arch-check --locked`
- [ ] **`UI-08`** **Dual-Browser MV3 Extension Overhaul & `< 200 KiB` Firefox/Chromium Byte-Budget Optimization (Sheet 2 / Plate 1)** *(Deps: `UI-01` | Tier: `Neon high` | Blueprint: [V1-UI-Overhaul-Master-Blueprint.md §6.5 & §8](./V1-UI-Overhaul-Master-Blueprint.md#shift-ui-08--dual-browser-mv3-extension-overhaul--200-kib-firefoxchromium-optimization-sheet-2--plate-1))*
  - **Scope:** Create `extension/src/lib/i18n-menus.ts`, `extension/src/styles/ext-tokens.css`, `extension/src/entrypoints/options/host-chips.ts`; modify `extension/wxt.config.ts`, `extension/src/lib/{i18n.ts,context-menus.ts,capture-engine.ts,background-router/ui-routes.ts}`, `extension/src/entrypoints/popup/{index.html,main.ts,controls.ts,media-list.ts,style.css}`, `extension/src/entrypoints/options/{index.html,main.ts,style.css}`, `extension/src/lib/video-pill/{pill-styles.ts,pill-icons.ts,pill-ui/dom-builder.ts,pill-ui/index.ts,pill-controller/index.ts}`, `extension/tests/{extension,firefox_mv3,media_and_i18n,video_pill,r5_t11_entrypoints_and_guards}.test.ts`.
  - **Deliverables & Invariants:** Split `lib/i18n-menus.ts` (`~11.6 KiB` stripped from `background.js`) + shared minified `ext-tokens.css` (`~2.4 KiB` saved) + content error-table trim (`~1.8 KiB` saved); `360px` Dark/Light `Popup` with `[Pause 15m]` session snooze, media quality `<select>`, `[Batch Grab Page Links (N)]`; Charcoal/Copper Closed Shadow DOM `Video Pill` (`TH-13` `event.isTrusted`, zero `innerHTML`, `100%` Logical CSS); `Options` tag-chip `Excluded Hosts` & `Owner-SID Pipe` status; `chrome-mv3 < 200 KiB` & `firefox-mv3 < 200 KiB` (`<= 188 KiB` target).
  - **Verify (PS 5.1):** `pnpm --dir extension typecheck; if ($LASTEXITCODE -ne 0) { exit 1 }; pnpm lint; if ($LASTEXITCODE -ne 0) { exit 1 }; node scripts/check-css-logical.mjs; if ($LASTEXITCODE -ne 0) { exit 1 }; pnpm --dir extension test; if ($LASTEXITCODE -ne 0) { exit 1 }; pnpm build:ext; if ($LASTEXITCODE -ne 0) { exit 1 }; pnpm build:ext:firefox; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo run -p vortex-arch-check --locked`
- [ ] **`REL-01`** **Unified `v1.0.0` Single-Source-of-Truth Versioning (`scripts/bump-version.ps1`), Copper Multi-Layer `icon.ico` (`<= 45 KiB`) & Full Docs Truth Sync** *(Deps: `UI-07`, `UI-08` | Tier: `Neon high` | Blueprint: [V1-UI-Overhaul-Master-Blueprint.md §7 & §8](./V1-UI-Overhaul-Master-Blueprint.md#shift-rel-01--unified-v100-release-versioning-scriptsbump-versionps1-copper-multi-layer-icons--docs-truth-sync))*
  - **Scope:** Create `scripts/bump-version.ps1`; modify `Cargo.toml`, `Cargo.lock`, `package.json`, `apps/desktop/src-tauri/{tauri.conf.json,icons/*,src/bootstrap/mod.rs,tests/installer_and_brand_audit.rs}`, `apps/desktop/ui/package.json`, `packages/design-tokens/package.json`, `packages/protocol/package.json`, `extension/{package.json,wxt.config.ts,public/icon/*,src/lib/live-handoff/bridge.ts}`, `scripts/{verify-installers.ps1,check-docs-truth.ps1}`, `.github/ISSUE_TEMPLATE/bug_report.yml`, `CHANGELOG.md`, `README.md`, `SECURITY.md`, `docs/{HANDOFF,Design-System,Creative-UI-And-Brand-Overhaul-Spec,Vortex-Architecture-Design,Tasks}.md`.
  - **Deliverables & Invariants:** Idempotent PS 5.1 `scripts/bump-version.ps1` (`-Version 1.0.0` + `-Check`); dynamic `getManifest().version` in `bridge.ts`, `package.json` version read in `wxt.config.ts`, `env!("CARGO_PKG_VERSION")` in `bootstrap/mod.rs`; Charcoal/Burnt-Orange `icon.ico <= 45 KiB` & lossless MV3 icons (zero orphan `scripts/generate-*.mjs`); read-only MSI `ProductVersion` + NSIS version checks in `verify-installers.ps1` & `8`-manifest parity gate in `check-docs-truth.ps1`; `PROTOCOL_VERSION = 1`, `CURRENT_CONFIG_SCHEMA_VERSION = 1`, `CURRENT_DB_SCHEMA_VERSION = 3`, and v1 Golden Wire `.bin` fixtures untouched.
  - **Verify (PS 5.1):** `powershell -NoLogo -ExecutionPolicy Bypass -File scripts/bump-version.ps1 -Check; if ($LASTEXITCODE -ne 0) { exit 1 }; powershell -NoLogo -ExecutionPolicy Bypass -File scripts/check-docs-truth.ps1; if ($LASTEXITCODE -ne 0) { exit 1 }; cargo nextest run -p vortex-ipc -p vortex-bridge -p vortex-desktop --all-features --locked; if ($LASTEXITCODE -ne 0) { exit 1 }; pnpm test; if ($LASTEXITCODE -ne 0) { exit 1 }; pnpm build:ui; if ($LASTEXITCODE -ne 0) { exit 1 }; pnpm build:ext; if ($LASTEXITCODE -ne 0) { exit 1 }; pnpm build:ext:firefox`
- [ ] **`V1 UI & Release Master Exit Gate`** **(`Stage PR-2A` Complete — All 5 Visual Plates + Unified `v1.0.0` Parity + `< 200 KiB` UI/MV3 + Read-Only `< 15 MiB` No-UAC MSI/NSIS Verified Green)** *(Blueprint: [V1-UI-Overhaul-Master-Blueprint.md §8 & §9](./V1-UI-Overhaul-Master-Blueprint.md#v1-ui--release-master-exit-gate--full-end-to-end-multi-layer-verification)):*
  ```powershell
  cargo fmt --all -- --check; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm format:check; if ($LASTEXITCODE -ne 0) { exit 1 }
  powershell -NoLogo -ExecutionPolicy Bypass -File scripts/bump-version.ps1 -Check; if ($LASTEXITCODE -ne 0) { exit 1 }
  cargo check -p vortex-bridge --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
  cargo check -p vortex-ipc --no-default-features --features client --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
  cargo clippy --workspace --all-targets --all-features --locked -- -D warnings; if ($LASTEXITCODE -ne 0) { exit 1 }
  cargo run -p vortex-arch-check --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
  cargo test -p vortex-desktop export_specta_typescript_bindings_to_ui --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
  git diff --exit-code apps/desktop/ui/src/bindings/generated.ts; if ($LASTEXITCODE -ne 0) { exit 1 }
  cargo nextest run --workspace --all-features --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
  cargo bench -p vortex-bench --no-run --locked; if ($LASTEXITCODE -ne 0) { exit 1 }
  cargo deny check advisories licenses bans sources; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm lint; if ($LASTEXITCODE -ne 0) { exit 1 }
  node scripts/check-css-logical.mjs; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm typecheck; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm test; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm build:ui; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm build:ext; if ($LASTEXITCODE -ne 0) { exit 1 }
  pnpm build:ext:firefox; if ($LASTEXITCODE -ne 0) { exit 1 }
  powershell -NoLogo -ExecutionPolicy Bypass -File tools/ffmpeg-min-build/verify-gpl-compliance.ps1; if ($LASTEXITCODE -ne 0) { exit 1 }
  powershell -NoLogo -ExecutionPolicy Bypass -File scripts/verify-installers.ps1; if ($LASTEXITCODE -ne 0) { exit 1 }
  powershell -NoLogo -ExecutionPolicy Bypass -File scripts/check-docs-truth.ps1; if ($LASTEXITCODE -ne 0) { exit 1 }
  ```

### 2.4.2 `Stage PR-2B` & `Stage PR-3` — Additive Power-User Overlays & Visual Regression

- [ ] **`P2-T17`** **`[Stage PR-2B — Additive Power-User Overlays Atop UI-01..REL-01]`** استكمال نوافذ المحترفين التكميلية لـ `v1.0` فوق الأساس البصري المنجز في `UI-01..UI-08` ([V1-UI-Overhaul-Master-Blueprint.md](./V1-UI-Overhaul-Master-Blueprint.md) الذي يسلّم الهوية البصرية Charcoal/Burnt-Orange، النافذة الرئيسية، اختيار جودة الفيديو والترجمة في `SmartConfirmModal`، ونافذتي `SettingsModal`/`DiagnosticsPanel`): محدد عناصر **قوائم تشغيل YouTube المتعددة (Playlist Item Checklist)**، نافذة **التحميل المجمّع بالأنماط (`Ctrl+Shift+N`: `file[001-100].jpg`)**، **فلتر البحث السريع داخل الإعدادات**، **معالج الترحيب الاختياري (3 خطوات)**، و**كبسولة التقدم المكتبية المصغّرة العائمة** — مع الالتزام الصارم بسقف `< 200 KiB` لحزمة الواجهة.
- [ ] **`P2-T18`** **`[Stage PR-3 — Post-Wave-5]`** تدقيق إتاحة الوصول (**WCAG 2.2 AA** عبر `axe-core` + قارئ الشاشة Narrator/NVDA) + اختبارات **Visual Regression** للثيمين واللغتين (عربي RTL / إنجليزي LTR).

## 2.5 التحصين الأمني، الاختبار العميق، وعمليات الإطلاق (Hardening & Release Ops — `Stage PR-4`)
- [ ] **`P2-T19`** **`[Stage PR-4 — Post-Wave-5]`** بناء أهداف **Fuzzing (`cargo-fuzz`)** على كل محلل خارجي: `Content-Disposition`، `Content-Range`، `m3u8`، `mpd`، إطارات Protobuf/IPC، و`FilenameSanitizer`.
- [ ] **`P2-T20`** **`[Stage PR-4 — Post-Wave-5]`** تشغيل **Chaos / Network Emulation** (Toxiproxy / clumsy) + **Mutation Testing (`cargo-mutants`)** على `vortex-domain` و`vortex-engine`.
- [ ] **`P2-T21`** **`[Stage PR-4 — Post-Wave-5]`** تنفيذ **نظام تقارير الأعطال الاختياري (Crash Minidumps — Opt-in)** مع نافذة معاينة وموافقة صريحة، وأرشفة رموز التصحيح (**PDB**) في CI.
- [ ] **`P2-T22`** **`[Stage PR-4 — Post-Wave-5]`** تنفيذ **التحديث التلقائي الموقّع (`tauri-plugin-updater`)** بتوقيع **Ed25519** وقنوات **Nightly / Beta / Stable** مع **Staged Rollout** (5% ← 25% ← 100%).
- [ ] **`P2-T23`** **`[Stage PR-4 — Post-Wave-5]`** تجهيز **إطلاق الإنتاج الآمن**: توقيع الكود (Azure Trusted Signing)، تقديم الملفات مسبقاً لـ Microsoft Defender، توليد **SBOM (CycloneDX)** + **SLSA Level 3 Provenance**، والنشر على الموقع الرسمي و`winget` و`Scoop` و`Chocolatey` ومتاجر Chrome وEdge وFirefox.

### 🚦 بوابة الخروج من Phase 2 — v1.0 (Exit Gate)
- [ ] تحميل فيديوهات وقوائم تشغيل YouTube (`4K 60fps` + ترجمات + `MP3`) يعمل بسرعة قصوى وبضغطة واحدة، مع بقاء حجم المُثبّت الأساسي **< 15 MB**.
- [ ] إطلاق Beta مع 100+ مستخدم فعلي وتحقيق **Crash-free sessions ≥ 99.9%** وتقييم **SUS ≥ 80**.
- [ ] اجتياز Fuzzing (24 ساعة بلا أعطال)، وصفر مخالفات حرجة في `axe-core`، وتوافق خلفي كامل (`N` مع `N-1`).
- [ ] كل ملفات التوزيع وأدوات الوسائط الموقّعة تمر من Windows SmartScreen وتتوافق 100% مع `GPL-3.0-or-later`.

---

# ⚡ Phase 3 — قدرات المحترفين والمنظومة (v1.x — Power Users & Extensibility)

- [ ] **`P3-T01`** دعم **HTTP/3 (QUIC)** عبر `quinn` + `h3` مع قراءة RTT مباشرة من `quinn::Connection::rtt()` واكتشاف `Alt-Svc` ورجوع سلس لـ HTTP/2 (تحت Feature Flag أولاً).
- [ ] **`P3-T02`** دعم **SFTP** (`russh` + `russh-sftp`) + دعم **DNS over HTTPS (DoH)** الاختياري.
- [ ] **`P3-T03`** دعم **Metalink 4 (RFC 5854)**: تحميل ملف واحد من عدة **Mirrors** بالتوازي مع التحقق من هاشات كل جزء.
- [ ] **`P3-T04`** بناء **`apps/cli` (`vortex-cli`)** فوق ميزة `client` الخفيفة في `vortex-ipc` بأكواد خروج قياسية مطابقة لتصنيف `vortex-error` + توثيق الـ Local Named-Pipe API للأتمتة.
- [ ] **`P3-T05`** بناء **نظام الإضافات الآمن (`crates/vortex-plugin-host`)**: **WebAssembly Component Model** فوق `wasmtime` مع واجهات **WIT** وصلاحيات **Capability-based** وحدود Fuel/Memory.
- [ ] **`P3-T06`** بناء **مكتبة الإضافات الرسمية الأولى (Official WASM Plugins)**: إشعارات مخصصة (Webhook / Telegram)، ومستخرجات لمواقع استضافة السحابة، وقواعد تنظيم ذكية.
- [ ] **`P3-T07`** تنفيذ **فك الضغط التلقائي الآمن (Auto-Extract)**: ZIP / 7z / RAR مع دفاعات صارمة ضد **Zip Slip** و**Decompression Bombs**.
- [ ] **`P3-T08`** بناء **لوحة الإحصاءات المحلية** + دعم **وضع Portable (USB)** المستقل بالكامل.

### 🚦 بوابة الخروج من Phase 3 (Exit Gate)
- [ ] Plugin WASM خبيث تجريبي يُحجب تلقائياً عند محاولة الوصول لمسار أو نطاق غير مصرح به أو استهلاك CPU/RAM مفرط.
- [ ] اختبارات Zip Slip وDecompression Bomb تمر 100%، ووضع Portable لا يكتب خارج مجلده.

---

# 🌍 Phase 4 — المنصة متعددة الأنظمة والجيل القادم (v2.0 — Cross-Platform & Next-Gen)

- [ ] **`P4-T01`** دمج **BitTorrent / Magnet** عبر **`librqbit`** (Rust أصلي): DHT، PEX، اختيار الملفات، حدود الرفع، ونفس تجربة الطوابير ومحدد السرعة.
- [ ] **`P4-T02`** دعم **macOS 12+ (Universal: Intel + Apple Silicon)**: محولات `vortex-platform` (Keychain، Unix Domain Socket، `F_PREALLOCATE`، `TCP_CONNECTION_INFO`، Apple Notarized `.dmg` + Homebrew Cask خارج Mac App Store توافقاً مع `GPL-3.0-or-later`).
- [ ] **`P4-T03`** دعم **Linux (x64 & ARM64)**: محولات `vortex-platform` (Secret Service، Unix Domain Socket، `fallocate`، `getsockopt(TCP_INFO)`، وتوزيع AppImage / `.deb` / `.rpm` / Flatpak).
- [ ] **`P4-T04`** دعم **إضافة Safari** (بالاستفادة من ترخيص `extension/` المتوافق `MPL-2.0 OR GPL-3.0-or-later`).
- [ ] **`P4-T05`** تنفيذ **Site Grabber**: تحميل أنماط ومجلدات مواقع كاملة مع قواعد عمق وامتدادات واحترام حدود الخادم.
- [ ] **`P4-T06`** تنفيذ **وضع التحميل المهذّب (LEDBAT++ — RFC 6817)**: مراقبة تأخير الاصطفاف $q_t = D_{\text{curr}} - D_{\text{base}}$ لتخفيض السرعة تلقائياً أثناء الألعاب أو مكالمات الفيديو ($\tau_{\text{target}} = 60\text{ ms}$).
- [ ] **`P4-T07`** تسريع طبقة القرص للأجيال الأحدث: دعم **`io_uring`** على Linux و**Windows 11 `IoRing`** خلف سمة `FileSink` بدون لمس أي طبقة عليا.
- [ ] **`P4-T08`** مزامنة الإعدادات والتصنيفات الاختيارية بين الأجهزة بتشفير **End-to-End (Zero-Knowledge)** (مغلقة افتراضياً).

### 🚦 بوابة الخروج من Phase 4 (Exit Gate)
- [ ] مصفوفة CI/CD وE2E كاملة وخضراء على Windows (x64/ARM64) وmacOS (Universal) وLinux.
- [ ] دعم BitTorrent + YouTube/HLS/DASH + HTTP/1.1-2-3 + FTP/SFTP + Metalink داخل تطبيق واحد بخفة < 60MB Idle.

---

## 📌 ملخص عدد المهام حسب المرحلة (Reconciled Checkbox Ledger — `0` Arithmetic Discrepancy)

| Phase | Total Rows | Completed `[x]` | Promoted `[~]` | Remaining `[ ]` | Status |
|---|---:|---:|---:|---:|---|
| **Phase 0: Foundations** | 22 | 22 | 0 | 0 | **Complete ✅** (`18` tasks `P0-T01..P0-T18` + `4` Exit Gates) |
| **Phase 1: MVP** | 41 | 41 | 0 | 0 | **Complete ✅** (`37` tasks `P1-T01..P1-T37` + `4` Exit Gates) |
| **Phase 1.5: Smart Capture & Brand UI** | 15 | 15 | 0 | 0 | **Complete ✅** (`12` tasks `P1.5-T01..P1.5-T12` + `3` Exit Gates) |
| **Phase 1.6: Host Resilience & 5-Layer Security** | 17 | 17 | 0 | 0 | **Complete ✅** (`14` tasks `P1.6-T01..P1.6-T14` + `3` Exit Gates) |
| **Phase 1.7: Ultra-High-Throughput Engine** | 15 | 15 | 0 | 0 | **Complete ✅** (`12` tasks `P1.7-T01..P1.7-T12` + `3` Exit Gates) |
| **Phase 1.8: Steady Line-Rate (`v0.1.1`)** | 14 | 14 | 0 | 0 | **Complete ✅** (`11` tasks `P1.8-T01..P1.8-T11` + `3` Exit Gates) |
| **Phase 1.9: Forensic Audit Remediation (`Waves 0–5`)** | 58 | 58 | 0 | 0 | **Complete ✅** (`52` shifts `R0-T01..R5-T14` covering `339/339` defects + `6` Wave Exit Gates) |
| **Phase 2: `v1.0` Public** | 37 | 15 | 3 | 19 | **In Progress — Unblocked 🚀** (`15` done `P2-T03..T15` + `UI-01..UI-03`, `3` promoted `T01/T02/T05`, `14` remaining = `6` `Stage PR-2A` shifts `UI-04..REL-01` + `8` `P2-T16..T23` in Stages `PR-1..PR-4`, plus `5` Exit Gates) |
| **Phase 3: `v1.x` Power Users & Extensibility** | 10 | 0 | 0 | 10 | **Planned** (`8` tasks `P3-T01..P3-T08` + `2` Exit Gates) |
| **Phase 4: `v2.0` Cross-Platform & Next-Gen** | 10 | 0 | 0 | 10 | **Planned** (`8` tasks `P4-T01..P4-T08` + `2` Exit Gates) |
| **Grand Total** | **239** | **197** | **3** | **39** | **`204` Task/Shift Rows + `35` Exit Gate Checkboxes = `239` Checkboxes (`0` Discrepancy)** |
