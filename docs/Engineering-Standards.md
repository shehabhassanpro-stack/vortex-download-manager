# 📐 Vortex Download Manager — المعايير الهندسية ودستور الكود (Engineering Standards)

> **الإصدار:** `2.0 (Post-Wave-5 Hardened Charter — Rust 1.100 / Edition 2024 + Phase 1.9 Remediation + Phase 2 Core P2-T03..P2-T15)` — **النطاق:** جميع الـ `17` أعضاء في Cargo Workspace (`14` production crates/binaries + `3` tools) و`4` حزم TypeScript وإضافتي المتصفح في مستودع Vortex.
> **المرجعية:** مستوحاة من [Google Engineering Practices](https://google.github.io/eng-practices/)، ومبادئ Microsoft SDL، ومعايير مجتمع Rust الحديث (Edition 2024، MSRV `1.100`، مثبتة بدقة في `rust-toolchain.toml` على `channel = "1.100.0"`).
> **قواعد تشغيلية وتوثيقية ملزمة:**
> - **سياسة لغة الواجهة والتوثيق (Bilingual Charter):** واجهة سطح المكتب وإضافة المتصفح ثنائيتا اللغة للمستخدم النهائي مع **الإنجليزية (`"en"` LTR) كافتراضي** والحفاظ الكامل على **العربية (`"ar"` RTL)**. كل الكود والتعليقات والمعرّفات والسجلات والاختبارات وقوالب الـ PR ووثائق الحوكمة الجذرية (`README.md`, `CHANGELOG.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`) ومخططات المعالجة (`docs/remediation/`) و`docs/HANDOFF.md` تُكتب بالإنجليزية حصراً؛ بينما تحافظ مواصفات التصميم والـ ADRs التأسيسية (`docs/*.md`, `docs/adr/*.md`) على نصوصها العربية المعتمدة مع معرّفات وأوامر وعقود تقنية إنجليزية دقيقة مطابقة للكود الحي.
> - **أدوات البحث وسطر الأوامر على Windows:** الأداة المعتمدة للبحث داخل المستودع هي **`git grep`** حصراً (ممنوع افتراض وجود `rg` على `PATH`)؛ وفي نصوص Windows PowerShell 5.1 يُستخدم الفصل بـ `;` مع فحص `$LASTEXITCODE` (ممنوع ربط POSIX `&&`).
> - **بوابة عدم تقادم التوثيق (Zero-Stale-Docs):** كل تغيير يمس مساراً أو عقداً أو كود خطأ أو ميزانية أداء يجب أن يحدّث جميع ملفات `.md` المتأثرة فوراً، وتُفرض دقة المعمارية تلقائياً عبر `cargo run -p vortex-arch-check --locked`.
> - **قاعدة ملزمة:** أي كود يُكتب في هذا المشروع — سواء بواسطة مطوّر بشري أو وكيل ذكاء اصطناعي — **يجب** أن يلتزم حرفياً بكل قاعدة في هذه الوثيقة.

---

## 1. القواعد المعمارية الصارمة (Architecture Invariants)

1. **قاعدة الاعتمادية (Dependency Rule — Hexagonal / Clean):**
   - `vortex-domain` ← **صفر اعتماديات خارجية على I/O** (ممنوع `tokio`, `hyper`, `rusqlite`, `std::fs`, `std::net`, `std::process`, `std::io`, `std::env`, `std::thread`, `std::os`, `std::time::SystemTime`, `std::time::Instant`). يعتمد فقط على `std` النقي و`vortex-error` و`serde` (اختيارياً) وهياكل بيانات نقية.
   - `vortex-application` ← يعتمد فقط على `vortex-domain` و`vortex-error` و`vortex-observability`. يعرّف الـ **ISP Ports (Traits)** ولا يعرف تفاصيل أي Adapter.
   - `vortex-engine` / `vortex-net` / `vortex-proto-ftp` / `vortex-media` / `vortex-storage` / `vortex-io` / `vortex-platform` / `vortex-ipc` (ولاحقاً `vortex-plugin-host (Phase 3)`) ← تنفّذ الـ Ports؛ ممنوع احتواؤها على منطق أعمال يخص طبقة النطاق، وممنوع الاعتماد الدائري أو الصعودي.
   - **Composition Root واحد فقط:** الربط بين الـ Ports والـ Adapters يتم حصرياً في `apps/desktop/src-tauri/src/bootstrap/` (`mod.rs`, `monitors.rs`, `storage.rs` — يُستدعى من `main.rs`، وكذلك في `apps/bridge/src/main.rs` ولاحقاً `apps/cli (Phase 3)`).
   - **فحص معماري وحجمي آلي (`tools/arch-check`):** يُشغَّل `cargo run -p vortex-arch-check --locked` في كل PR لفرض: شجرة المستويات الخمسة مع حلّ أسماء `package = "..."` وجداول `[target.*.dependencies]`، فصل ميزتَي `client`/`server` في `vortex-ipc` لبقاء `vortex-bridge.exe` رشيقاً (`718 KB < 760 KB < 1 MB`), تثبيت جميع إجراءات GitHub Actions ببصمات `40-hex SHA` (`32/32`), حظر استثناءات Zero-Panic في الإنتاج، و**سقف حجم الملف الإنتاجي `<= 650` Prod LOC (`GOD_FILE_ALLOWLIST = &[]` — `0` استثناءات)** عبر `.rs`/`.ts`/`.tsx`/`.css` (باستثناء `apps/desktop/ui/src/bindings/generated.ts` المولّد آلياً فقط).

2. **الحدود المعمارية في الواجهة (Feature-Sliced Design — مفروضة بـ `eslint.config.mjs`):**
   - `shared/` لا يستورد من `features/` أو `App*`.
   - كل `feature/` معزول ولا يستورد إلا من `shared/` أو الواجهة العامة (`index.ts` barrel) لـ `feature` آخر.
   - ممنوع استدعاء `invoke(...)` الخام من `@tauri-apps/api/core` في **كامل** `apps/desktop/ui/src/**` (`shared/**` و`features/**`) — كل تواصل مع Rust يمر حصراً عبر الدوال المولّدة آلياً في `apps/desktop/ui/src/bindings/` (`tauri-specta`).

---

## 2. معايير كود Rust (Edition 2024 | MSRV `1.100` | Pinned `1.100.0`)

### 2.1 قواعد الـ Lints على مستوى الـ Workspace (إلزامية في `Cargo.toml`)

```toml
[workspace.lints.rust]
unsafe_code = "warn"
missing_docs = "warn"
rust_2024_compatibility = { level = "deny", priority = -1 }

[workspace.lints.clippy]
all = { level = "deny", priority = -1 }
pedantic = { level = "warn", priority = -1 }
unwrap_used = "deny"
expect_used = "deny"
panic = "deny"
indexing_slicing = "deny"
todo = "deny"
unimplemented = "deny"
dbg_macro = "deny"
print_stdout = "deny"
print_stderr = "deny"
await_holding_lock = "deny"
large_futures = "warn"
```

> **الاستثناء الوحيد:** داخل وحدات الاختبار (`#[cfg(test)]`) يُسمح بـ `unwrap`/`expect`/`panic` في الـ Assertions فقط؛ ويمنع `vortex-arch-check` أي `#[allow(clippy::{unwrap_used,expect_used,panic,indexing_slicing})]` في كود الإنتاج.

### 2.2 سياسة `unsafe` المقيّدة (Narrow `L3` / FFI Charter — مفروضة بـ `tools/arch-check/src/rules.rs`)

- **`#![forbid(unsafe_code)]` إلزامي ومفحوص آلياً على `11` حزمة/ملفاً تنفيذياً والوحدات النقية:**
  - `vortex-error`, `vortex-observability`, `vortex-domain`, `vortex-application`, `vortex-engine`, `vortex-ipc`, `vortex-media`, `vortex-proto-ftp`, `vortex-desktop` (`apps/desktop/src-tauri`), `vortex-arch-check`, `vortex-test-lab`، إضافةً إلى `tools/bench/src/lib.rs` و`tools/bench/benches/*.rs`، والوحدات النقية داخل `vortex-io` (`integrity.rs`, `failpoints.rs`, `sidecar_io.rs`, `sink_factory.rs`).
- **القائمة البيضاء الضيقة الحصرية للوحدات المصرح لها بـ `unsafe` لاستدعاء Win32 FFI فقط:**
  1. `crates/vortex-platform/src/` (`win32/*`, `clipboard/win32.rs`, `motw/*`, `lifecycle.rs`, `shutdown_window.rs`, `handle_guard.rs`, `job_object.rs` — **باستثناء** `lib.rs` و`diagnostics/*`).
  2. `crates/vortex-io/src/` (`iocp.rs`, `iocp_ops.rs`, `sink.rs`, `slab.rs`, `fs_guard_os.rs`, `space_os.rs` — **باستثناء** `lib.rs`, `integrity.rs`, `failpoints.rs`, `sidecar_io.rs`, `sink_factory.rs`).
  3. `crates/vortex-storage/src/secrets.rs` (تشفير/فك تشفير Win32 DPAPI `CryptProtectData`/`CryptUnprotectData` فقط).
  4. `crates/vortex-net/src/metrics.rs` (قراءة RTT النواة عبر `WSAIoctl(SIO_TCP_INFO)` فقط).
  5. `apps/bridge/src/win32_pipe.rs` (أنبوب Windows `FILE_FLAG_OVERLAPPED` وحل `Owner-SID` فقط).
  6. `tools/bench/tests/mvp_budgets.rs` (مجسات ذاكرة العملية وحجم الملفات المتناثرة في اختبارات الميزانية فقط).
- **شروط كل كتلة `unsafe` داخل القائمة البيضاء:**
  1. ممنوع أي `#![allow(unsafe_code)]` عام على مستوى الملف أو الحزمة في أي ملف جديد (`BROAD_UNSAFE_ALLOW`).
  2. تغليفها في أصغر دالة آمنة ممكنة مع حراس RAII للمقابض والذاكرة.
  3. تعليق **`// SAFETY: <تفسير دقيق لا يقل عن 8 أحرف>`** مخصص وفريد لكل كتلة `unsafe` (لا يُعاد استخدام التعليق لكتلتين).
  4. مراجعة أمنية واختبار مباشر لكل مسار FFI.

### 2.3 قواعد التزامن والأداء في Tokio (Async Discipline)

| ✅ افعل (DO) | ❌ لا تفعل (DON'T) |
|---|---|
| استخدم **Actors + Bounded MPSC Channels** (لا حالة مشتركة قابلة للتعديل). | لا تستخدم `Arc<Mutex<T>>` لحالة التحميل المشتركة. |
| أرسل العمليات الثقيلة (`BLAKE3`/`SHA-256`، `rusqlite`، `FlushFileBuffers`، فك الضغط) إلى `spawn_blocking` أو Rayon. | لا تنفذ أي عملية متزامنة تستغرق > 100µs على خيوط Tokio Worker. |
| استخدم `tokio_util::sync::CancellationToken` لكل Actor وWorker لضمان إلغاء منظم. | لا تترك `tokio::spawn` يتيمة (Detached) بدون إشراف `Supervisor` أو `JoinSet` أو `AbortOnDrop`. |
| تأكد من **Cancel-Safety** عند استخدام `tokio::select!` (خاصة مع القراءة من الشبكة والقنوات). | لا تحتفظ بأي `std::sync::MutexGuard` عبر نقطة `.await` (ممنوع بـ Clippy). |
| مرّر `bytes::Bytes` من الشبكة إلى كاتب القرص بدون نسخ (Zero-Copy) من **`AlignedSlabPool`** محاذى لـ `4 KiB`. | لا تنسخ الـ Buffers إلى `Vec<u8>` جديد في المسار الساخن. |
| استخدم **Per-Worker `2 MiB` 4KiB-Aligned Coalescing Slabs** + أنبوب كتابة مزدوج (`depth = 2`) + **Byte-Weighted Backpressure (`32 MiB` على مستوى العملية)** + كتابة موضعية متوازية عبر Win32 **`IocpDispatcher`** (`FILE_FLAG_OVERLAPPED`) و**Lock-Free `AtomicU64` cursors** (`ADR-021`, `ADR-022`). | **ممنوع** مشاركة مخزن تجميع واحد بين عدة عمال متوازين، أو استدعاء `spawn_blocking` / قفل `Mutex` عام لكل قطعة `16 KiB`! |
| افصل حد ترويسات HTTP (`<= 64 KiB` / `<= 100` ترويسة — `TH-27`) عن مخزن قراءة جسم البيانات (`512 KiB`)، واضبط نوافذ HTTP/2 العالية للـ BDP (`16 MiB` للتيار / `64 MiB` للاتصال) مع **`.adaptive_window(false)`** صراحةً حتى لا يطمس `hyper 1.13` نوافذ الـ BDP! | **ممنوع** استخدام `.adaptive_window(true)` مع نوافذ H2 `16/64 MiB` أو استخدام `max_buf_size(64 * 1024)` لخنق قراءة الـ Body أو ترك نافذة HTTP/2 عند الافتراضي `64 KiB`! |
| استخدم **`mimalloc`** كمخصّص ذاكرة عام، وحافظ على **`panic = "unwind"`** في `[profile.release]` لضمان عمل عزل الـ Actors (`JoinError::is_panic`)، وحافظ على أحجام الهياكل الأساسية مدمجة (`Download` `312 B < 320 B`, `AppEvent` `48 B <= 96 B`). | لا تضع `panic = "abort"` في الـ Core لأنه يبطل عزل الـ Bulkhead ويسقط كل التحميلات معاً! |
| على Windows NTFS/ReFS: فعّل **`FSCTL_SET_SPARSE`** قبل `FileEndOfFileInfo`، وافتح ملفات `.vortex` بـ **`FILE_FLAG_OPEN_REPARSE_POINT`** + `GetFinalPathNameByHandleW` (`TH-29`)، واجعل `SetSparse = FALSE` عند 100% غير قاتل (`WARN` فقط)، ونفّذ التثبيت الخلفي غير الحاجب (`AbortOnDrop` Epoch-Snapshot عبر `RwLock::read()` و`FlushFileBuffers` قبل `.vortex.meta` وSQLite WAL) عند **`128 MiB` متسخة (بحد أدنى `4s`)** أو انقضاء **`checkpoint_interval_secs`** (الافتراضي `20s`، قابل للضبط `5..=120s`) + حاجز تفريغ حصري عند `Pause`/`Shutdown`/`Cancel`/`Finalize` (`ADR-008`, `ADR-022`). | لا تستدعِ `FileEndOfFileInfo` لملف ضخم بدون Sparse (فخ Zero-Fill)، ولا تستخدم `MOVEFILE_REPLACE_EXISTING` بدون موافقة صريحة، ولا تضبط `SO_RCVBUF` يدوياً على Windows (يعطّل TCP Auto-Tuning). |
| قِس الـ RTT للـ `BBRv3` من النواة عبر **`WSAIoctl(SIO_TCP_INFO)`** (`v1` ثم رجوع لـ `v0`) مع **`WindowedMinFilter` (`60s`)** للاتصال المباشر، ومن `quinn::Connection::rtt()` لـ HTTP/3 `(Phase 3)`، ومن `WindowedMinFilter` عند وجود بروكسي. | لا تعتمد على HTTP TTFB الخام كمقياس لـ Bufferbloat الشبكة (لأنه يتلوث بزمن معالجة الخادم). |
| عند تشغيل عمليات جانبية (`yt-dlp`, `ffmpeg`): استدعِ `Command::new(bin)` مباشرة داخل `Job Object` (`KILL_ON_JOB_CLOSE`)، تحقّق من `Ed25519` + `SHA-256`، ومرّر `--no-exec --no-config-locations --` قبل أي رابط! | **ممنوع منعاً باتاً** تمرير روابط أو أسماء ملفات عبر `cmd.exe /c` أو `powershell` (منع Command/Argument Injection). |
| استخدم `Clock` Trait (`monotonic_ns()`) لكل `sleep`/`now` في الـ Domain والـ Engine والجدولة والـ Backoff. | لا تستدعي `Instant::now()` أو `SystemTime::now()` أو `tokio::time::sleep()` مباشرة داخل منطق قابل للاختبار الزمني. |

### 2.4 معالجة الأخطاء (Error Handling Playbook)

- **في جميع الـ Crates والتطبيقات (`crates/*` و`apps/*`):** أخطاء مكتوبة الأنواع بـ `thiserror` مع التحويل إلى `VortexError` / `ApiError` من `crates/vortex-error` حاملةً أحد أكواد الـ `29` الثابتة (`VTX-*`) و`Recoverability` و`TraceId` (UUIDv7) — **بدون أي أخطاء نصية غير مصنفة** في كامل المستودع.
- **ممنوع ابتلاع الأخطاء بصمت:** كتابة `let _ = ...` على `Result` ممنوعة إلا مع تعليق يشرح السبب (مثلاً إرسال إشعار على قناة أُغلقت بالفعل أثناء الإيقاف).

```rust
// ❌ خطأ: panic محتمل + لا كود + لا سياق + يسرب الرابط الكامل
let size: u64 = header.to_str().unwrap().parse().unwrap();
tracing::error!("failed downloading {}", req.url);

// ✅ صحيح: بدون panic + كود ثابت + رابط منظف + سياق منظم
let size = header
    .to_str()
    .map_err(|e| NetError::MalformedHeader { header: "content-length", source: e })?
    .parse::<u64>()
    .map_err(|_| NetError::InvalidContentLength)?;

tracing::warn!(
    error_code = %ErrorCode::NetMalformedResponse,
    url = %RedactedUrl::from(&req.url),
    "server returned invalid Content-Length; falling back to unknown-size stream"
);
```

### 2.5 السجلات والأسرار (Observability & Redaction Playbook)

- استخدم `#[tracing::instrument(skip(self, cookies, auth, bytes), fields(download_id = %id))]` على العمليات الرئيسية.
- **قاعدة الأسرار:** كل Cookie أو Header مصادقة أو كلمة مرور بروكسي تُخزّن في `secrecy::SecretString` (تُصفَّر تلقائياً بـ `zeroize`). ممنوع طباعتها حتى على مستوى `TRACE`؛ ويجب أن يمرّ `technical_detail` عبر التطهير الإلزامي بسقف `<= 2,048` بايت UTF-8.
- **قاعدة المسار الساخن (Hot-Path Hygiene):** ممنوع إصدار `INFO`/`DEBUG` داخل حلقة قراءة الحزم (`chunk read`) أو كتابة القرص. استخدم عدادات `AtomicU64` وسجّل ملخصاً دورياً فقط.
- **الالتزام بمستويات السجل:**
  - `error!`: فشل يؤثر على المستخدم أو حالة داخلية غير متوقعة (يُشغّل تفريغ `FlightRecorder` ذي السقف `< 2 MiB`).
  - `warn!`: فشل عابر قابل للاستعادة (`429`, timeout, `ERROR_SHARING_VIOLATION`, انخفاض المساحة).
  - `info!`: معالم دورة الحياة (بدء، إضافة، اكتمال، إيقاف، تغيير إعدادات).
  - `debug!`: قرارات المحرك (تقسيم جزء، `BBRv3`, Circuit Breaker).
  - `trace!`: إطارات بروتوكولية منظفة من الأسرار.

---

## 3. معايير TypeScript وReact 19 والإضافة (Frontend & Extension)

### 3.1 قواعد TypeScript الصارمة
- `strict: true`, `noUncheckedIndexedAccess: true`, `exactOptionalPropertyTypes: true`, `noImplicitOverride: true`، مع عزل `tsconfig.base.json` على `"lib": ["ES2023"]` بدون تسريب globals المتصفح إلى الحزم النقية (`packages/protocol`).
- **ممنوع `any`** (استخدم `unknown` مع Type Guards في `packages/protocol/src/wire-guards.ts` أو `extension/src/lib/runtime-guards.ts`)، وممنوع التحويلات القسرية غير الآمنة (`as`).
- **ممنوع `@ts-ignore`** (عند الضرورة القصوى استخدم `@ts-expect-error` مع سبب موثق).
- **بوابة تكامل عقود `tauri-specta` إلزامية 100%:**
  - كل أنواع الـ IPC بين React وRust تُولَّد آلياً في `apps/desktop/ui/src/bindings/generated.ts` عبر `tauri-specta` (`=2.0.0-rc.29`, `specta = "=2.0.0-rc.28"`, `specta-typescript = "=0.0.15"`) باستخدام **`SafeJsUint`** (`0..=2^53-1`) لكل القيم الصحيحة العابرة للحدود بدون فقدان دقة `f64`.
  - **ممنوع منعاً باتاً** ابتلاع خطأ التصدير بـ `let _ = builder.export(...)` أو كتابة أنواع بديلة يدوياً تخالف هياكل Rust؛ يجب أن يفشل CI فوراً (`just check-bindings` / `git diff --exit-code`) عند أي انحراف في `generated.ts`، مع حارس تطابق وقت الترجمة `AssertExact<A, B>` ومُطبّع دفاعي `normalizeApiError` في `apps/desktop/ui/src/bindings/{client,errors}.ts`.

### 3.2 قواعد React والأداء
- **Error Boundaries إلزامية:** `RootErrorBoundary` على التطبيق كله + `FeatureErrorBoundary` حول كل لوحة رئيسية، وكل خطأ ملتقط يُرسل فوراً للـ Core عبر أمر Tauri **`cmd_log_frontend_error`** (`apps/desktop/src-tauri/src/commands/diagnostics.rs`).
- **Zustand Selectors ذرية:** ممنوع اشتراك المكوّن في الـ Store كاملاً؛ استخدم Selectors محددة أو `useShallow` لمنع إعادة الرسم عند تحديثات `10 Hz`.
- **القوائم > 50 عنصراً:** إلزامي استخدام `TanStack Virtual` (لا رسم DOM لآلاف الصفوف).
- **الرسوم اللحظية (شريط الأجزاء + منحنى السرعة):** تُرسم على `<canvas>` مع `requestAnimationFrame` و`devicePixelRatio` — ممنوع تحديث مئات عناصر DOM في الثانية.
- **الأرقام المتغيرة (السرعة، النسبة، المتبقي):** إلزامي `tabular-nums` لمنع اهتزاز الأعمدة بصرياً.
- **ميزانية الحزمة الإنتاجية:** حزمة الواجهة المضغوطة (`apps/desktop/ui/dist/assets`) **< `200 KiB`**, وحزمتا الإضافة غير المضغوطتين (`chrome-mv3` و`firefox-mv3`) كل منهما **< `200 KiB`** (مفروضة في CI و`scripts/verify-installers.ps1`).

### 3.3 قواعد الـ RTL والتدويل وإتاحة الوصول (i18n & A11y)
- **CSS Logical Properties إلزامية 100% (في كل ملفات `.css` و`.ts`/`.tsx` وShadow DOM — بدون Tailwind):**
  - ✅ استخدم: `margin-inline-start`, `margin-inline-end`, `padding-inline-start`, `padding-inline-end`, `inset-inline-start`, `inset-inline-end`, `border-inline-start`, `border-start-start-radius`, `text-align: start`.
  - ❌ ممنوع: `margin-left`, `margin-right`, `padding-left`, `padding-right`, `left`, `right`, `text-align: left`, `text-align: right` — مفروضة آلياً في `pnpm lint` عبر قاعدة ESLint **`vortex-rtl/no-physical-directions`** (لـ TSX وvanilla DOM) + الفاحص **`scripts/check-css-logical.mjs`** (لـ `100%` من ملفات `.css` ونصوص Shadow CSS).
- **عناصر تبقى LTR دائماً حتى في الواجهة العربية:** الروابط (URLs)، مسارات الملفات، أكواد الأخطاء (`VTX-*`)، الهاشات (`SHA-256`/`BLAKE3`)، و`trace_id` — تُغلّف بـ `dir="ltr"` مع عزل ثنائي الاتجاه (`unicode-bidi: isolate`).
- **لا نصوص ثابتة (Hardcoded Strings):** كل نص مرئي يمر عبر `i18next` (`apps/desktop/ui/src/shared/i18n/locales/{en,ar}.ts` و`extension/src/lib/i18n.ts`) مع اللغة الإنجليزية `"en"` LTR افتراضياً وصيغ الجمع العربية الكاملة في `"ar"` RTL.
- **WCAG 2.2 AA:** كل زر أيقوني يحمل `aria-label`، تباين `>= 4.5:1` متحقق آلياً في `packages/design-tokens`، التركيز واضح بـ `focus-visible`، والتنقل الكامل متاح بلوحة المفاتيح.

### 3.4 قواعد إضافة المتصفح (Chromium MV3 & Firefox MV3 Hygiene)
- لا تعتمد على متغيرات الذاكرة في Service Worker أو Event Page للبقاء بعد الخمول — أعد ترطيب الحالة من `chrome.storage.session` (`extension/src/lib/session-hydration.ts`) ولا تخزّن أي كوكيز فيها إطلاقاً (`TH-08`/`TH-28`).
- **التحقق الصارم من المرسل (`TH-33`):** ارفض أي رسالة لا تطابق `sender.id === chrome.runtime.id` والأصل الصحيح (`chrome-extension://<id>/` على Chromium أو `moz-extension://<uuid>/` على Firefox — `extension/src/lib/sender-guard.ts`).
- **Chromium MV3 (`chrome-mv3`):** اربط الالتقاط بـ **`chrome.downloads.onDeterminingFilename`** وأرجع `true` لتأخير `suggest()` داخل `SafeSuggestGuard` (`<= 2.0s`) — **ممنوع استدعاء `downloads.pause()` أبداً** (حتى لا يغلق مقبس TCP ويحترق التوكن أحادي الاستخدام). ادمج الكوكيز العادية مع CHIPS (`partitionKey: { topLevelSite }`) لحظة التسليم فقط.
- **Firefox MV3 (`firefox-mv3` — `P2-T12`):** استخدم **`browser.webRequest.onHeadersReceived`** الحاجب (`["blocking", "responseHeaders"]`) في `extension/src/lib/firefox-capture.ts` (المُزال تلقائياً بـ Tree-Shaking من `chrome-mv3` عبر `import.meta.env.BROWSER === "firefox"`) فوق Event Page (`background.scripts`)، وقيّد `com.vortex.bridge.firefox.json` بـ **`"allowed_extensions": ["vortex@vortex-dm.org"]`** (وبدون `"allowed_origins"` الذي يرفضه Firefox).
- **العزل والحقن الآمن (`TH-13`):** كل عنصر يُحقن في صفحة الويب (كبسولة الفيديو العائمة في `extension/src/lib/video-pill/`) يجب عزله داخل **Closed Shadow DOM** بدون `.innerHTML` وبـ `event.isTrusted === true` لكل إجراء تفاعلي، وإخفاؤه عند ملء الشاشة أو PiP أو السكون.

---

## 4. معايير الاختبار (Testing Standards)

1. **نمط الاختبار:** **Arrange – Act – Assert (AAA)** بأسماء تصف السلوك: `resume_fails_with_resource_changed_when_etag_differs`.
2. **حتمية 100% (Zero Flakiness):** ممنوع `std::thread::sleep` أو الاعتماد على الإنترنت الحقيقي في اختبارات Unit/Integration. استخدم `FakeClock` و`tools/test-lab` المحلي (الذي يغطي `100%` من مسارات HTTP/1.1 و`spawn_h2()` في `self_test.rs`) ونقاط `#[cfg(feature = "failpoints")]` المعزولة عن إصدار الإنتاج.
3. **الخصائص الرياضية (`proptest`):** إلزامية لـ `RangeSet`، `SegmentationPolicy`، `FilenameSanitizer`، `RedactedUrl`، `QueueSchedule`، و`DomainTrie`.
4. **اختبار مسارات الخطأ وحقن الأعطال:** كل كود خطأ في `VTX-*` (`29/29`) يجب أن يكون له اختبار يثبت إنتاجه ومعالجته.
5. **العتبات الإلزامية (مفروضة في `just test-cov` و`.github/workflows/ci.yml` بـ `--all-features`):**
   - تغطية كل من `vortex-error` و`vortex-domain` و`vortex-engine` **≥ 90%**.
   - تغطية جميع الـ **`14` production crates/binaries** مجتمعةً (`vortex-error`, `vortex-observability`, `vortex-domain`, `vortex-application`, `vortex-engine`, `vortex-net`, `vortex-proto-ftp`, `vortex-media`, `vortex-storage`, `vortex-io`, `vortex-ipc`, `vortex-platform`, `vortex-bridge`, `vortex-desktop`) **≥ 75%**.
   - نجاح اختبارات `zero_leakage` و`mvp_budgets` و`verify-gpl-compliance.ps1` و`vortex-arch-check` في كل PR.

---

## 5. Git، الفروع، ومراجعة الكود (Google Code Review Rubric)

### 5.1 Trunk-Based Development + Conventional Commits
- فرع `main` محمي وقابل للإصدار دائماً؛ فروع العمل قصيرة العمر (< 2 يوم).
- صيغة الـ Commit الإلزامية:
  `<type>(<scope>): <concise imperative summary>`
  الأنواع: `feat`, `fix`, `perf`, `refactor`, `test`, `docs`, `ci`, `chore`, `security`.
  مثال: `feat(engine): add work-stealing dynamic segmentation`

### 5.2 قائمة مراجعة الكود (Code Review Checklist)
لا يُدمج أي PR قبل التحقق من:
- [ ] **التصميم والمعمارية والحجم:** هل الكود في الطبقة الصحيحة؟ هل يحترم Ports & Adapters وسقف `<= 650` Prod LOC (`vortex-arch-check`)؟
- [ ] **الصحة والحالات الحدية:** ماذا يحدث عند حجم 0، ملف > 4GB، اسم عربي، انقطاع الشبكة، امتلاء القرص، أو الإلغاء في منتصف العملية؟
- [ ] **الأخطاء والسجلات:** هل الأخطاء مصنّفة ضمن أكواد `VTX-*` الـ `29`؟ هل الأسرار محجوبة؟ هل `trace_id` ممرر؟
- [ ] **التزامن والأداء:** هل القنوات محدودة (Bounded)؟ هل يوجد Blocking داخل Async؟ هل يوجد تخصيص ذاكرة غير ضروري في المسار الساخن؟
- [ ] **الأمان:** هل كل مدخل خارجي مُتحقق منه؟ هل يوجد خطر Path Traversal / SSRF / UNC / XSS / Argument Injection؟
- [ ] **الاختبارات والتوثيق:** هل تغطي الاختبارات السلوك الجديد ومسارات الفشل؟ هل تم تحديث جميع ملفات `.md` المتأثرة و`rustdoc`؟

---

## 6. سياسة الترخيص والاعتماديات (Licensing Policy)

- **ترخيص Vortex الرسمي:** **`GPL-3.0-or-later`** (GNU General Public License v3.0 or later) — يضمن حقوق المؤلف الأصلية وحماية براءات الاختراع، ويفرض قانونياً أن يبقى Vortex وأي نسخة معدّلة أو مشتقة منه **مجانية ومفتوحة المصدر للأبد**.
  - **ملاحظة التوزيع على macOS / Safari (Phase 4):** يُوزَّع تطبيق macOS مباشرةً كحزمة موقّعة وموثّقة من Apple (**Notarized `.dmg` + Homebrew Cask**) خارج متجر Mac App Store (متوافق 100% مع `GPL-3.0-or-later`). كما يُرخّص مجلد الإضافة الرقيق `extension/` بـ **`MPL-2.0 OR GPL-3.0-or-later`** (`extension/LICENSE`).
  - **أدوات الوسائط المُدارة عند الطلب (`FFmpeg` / `yt-dlp`):** تُنزَّل **On-Demand فقط** (خارج المثبّت الأساسي للحفاظ على `< 15 MiB`) مع تحقق مزدوج (**توقيع `Ed25519` بمفتاح عام مثبّت غير صفري + بصمة `SHA-256`**)، ويجب أن تكون نسخة FFmpeg مبنية حصراً بـ `--enable-gpl --enable-version3` و**بدون أي `--enable-nonfree`** مع إشعارات `GPLv3` / `LAME (LGPLv2.1)` / `Opus (BSD-3)` وحزم CCS، ومفحوصة آلياً في CI عبر `tools/ffmpeg-min-build/verify-gpl-compliance.ps1`.
- **الاعتماديات المسموحة (مفروضة بـ `deny.toml` مع `all-features = true`, `yanked = "deny"`, `unsound = "all"`, `unused-allowed-license = "deny"`, `allow-wildcard-paths = false`):**
  - ✅ قائمة `deny.toml` المسموحة والمطابقة بدقة لـ `Cargo.lock`: `MIT`, `Apache-2.0`, `Apache-2.0 WITH LLVM-exception`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `MPL-2.0`, `Zlib`, `BSL-1.0`, `Unicode-3.0`, `CC0-1.0`, `GPL-3.0-or-later` *(كما تُعد `LGPL-3.0-or-later` متوافقة قانونياً عند الحاجة مع تفعيل `unused-allowed-license = "deny"`)*.
  - ❌ ممنوع تلقائياً: **`openssl-sys`**, **`OpenSSL`**, **`CDLA-Permissive-2.0`**, **`GPL-2.0-only`**, **`AGPL`**, **`SSPL`**, وأي ترخيص تجاري مغلق أو غير محدد.
- **مراجعة أي اعتمادية جديدة:** لا تُضاف Crate أو حزمة npm جديدة قبل تبرير الحاجة وفحص صيانتها وحجمها وأمانها (`cargo deny check advisories licenses bans sources`, `cargo audit --deny warnings`, `pnpm audit --audit-level=moderate`).
