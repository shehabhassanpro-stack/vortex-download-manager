# ⚡🛡️ Vortex Download Manager — مواصفة مرونة الخوادم الواقعية، التدرج الذكي للاتصالات، وتكامل العقود الآلي
**(Real-World Host Resilience, Paced Slow-Start Concurrency & Zero-Drift IPC Contract Integrity Spec)**

> **الإصدار:** `2.0 (Post-Wave-5 Hardened — Phase 1.6 ✅، مُوسَّعة ومُرقّاة عبر Phase 1.7–1.8 وWaves 1–4)` — **الحالة:** **مكتملة ومُنفّذة بالكامل ✅**
> **المرجعية الهندسية:** معايير هندسة الشبكات والموثوقية في **Google (TCP Slow-Start / BBRv3 / Chromium Net Stack)** و**Envoy Proxy (Outlier Detection)** و**Netflix (Adaptive Concurrency Limits)** و**Stripe / Tauri (Contract-First Typegen)**.
> **المراجع المرتبطة:** [Vortex-Architecture-Design.md](./Vortex-Architecture-Design.md) (§8.2, §8.3, §8.5, §11.2, §23.2, §30.1) · [Protocol-Spec.md](./Protocol-Spec.md) (§2.2) · [Cybersecurity-Layers-And-Misuse-Prevention-Spec.md](./Cybersecurity-Layers-And-Misuse-Prevention-Spec.md) · [Ultra-High-Throughput-Engine-Spec.md](./Ultra-High-Throughput-Engine-Spec.md) · [Steady-Line-Rate-And-Zero-Stall-Spec.md](./Steady-Line-Rate-And-Zero-Stall-Spec.md) · [ADR-009](./adr/0009-dynamic-segmentation-endgame-aimd.md) · [ADR-015](./adr/0015-error-taxonomy-zero-panic.md) · [ADR-021](./adr/0021-ultra-high-throughput-iocp-and-adaptive-transport.md) · [ADR-022](./adr/0022-zero-stall-pipelined-io-and-steady-line-rate.md)

---

## 1. التشخيص الجنائي الدقيق للحادثة الواقعية (Forensic Post-Mortem: `pixeldrain.com` Incident)

أثناء الاختبار العملي لنسخة ما بعد `Phase 1.5` لتحميل ملف فعلي (`BT_The_Manor_0.31.4.zip` بحجم `1,117,448,674` بايت ≈ `1.12 GB` عشري / `1.04 GiB` ثنائي) من موقع الاستضافة الشهير **`pixeldrain.com`** (`https://pixeldrain.com/u/8nHKszgt` ← `https://pixeldrain.com/api/file/8nHKszgt?download`)، وقع خطآن متزامنان (`Trace ID: 01a21a47-a3c6-7172-b955-429ab22ae17e`):
1. توقّف التحميل فوراً عند `0%` بحالة **`NeedsAttention (VTX-RES-002: HTTP 403 link expired or forbidden)`**.
2. انهيار لوحة التقدم الجانبية (`LiveInspectorDrawer`) برسالة حمراء من `FeatureErrorBoundary`:
   `Cannot read properties of undefined (reading 'map')`.

الفحص الجنائي لقاعدة البيانات الفعلية (`vortex.db`) وسجلي `core.jsonl` و`core-flight-recorder.jsonl` كشف **الجذور الهندسية الحقيقية الكاملة** لكلتا المشكلتين:

### 1.1 الجذر الأول: هجوم القطيع المفاجئ (`8-Socket Cold Burst`) وقتل التحميل بسبب فشل اتصال فرعي واحد
بمراجعة الطوابع الزمنية بالميلي ثانية في `core-flight-recorder.jsonl` عند `23:55:07.100Z`:
1. **نجاح الاستكشاف الأول (`Worker #1`):** طلب `probe_and_stream` نجح فعلاً بحالة `206 Partial Content` وحجم `1,117,448,674` بايت مع دعم `Accept-Ranges: bytes`، وكان الاتصال الأول مفتوحاً وسليماً وجاهزاً لضخ البيانات!
2. **اندفاع `7` اتصالات باردة في نفس الميلي ثانية (`Simultaneous Cold Dial Burst`):** فور ضغط المستخدم على تأكيد التحميل، أطلق `DownloadActor` (تاريخياً في `worker.rs` — now split under `worker/session.rs`) سبعة اتصالات إضافية (`worker_id: 2..8`) **دفعة واحدة في اللحظة الزمنية ذاتها (`t = 0ms`)**!
3. **فشل استئناف جلسات TLS 1.3 وبصمة `ALPN: None`:**
   - أظهر سجل `rustls` داخل الصندوق الأسود حرفياً: `Not resuming` و`ALPN protocol is None` على جميع المقابس السبعة!
   - **لماذا `Not resuming`؟** لأن فتح `7` اتصالات متزامنة قبل اكتمال أول مصافحة واستلام تذكرة `TLS 1.3 NewSessionTicket` (أو عدم مشاركة نفس مثيل مخزن الجلسات بين `probe` و`workers`) يجبر كل اتصال على مصافحة تشفيرية كاملة باردة في نفس اللحظة.
   - **لماذا `ALPN: None`؟** لأن طبقة الشبكة قبل `Phase 1.6` (حالياً `crates/vortex-net/src/connector/dial.rs`) لم تكن تضبط `tls_config.alpn_protocols`، وهو سلوك شاذ تلتقطه أنظمة الحماية على الـ CDNs كعميل آلي (Bot Scraper) لأن كل المتصفحات الحقيقية تُعلن `ALPN` دائماً!
4. **سياسة الخوادم المجانية ومراكز التحميل (`Per-IP Concurrency Policing`):**
   - مواقع استضافة الملفات الشهيرة (`Pixeldrain`, `MediaFire`, `GoFile`, `1Fichier`, `Google Drive`, `HuggingFace`, `Mega`, وبوابات `Cloudflare WAF`) تحدّ صراحةً عدد الاتصالات المتزامنة لكل عنوان IP في الحسابات المجانية (عادةً اتصال واحد أو اتصالان كحد أقصى، أو ترفض فتح 8 مقابس في 1ms).
   - لذلك ردّ `pixeldrain.com` على `worker_id: 4` بكود **`HTTP 403 Forbidden`**.
5. **الخطأ القاتل في آلة إدارة العمال (`Single-Worker 403 Assassinating Healthy Download`):**
   - تاريخياً في `worker.rs` (مفكّك حالياً تحت `crates/vortex-engine/src/worker/{session,scaling}.rs`)، صُنِّف أي رد `403` من أي عامل كخطأ قاتل على مستوى التحميل بالكامل (`fatal_worker_err = Some(error); workers_cancel.cancel(); break;`)!
   - النتيجة الكارثية: فشل العامل رقم `#4` (الزائد عن حاجة الخادم أصلاً!) قام **بقتل العامل رقم `#1` السليم المفتوح** وإجهاض ملف الـ `1.12 GB` بالكامل بدلاً من الاكتفاء بعدد الاتصالات التي قبلها الخادم!
6. **تجاهل جسم رسالة الخطأ (`Blind 403 Mapping`):**
   - سابقاً في `crates/vortex-net/src/client/` (حالياً `error_classify.rs`)، حُوِّل كل كود `403` أو `410` أعمى إلى `FetchError::LinkExpired` دون قراءة جسم الرد (حيث يرسل Pixeldrain مثلاً JSON صريحاً مثل `{"success":false,"value":"file_rate_limited_captcha_required"}` أو رسالة تجاوز عدد الاتصالات!).

### 1.2 الجذر الثاني: انحراف العقد بين Rust وTypeScript (`ApiError` Schema Drift & Swallowed Specta Export)
1. **اختلاف تسمية الحقول (`snake_case` مقابل `camelCase`):**
   - سابقاً في `crates/vortex-error/src/api_error.rs`، هُيكل `ApiError` بـ `#[derive(Serialize, Deserialize)]` الافتراضي بدون `#[serde(rename_all = "camelCase")]`، فأرسل عبر القناة C الحقول بصيغة `snake_case` بينما استوردت الواجهة عقد القناة A بصيغة `camelCase`.
2. **ابتلاع فشل التوليد الآلي بصمت (`Silent Error Swallowing in Test`):**
   - سابقاً في `apps/desktop/src-tauri/src/commands/mod.rs` (قبل تفكيك `commands.rs`)، ابتلع الاختبار `export_specta_typescript_bindings_to_ui` خطأ تصدير أعداد `u64`/`usize` بـ `let _ =` مما ترك `generated.ts` فارغاً — وقد حُلَّ جذرياً باعتماد غلافي **`SafeJsUint`/`SafeJsInt`** (`vortex-error/src/safe_int.rs`, بحد `2^53 - 1`) وإزالة `let _ =` نهائياً!
3. **النتيجة التاريخية آنذاك:** عندما استلم `VtxErrorCard.tsx` الكائن الحقيقي من Rust قبل `Phase 1.6`، كانت `error.suggestedActions` تساوي `undefined`، فانهار استدعاء `.map(...)` داخل `LiveInspectorDrawer`!

---

## 2. الحلول الخوارزمية والمعمارية العالمية المعتمدة (Big-Tech Grade Architecture)

راجعنا جميع الحلول الممكنة، واستبعدنا الحلول الترقيعية السطحية، واعتمدنا **منظومة حلول متكاملة من 4 ركائز هندسية عالمية** *(بدأت كتصميم `Phase 1.6` ورُقّيت في `Phase 1.7`/`1.8` و`Waves 1–4` كما هو موضح بوضوح أدناه)*:

```mermaid
flowchart TD
    P["1. Warm Probe Stream (Worker #1 at t=0ms, TLS 1.3 Ticket + ALPN h2/http1.1)"] --> S1["2. Smart Staggered Launch (Wave 1: >=16 KiB -> W2 probe; Known Fast Host -> instant burst)"]
    S1 --> Check{"Did new worker get 206 OK & deliver bytes?"}
    Check -->|"Yes"| Ramp["Parallel Wave + BBRv3 PROBE_CRUISE Auto-Scaler (1..32 Workers)"]
    Check -->|"No: Explicit 403 / 429 / 503 while >=1 healthy worker flows"| StepDown["3. Non-Fatal Concurrency Step-Down (429 -> AIMD; 403/Quota -> hard_cap)!"]
    StepDown --> Reclaim["Reclaim unwritten lease [cursor, end) back to SegmentMap"]
    Reclaim --> Ceiling["Lock effective_max_workers & Cache in SmartHostProfileCache (vortex-engine, TTL 30m)"]
    Ceiling --> Done["Healthy Worker(s) complete 100% of file seamlessly (SelfHealed)!"]
    Check -->|"No: ALL workers == 0 healthy"| Classify["4. Bounded <=8 KiB gzip/deflate Error-Body & XML/Header Classifier"]
    Classify --> Action["Accurate UX: Quota/CAPTCHA vs Clock Skew vs True Link Expired"]
```

### 2.1 الركيزة الأولى: التدرج الذكي للاتصالات وتذخير تذاكر TLS 1.3 (`Paced Slow-Start` ➔ `Smart Staggered Launch`)
مستوحى مباشرةً من خوارزمية **TCP Slow-Start (RFC 5681)** ومجدول المقابس في **Chromium Network Service**:

1. **مشاركة مخزن الجلسات والـ DNS عبر المحرك (`Shared Transport Context`):**
   - يشترك `probe_and_stream` وجميع عمال `DownloadActor` في مثيل `HttpByteSource` واحد يضم `rustls::client::Resumption::in_memory_sessions(256)` (`crates/vortex-net/src/connector/dial.rs`).
   - **تطور `ALPN`:** ضبطت `Phase 1.6` تاريخياً `alpn_protocols = ["http/1.1"]` لمعالجة `ALPN: None`، ثم رُقّيت في `Phase 1.7` (`ADR-021`) إلى **`alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()]`** (مع تراجع تلقائي وتذكر للمضيفين الذين يدعمون `http/1.1` فقط عبر `H2PoolState::mark_h1_only`).
2. **تطور جدول الإطلاق المتدرج:**
   - **التصميم التاريخي في `Phase 1.6` (استُبدل في `Phase 1.7`):** كان يُطلق العمال بتدرج أُسّي `1 → 2 → 4 → 8` بفاصل `150ms` ثم `200–250ms` لكل موجة.
   - **التنفيذ الحي الحالي (`Phase 1.7–1.8` في `crates/vortex-engine/src/worker/{session,scaling_plan}.rs`):**
     - **مضيف معروف وسريع في `SmartHostProfileCache` (`proven_optimal_workers = Some(K)` بلا `hard_cap`):** ينطلق فوراً بدفعة متوازية من `min(K, 8)` اتصالات في `t = 0ms`.
     - **مضيف جديد غير معروف:** يبدأ `Worker #1` في `t = 0ms` من الدفق الدافئ، وفور وصول `>= 16 KiB` (`SLOW_START_WAVE1_MIN_BYTES`) بعد `>= 10ms` يُطلق **`Worker #2` فقط** كحارس استطلاع؛ وفور نجاح `Worker #2` بـ `206 Partial Content` تنطلق بقية الدفعة الأولية بالتوازي ويستلم متحكم **`BBRv3 PROBE_CRUISE`** التوسع التكيّفي (`1..=32`).

### 2.2 الركيزة الثانية: الخفض السلس غير القاتل للتوازي واسترداد العقود (`Non-Fatal Concurrency Step-Down & Lease Reclamation`)
مستوحى من **Envoy Outlier Detection** ومبدأ **Graceful Degradation** في الأنظمة الموزعة عالية الاعتمادية:

1. **البديهية الذهبية للمحرك (`The Forward-Progress Survival Invariant`):**
   > **طالما يوجد اتصال نشط واحد على الأقل (`healthy_streaming_workers >= 1`) يحقق تقدماً فعلياً في كتابة البايتات، يُحظر قطعياً إلغاء التحميل بسبب رفض صريح (`403` أو `429` أو `503`) على أي اتصال ثانوي إضافي (`worker_id > 1`)!**
2. **بروتوكول استرداد العقد الذري (`Atomic Unwritten Lease Reclamation`):**
   - عندما يفشل العامل الإضافي $w_k$ عند الموضع $\text{cursor}_k \in [\text{start}_k, \text{end}_k)$، يُحرَّر المدى غير المكتوب $[\text{cursor}_k, \text{end}_k)$ فوراً عبر `SegmentMap::abort_and_reclaim_worker(worker_id)` ليلتقطه العامل السليم تلقائياً بصفر فقدان وبصفر تداخل (مُثبت بـ `proptest`).
   - **قاعدة التصنيف الصارمة (`Phase 1.7` + `Wave 2` `C2-024`):**
     - **يُمنع قطعياً** إدراج `NetConnectionLost` العابر ضمن خفض التوازي أو تسميم الكاش.
     - ردود **`HTTP 429` (`NetRateLimited`)** تغذّي **`AdaptiveConcurrencyController::AimdBackoff`** في `crates/vortex-engine/src/worker/scaling.rs` دون قفل دائم للتوسع، بينما ردود الرفض الصريح للتوازي (`403` / `ResConcurrencyCapped` / `ResQuotaOrCaptcha`) تقفل `hard_cap` وتُسجَّل في الكاش مع استكشاف ناعم (`Half-Open Probe` بعد `5 دقائق`).
3. **ذاكرة قدرات النطاق (`SmartHostProfileCache` في `crates/vortex-engine/src/host_capability/`):**
   - يحتفظ **`SmartHostProfileCache`** حصراً داخل **`crates/vortex-engine/src/host_capability/`** (سعة LRU `512` نطاقاً، `TTL = 30 min`) بسجل `hard_cap`, `half_open_probe_after_ms`, `proven_optimal_workers`, و`prefers_h2` لكل مضيف، ويسجّل الحدث التشخيصي الهادئ **`VTX-RES-005` (`Recoverability::SelfHealed`)** دون إزعاج المستخدم.

### 2.3 الركيزة الثالثة: المصنّف الذكي المحدود لأجسام ردود الخطأ (`Bounded <= 8 KiB Sanitized HTTP Error Classifier`)
عندما تفشل **جميع** الاتصالات النشطة (`healthy_streaming_workers == 0`) بكود غير `2xx`:
1. يقرأ `crates/vortex-net/src/error_classify.rs` أول **`8,192` بايت كحد أقصى (`MAX_ERROR_BODY_SNIFF_BYTES = 8 * 1024`)** خلال مهلة `500ms`، ويفك ضغط `gzip` / `x-gzip` / `deflate` بسقف صارم `<= 8 KiB` (مقاوم لقنابل الضغط `TH-27`) مع تطهير محارف التحكم (`C3-014`).
2. يُصنّف الخطأ بدقة جراحية عبر مصفوفة القواعد التالية:

| إشارات الترويسات / جسم الرد (أول `≤ 8 KiB` بعد فك الضغط المحدود) | التصنيف الدقيق (`ErrorCode`) | السلوك ورسالة المستخدم الواضحة |
|---|---|---|
| `worker_id > 1` مع وجود عامل نشط سليم (أو نص `too_many_connections` / `simultaneous connection` / `concurrent connection`) | **`VTX-RES-005`** (`SelfHealed` — `ResConcurrencyCapped`) | خفض تلقائي صامت لعدد الاتصالات إلى السقف المقبول وإكمال التحميل بدون انقطاع! |
| Pixeldrain `file_rate_limited_captcha_required`، أو Cloudflare `cf-mitigated`، أو رسائل `quota exceeded` / `bandwidth limit` / `captcha` | **`VTX-RES-006`** (`UserActionRequired` — `ResQuotaOrCaptcha`) | رسالة صريحة مع إجراء `OpenReferrerInBrowser` و`Retry` (التزام صارم بـ `ADR-011`: لا محاولة آلية لتجاوز CAPTCHA). |
| رد XML مهيكل يحتوي `<Code>RequestTimeTooSkewed</Code>` (بلا إيجابيات كاذبة في HTML) أو فرق `\|HTTP Date - Local UTC\| > 5 min` مع كود `403` | **`VTX-AUTH-002`** (`UserActionRequired` — `AuthClockSkew`) | رسالة دقيقة مع إجراء `SyncSystemClock` و`Retry`. |
| كود `429` أو `5xx` مع ترويسة `Retry-After` قابلة للتحليل | **`VTX-NET-004`** / **`VTX-NET-002`** (`Transient`) | انتظار دقيق لمدة `Retry-After` + Decorrelated Jitter ثم استئناف تلقائي من آخر بايت. |
| كود `403` / `410` بعد استبعاد الحالات أعلاه (انتهاء صلاحية توكن الرابط فعلياً) | **`VTX-RES-002`** (`UserActionRequired` — `ResLinkExpired`) | الانتقال لـ `NeedsAttention` مع إجراء `RefreshLink` و`OpenReferrerInBrowser`. |

### 2.4 الركيزة الرابعة: تكامل العقود الآلي بنسبة `100%` ومنع انهيار الواجهة (`Zero-Drift Contract Integrity`)
لمنع تكرار خطأ `LiveInspectorDrawer` أو أي انحراف مستقبلي بين Rust وTypeScript نهائياً:

1. **توحيد التمثيل السلكي لـ `ApiError` عبر القناتين A وC (`Canonical Tagged camelCase Wire Contract`):**
   - في `crates/vortex-error/src/api_error.rs` و`codes.rs` (بالتطابق الكامل مع `packages/protocol/src/index.ts` و`crates/vortex-ipc/src/json_bridge/*` الموثّقين في [Protocol-Spec.md](./Protocol-Spec.md) §2.2 و[Vortex-Architecture-Design.md](./Vortex-Architecture-Design.md) §23.2 و§30.1):
     - يُسلسل `ApiError` بـ `#[serde(rename_all = "camelCase")]` وحقول خاصة محقّقة الثوابت، مع تمثيل **`Recoverability` داخلي الوسم الموحّد**:
       `{ "kind": "Transient", "retryAfterMs"?: number }` (`skip_serializing_if = "Option::is_none"` — بدون حقل `retryAfterMs` علوي منفصل!) | `{ "kind": "UserActionRequired" }` | `{ "kind": "Permanent" }` | `{ "kind": "SelfHealed" }` | `{ "kind": "IsolatedBug" }`.
     - بهذا تصبح القناة A (`Extension ↔ Bridge`) والقناة C (`Desktop UI ↔ Core`) متطابقتين بنسبة **100%** في أسماء الحقول وأنواعها!
2. **أعداد آمنة `SafeJsUint`/`SafeJsInt` وبوابة `AssertExact` وقت الترجمة وCI (`Mandatory Codegen Gate`):**
   - تُمرَّر جميع حقول `u64`/`i64` العابرة لـ `tauri-specta` عبر غلافي **`SafeJsUint`** و**`SafeJsInt`** (`crates/vortex-error/src/safe_int.rs`, بحد آمن رياضياً `2^53 - 1 = 9,007,199,254,740,991` ≈ `8 PiB` يرفض القيم الزائدة عند الفك والتسلسل).
   - يتحقق اختبار `export_specta_typescript_bindings_to_ui` الإلزامي + `git diff --exit-code apps/desktop/ui/src/bindings/generated.ts` في CI من انعدام أي انحراف، بينما تفرض ملفات **`apps/desktop/ui/src/bindings/errors.ts`** (المُعاد تصديرها في `client.ts`) و**`contracts.test.ts`** تطابقاً ثنائي الاتجاه وقت الترجمة عبر:
     ```ts
     const _assertErrorCode: AssertExact<ProtocolErrorCode, G.ErrorCode> = true;
     const _assertRecoverability: AssertExact<WireRecoverability<ProtocolRecoverability>, G.Recoverability> = true;
     const _assertApiError: AssertExact<WireApiError, G.ApiError> = true;
     ```
     بحيث يفشل `tsc --noEmit` فوراً عند أي انحراف بين `generated.ts` و`@vortex/protocol`!
3. **التطبيع الدفاعي عند حدود الواجهة (`Zero-Throw Boundary Normalizer`):**
   - توفر `normalizeApiError(raw: unknown): ApiError` في `apps/desktop/ui/src/bindings/errors.ts` (مع اختبارات `errorNormalizer.test.ts`) تطبيعاً آمناً وحجباً للاسرار وتضمن دائماً مصفوفة `suggestedActions` صالحة وكائن `messageParams` سليم قبل وصول أي خطأ إلى `VtxErrorCard.tsx` أو `LiveInspectorDrawer.tsx`.

---

## 3. مصفوفة التحقق والاختبارات الإلزامية (Verified ✅)

1. **اختبار محاكاة `Pixeldrain` والخوادم المقيدة للتوازي في `tools/test-lab`:**
   - مسار `/concurrency-capped/{max_streams}/{size}` يقبل حتى `max_streams` اتصالات متزامنة بـ `206` ويرفض الإضافية بـ `403`؛ يُكمل Vortex الملف بنسبة `100%` وتطابق `SHA-256` دون انتقال إلى `NeedsAttention`.
2. **اختبار استئناف تذاكر TLS 1.3 والإعلان عن `ALPN: ["h2", "http/1.1"]`:**
   - اختبارات تكامل تتحقق من تفاوض `ALPN` ومشاركة مخزن جلسات TLS 1.3 والرجوع السلس إلى `http/1.1` عند غياب `h2`.
3. **اختبار مصنّف أجسام الأخطاء (`crates/vortex-net/src/error_classify.rs`):**
   - التحقق من فك ضغط `gzip`/`deflate` المحدود بـ `8 KiB` والتمييز الدقيق بين `VTX-RES-005`, `VTX-RES-006`, `VTX-AUTH-002` (XML-scoped), و`VTX-RES-002`.
4. **اختبار بوابة تكامل العقود (`Specta + AssertExact + UI Error Card`):**
   - فشل `tsc --noEmit` وCI فوراً عند أي انحراف بين Rust و`generated.ts` و`@vortex/protocol`، واجتياز اختبارات `contracts.test.ts` و`errorNormalizer.test.ts` و`errorCard.test.tsx` و`inspector.test.tsx` بالعربية (RTL) والإنجليزية (LTR)!
