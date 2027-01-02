# ADR-022: استقرار السرعة القصوى بالكتابة المزدوجة غير المتزامنة، التثبيت الخلفي غير الحاجب، والعقود طويلة الأمد مع `BBRv3 PROBE_CRUISE`

- **Status:** Accepted & Implemented (`Phase 1.8 / v0.1.1` + Waves 2/3/5 ✅)
- **Date:** 2026-11-27 (Updated: 2027-01-02)
- **Extends:** [ADR-007](./0007-positional-writes-no-assembling.md), [ADR-008](./0008-sqlite-wal-crash-safe-checkpoint.md), [ADR-009](./0009-dynamic-segmentation-endgame-aimd.md), [ADR-021](./0021-ultra-high-throughput-iocp-and-adaptive-transport.md)

## Context

أثبت الاختبار الميداني لإصدار `v0.1.0` (`Phase 1.7`) وصول Vortex بنجاح إلى ذروة السقف الفيزيائي للخط (`20–21 MB/s` مطابقة لذروة IDM)، إلا أن منحنى السرعة أظهر **تذبذباً دورياً متكرراً (Sawtooth Oscillation: `12 → 21 → 18 → 12 MB/s`)** بدلاً من خط أفقي ثابت. كشف التشريح الجنائي للكود 5 أسباب متراكبة:
1. استدعاء `execute_durable_checkpoint(...).await` بشكل مباشر داخل حلقة `DownloadActor` كل `20s` مع استحواذ `SparseFileSink::flush_durable` على قفل الكتابة الحصري `inner.write()` طوال مدة `FlushFileBuffers` لتفريغ `~420 MiB` دفعة واحدة (`200ms–1.5s` توقف شامل لكل العمال والواجهة).
2. انتظار كل عامل لانتهاء `flush_coalesced_slab(...).await` بشكل متزامن داخل حلقة قراءة الـ Socket عند كل شريحة `2 MiB` وعند نهاية كل عقد.
3. قصر مدة العقد في HTTP/1.1 (`TARGET_CHUNK_DURATION_SECS = 3.0s`) وتزامن إطلاق العمال مما يخلق تجديدات متزامنة للـ Range كل `3s` مع فجوة RTT، دون استباق للتيار التالي في HTTP/2.
4. عدم وجود تراجع فوري عند الإشباع (`Saturation Rollback`) في `AdaptiveConcurrencyController` مما يؤدي إلى مطاردة عدد الاتصالات (Sawtooth Hunting)، واعتماد المتحكم على قراءات RTT متقادمة غير ملسّاة تُؤخذ فقط عند فتح/إغلاق العقود، وعدم عزل عناوين CDN Edge البطيئة أثناء النقل.
5. اعتماد عدّاد السرعة المعروض على `EWMA τ_fast = 1.5s` الحساس لنبضات `TCP ACK` اللحظية.

## Decision Drivers

- تحقيق **منحنى سرعة أفقي ثابت (`CV < 8%`)** عند السقف الفيزيائي الحقيقي للخط دون قفزات وهبوطات دورية.
- القضاء التام (`0.0 ms`) على توقفات `DownloadActor` والعمال أثناء نقاط التثبيت الدورية مع **عدم المساس بـ `100%` من ضمانات `ADR-008` (Zero-Corruption)** وإزالة حالات الـ Deadlock والـ Livelock في حلقة الجلسة (`worker/session.rs` — `C2-015`/`C2-030`).
- الحفاظ على ميزانية الذاكرة عبر ميزانية عملية عالمية مشتركة **`EngineWriteBudget` (`32 MiB`)** فوق `AlignedSlabPool` (وليس Semaphore منفصلاً لكل تحميل — `C2-038`)، و`< 45–60 MiB` في الخمول، وحماية الخوادم المقيدة (`Pixeldrain`)، وجميع الطبقات الأمنية `TH-01` → `TH-33`.

## Considered Options

1. **إعادة الهندسة الشاملة لثبات التدفق (الخيار المعتمد — `Phase 1.8 / v0.1.1` والمحصَّن في `Waves 2–3`):**
   - **تثبيت خلفي غير حاجب باللقطة الزمنية (`AbortOnDrop` `CheckpointCoordinator` في `crates/vortex-engine/src/worker/checkpoint.rs`):** استخدام `FileSink::flush_durable_fenced(..., concurrent = true)` بقفل قراءة مشترك `RwLock::read()` مع تسييج حقبة رتيبة (`S_bg <= S_final`) على `.vortex.meta` (وإبقاء `RwLock::write()` الحصري لـ `Pause`/`Shutdown`/`Finalize` وإلغاء `abort_and_fence_for_cancel` فوراً عند `Cancel`) بإيقاع تفريغ مكيّف يحترم `cfg.checkpoint_interval_secs` (الافتراضي **`20s`**, النطاق **`5..=120s`** دون قيد `10s` اصطناعي وفق `C2-035`) أو عند بلوغ **`128 MiB` متسخة (بحد أدنى `4s`)** — ملتزماً حرفياً بترتيب `ADR-008` (`FlushFileBuffers` ← `.vortex.meta` ← `SQLite COMMIT`).
   - **أنبوب كتابة غير متزامن مزدوج المخازن لكل عامل (`depth = 2`) فوق `IocpDispatcher` و`AlignedSlabPool`:** فصل إرسال شرائح `2 MiB` المحاذاة لـ `4 KiB` (`Bytes::from_owner`) للقرص عبر `IocpDispatcher` محكومةً بـ **`EngineWriteBudget` العالمية (`32 MiB`)** مع استمرار قراءة الشبكة فوراً في الشريحة الثانية وفصل مؤشر القرص (`ActiveSegment::cursor`) عن تقدم العقد الشبكي (`advance_active_lease`).
   - **عقود طويلة مُزاحة الطور + استباق `HTTP/2` عند `85%`:** رفع مدة العقد إلى `12s` (HTTP/1.1 مع معامل طور حتمي $\phi(w) \in [0.72, 1.28]$) وإلى `25s` (HTTP/2 بنوافذ `16/64 MiB` مع **`.adaptive_window(false)`** لمنع طمس النوافذ في `hyper 1.13`) مع استباق `AbortOnDrop` لفتح تيار العقد التالي عند `85%` مقيّداً بـ `effective_hard_cap` (`C2-037`).
   - **متحكم `BBRv3 PROBE_CRUISE` + مسح RTT حي كل `500ms` + عزل Edge IP البطيء:** مسح `WSAIoctl(SIO_TCP_INFO)` ذرياً عبر seqlock كل `500ms` مع مرشح Kathleen Nichols **`WindowedMinFilter` بمدة `60s` كاملة** (`C3-011`) وتنعيم `RTT_ewma` ($\alpha = 0.25$)، وتراجع فوري عند فشل التوسع في تحقيق مكسب `≥ +5%` مع قفل `SteadyCruise` لـ `30s`، وعزل أي Edge IP يقل عن `25%` من الوسيط محروساً بوجود `observed_distinct_ips >= 2` (لمنع العزل الذاتي لمضيف ذي IP وحيد — `C2-025`).
   - **مقدّر `SlidingWindowSpeed` (`2.5s` Ring Buffer):** عرض سرعة حقيقي وناعم بـ `O(1)` وصفر تخصيص ذاكرة، مع إبقاء `DualHorizonEwma` (`τ_slow = 8s`) لحساب ETA.
2. **تمويه عدّاد السرعة بمرشّح تنعيم طويل (`τ = 10s`) دون إصلاح الاختناقات الحقيقية:**
   - **مرفوض قاطعاً** — يخفي الأعراض بصرياً فقط ويُبقي توقفات القرص وتجديدات العقود المتزامنة تلتهم `15–25%` من زمن التحميل الفعلي!
3. **إلغاء `FlushFileBuffers` الدوري والاعتماد على الـ Flush عند الانتهاء فقط:**
   - **مرفوض قاطعاً** — يكسر ضمان `ADR-008` ويعرّض التحميلات الطويلة للتلف الصامت عند انقطاع الكهرباء أو BSOD.

## Decision

اعتماد **الخيار (1)** بالكامل وتنفيذه في **`Phase 1.8` (`v0.1.1`)** وتحصينه في **`Waves 2–3`** وفق المواصفة المرجعية [Steady-Line-Rate-And-Zero-Stall-Spec.md](../Steady-Line-Rate-And-Zero-Stall-Spec.md).

## Consequences

- **إيجابيات:** خط سرعة أفقي مستقر عند أقصى قدرة فعلية للخط (`CV < 8%`)، صفر تجميد أثناء الـ Checkpoint، احترام أمين لإعداد `checkpoint_interval_secs` (`20s` افتراضياً / `5..=120s` + تفريغ مبكر عند `128 MiB/4s`) مع بقاء التلف مستحيلاً (`0%`)، إلغاء فجوة تجديد العقود على HTTP/2 (`0.0 ms`) وتقليلها على HTTP/1.1 بـ `75%`، وتوقف مطاردة الاتصالات على الخطوط المشبعة.
- **سلبيات ومقايضات:** تعقيد هندسي مضبوط في تنسيق طابور الكتابات المزدوج واستباق تيار HTTP/2، مُحتوى بالكامل باختبارات `proptest` وتفريغ حتمي (`drain_inflight_writes`) عند `Pause`/`Cancel`/الأخطاء، ومحدود عالمياً على مستوى العملية بـ **`EngineWriteBudget` (`32 MiB`)** فلا يتجاوز ميزانية الذاكرة.
- **التحقق والفرض:** حزمة اختبارات `crates/vortex-engine/tests/{steady_line_rate,r2_t06_remediation_harness,r2_t07_remediation_harness}.rs` + `vortex-domain` `proptest` + وظيفة `mvp-budgets` في `.github/workflows/ci.yml` (`tools/bench/tests/mvp_budgets.rs`) تفرض آلياً: (أ) `CV < 8%` على مسار `/aggregate-cap`، (ب) استمرار `write_at` و`rate_ticker` خلال تأخير الـ Flush بدون livelock/deadlock مع بقاء `ADR-008` و`#[cfg(feature = "failpoints")]` و`100×` crash-torture خضراء، (ج) تداخل `depth = 2` ومشاركة `EngineWriteBudget` العالمية، (د) `H2 85%` prefetch مقيّداً بـ `hard_cap` وبـ `.adaptive_window(false)`، (هـ) تراجع `BBRv3` + `60s WindowedMinFilter` وعزل Edge IP متعدد العناوين فقط، (و) عدم تراجع `Pixeldrain` و`Brave E2E` وميزانيات الأداء والأحجام.
