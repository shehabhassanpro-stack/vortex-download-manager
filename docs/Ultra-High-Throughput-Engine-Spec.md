# ⚡🚀 Vortex Download Manager — مواصفة محرك السرعة القصوى ونزع اختناقات الشبكة والقرص
**(Ultra-High-Throughput Engine, Zero-Bottleneck Overlapped IOCP I/O & Adaptive BBR/HTTP2 Acceleration Spec)**

> **الإصدار:** `2.0 (Post-Wave-5 Hardened)` — **المرحلة:** `Phase 1.7` (**مكتملة ومُحصَّنة بالكامل ✅ عبر `Phase 1.8` و`Waves 2–3` و`Wave 5`**)
> **الامتداد اللاحق لثبات السرعة (`Phase 1.8` / `v0.1.1`):** لإزالة التذبذب الدوري (`12 → 21 → 18 MB/s`) الناتج عن قفل الـ Checkpoint وعقود الـ `3s` والكتابة المتزامنة والانتقال لخط سرعة أفقي ثابت (`CV < 8%`)، راجع المواصفة المكملة [Steady-Line-Rate-And-Zero-Stall-Spec.md](./Steady-Line-Rate-And-Zero-Stall-Spec.md) و[ADR-022](./adr/0022-zero-stall-pipelined-io-and-steady-line-rate.md).
> **الهدف القياسي:** الوصول إلى **`98–100%` من السقف الفيزيائي الحقيقي** لخط الإنترنت والخادم (`min(ISP Bandwidth, Server/CDN Egress, Disk Write Throughput)`) عبر **جميع المواقع** — بدءاً من الخوادم المقيدة باتصال واحد (`Pixeldrain`) وحتى شبكات الـ CDN العملاقة (`GitHub`, `Cloudflare`, `Fastly`, `Akamai`, `Microsoft`, `Google`) والخوادم التي تفرض خنقاً لكل اتصال — مع الحفاظ على **`100%` من الطبقات الأمنية (`TH-26` → `TH-33`) بـ `0%` ضريبة أداء**.
> **المرجعية العلمية والصناعية:** **Google BBR / "The Tail at Scale" (Dean & Barroso)** · **Netflix Adaptive Concurrency Limits (Gradient2)** · **Steam Multi-CDN Striping & Coalesced IOCP I/O** · **AWS CRT S3 Transfer Manager** · **Cloudflare Pingora / RFC 9113 High-BDP HTTP/2**.
> **المراجع المرتبطة:** [Vortex-Architecture-Design.md](./Vortex-Architecture-Design.md) (§8, §10, §11, §12) · [Host-Resilience-And-Contract-Integrity-Spec.md](./Host-Resilience-And-Contract-Integrity-Spec.md) · [Cybersecurity-Layers-And-Misuse-Prevention-Spec.md](./Cybersecurity-Layers-And-Misuse-Prevention-Spec.md) · [Steady-Line-Rate-And-Zero-Stall-Spec.md](./Steady-Line-Rate-And-Zero-Stall-Spec.md) · [ADR-007](./adr/0007-positional-writes-no-assembling.md) · [ADR-009](./adr/0009-dynamic-segmentation-endgame-aimd.md) · [ADR-021](./adr/0021-ultra-high-throughput-iocp-and-adaptive-transport.md) · [ADR-022](./adr/0022-zero-stall-pipelined-io-and-steady-line-rate.md)

---

## 1. السياق التاريخي: التشخيص الجنائي لاختناقات `Phase 1.6` (تمت معالجتها بالكامل ✅)

بعد التحقق الميداني لنسخة `Phase 1.6`، نجحت حماية الخوادم المقيدة للتوازي (`pixeldrain.com`) بنسبة `100%`، لكن الاختبار العملي كشف **7 اختناقات متراكمة** في المسار الساخن (`vortex-net` ← `vortex-engine` ← `vortex-io`) تم تفكيكها ومعالجتها جذرياً في `Phase 1.7`–`1.8` و`Waves 2–3`:

| # | الاختناق التاريخي (ما قبل `Phase 1.7`) والوحدات الحالية بعد التفكيك | الأثر الذي عُولج |
|---|---|---|
| **B1** | **خنق قراءة الشبكة بـ `max_buf_size(64 KiB)`** *(عُولج في `crates/vortex-net/src/connector/dial.rs` و`mod.rs`)* | فصل `HTTP1_READ_BUF_BYTES = 512 KiB` عن `.max_header_size(64 KiB)` + `.max_headers(100)`. |
| **B2** | **تسميم ذاكرة قدرات المضيف عند أي تذبذب شبكة عابر** *(عُولج في `crates/vortex-engine/src/worker/scaling.rs` و`host_capability/`)* | إخراج `ErrorCode::NetConnectionLost` نهائياً من منطق خفض التوازي وتوجيه `429` إلى `AimdBackoff`. |
| **B3** | **التدرج التسلسلي البطيء (`1→2→4→8`) وهدر دفق `Range: bytes=0-`** *(عُولج في `crates/vortex-engine/src/worker/{session,scaling_plan,range_loop}.rs` و`crates/vortex-net/src/probe_pump.rs`)* | استبدال الإطلاق المتسلسل بـ `Smart Staggered Launch` وتقييد `BufferedProbeStream` بـ `16 MiB` Semaphore + قص `stop_offset` الدقيق. |
| **B4** | **قصر التفاوض على `ALPN: http/1.1` فقط** *(عُولج في `crates/vortex-net/src/connector/{dial,h2_pool}.rs`)* | تفعيل `ALPN: ["h2", "http/1.1"]` مع نوافذ H2 عالية الـ BDP (`16/64 MiB`, `.adaptive_window(false)`). |
| **B5** | **تدمير تجميع القرص + `spawn_blocking` لكل `16 KiB`** *(عُولج في `crates/vortex-io/src/{sink,iocp,slab}.rs` و`crates/vortex-engine/src/worker/io_pipeline.rs`)* | استبداله بـ `Per-Worker 2 MiB` من `AlignedSlabPool` (`4 KiB`-aligned) + Win32 `IocpDispatcher` الحقيقي (`CreateIoCompletionPort` + `GetQueuedCompletionStatusEx`) + `EngineWriteBudget` عالمي `32 MiB`. |
| **B6** | **تنافس الأقفال على `shared_map` ودوران `15ms`** *(عُولج في `crates/vortex-engine/src/worker/{tracker,range_loop,session}.rs`)* | استبداله بـ `WorkerLiveTracker` (seqlock محاذي لـ `64 B`) و`work_notify` حدثي و`RATE_TICK_INTERVAL_MS = 100ms` (`10 Hz`). |
| **B7** | **الاتصال بـ IP واحد + عقد `3s` جامد + غياب `BBR` و`End-Game`** *(عُولج في `crates/vortex-net/src/connector/`, `crates/vortex-domain/src/{segmentation/lease,concurrency/*}.rs`, `crates/vortex-engine/src/worker/{scaling,endgame}.rs`)* | تفعيل `Multi-IP CDN Striping`, عقود `12s`/`25s` مُزاحة الطور، `BBRv3 PROBE_CRUISE`, و`End-Game Hedged Requests`. |

---

## 2. المعمارية المستهدفة المنفّذة: 6 محاور لسرعة قصوى بمستوى Steam / 1–10 Gbps

```mermaid
flowchart LR
    subgraph NET["1. Multi-IP High-BDP Transport (vortex-net)"]
        DNS["Multi-IP CDN Striping (Round-Robin + Multi-IP Slow-Edge Quarantine)"]
        PROTO["ALPN h2 + http/1.1 · 512 KiB Read Buf · H2 16/64 MiB (.adaptive_window(false))"]
        SEC1["Zero-Overhead TH-26 SSRF/Rebind + TH-27 64 KiB Header/Trailer & Over-Delivery Guard"]
    end

    subgraph ENG["2. Event-Driven Adaptive Engine (vortex-engine)"]
        PROF["SmartHostProfileCache (proven_concurrency + hard_cap + Half-Open Probe)"]
        BBR["BBRv3 PROBE_CRUISE + 60s WindowedMinFilter (WSAIoctl SIO_TCP_INFO, 1..32 Workers)"]
        ENDG["64B Seqlock Trackers + 12s/25s Staggered Leases + Victim-Cancelling End-Game Hedging"]
    end

    subgraph IO["3. Zero-Bottleneck Parallel Disk I/O (vortex-io)"]
        COAL["Per-Worker 2 MiB 4KiB-Aligned AlignedSlabPool (Bytes::from_owner, 0 Steady Heap Allocs)"]
        BWB["Process-Global EngineWriteBudget Semaphore (32 MiB default, up to 64 MiB)"]
        IOCP["Dedicated Win32 IocpDispatcher (CreateIoCompletionPort + GetQueuedCompletionStatusEx)"]
    end

    NET --> ENG --> IO
```

---

### 2.1 المحور الأول: مسار قرص بلا اختناقات (`AlignedSlabPool` + `IocpDispatcher` + `EngineWriteBudget`)

1. **مخزن تجميع مستقل ومحاذي لكل عامل (`AlignedSlabPool` في `crates/vortex-io/src/slab.rs`):**
   - يحصل كل `Worker` على شريحة **`2 MiB` (`WORKER_COALESCE_BYTES = 2 * 1024 * 1024`) محاذية لـ `4 KiB`** عبر `WriteSlabPort` (`AlignedWriteSlabMut`)، وعند الامتلاء أو نهاية العقد تُجمَّد بصفر نسخ عبر **`Bytes::from_owner(AlignedSlabOwner)`** فتعود تلقائياً للمجمع وتُحرّر تصريحها فور إسقاط `Bytes` (`0` تخصيصات Heap في الحالة المستقرة!).
   - **النتيجة الرياضية المباشرة:** ارتفاع نسبة التجميع إلى **`100%`**، وانخفاض استدعاءات `WriteFile` وفحوصات `WdFilter.sys` بنسبة **`> 99%`** (`~512` استدعاء/GB بدلاً من `~65,536`).
2. **موجه IOCP حقيقي للكتابة الموضعية المتوازية (`IocpDispatcher` في `crates/vortex-io/src/iocp.rs` و`sink.rs`):**
   - يفتح `SparseFileSink` مقبض `.vortex` عبر `fs_guard` بـ **`FILE_FLAG_OVERLAPPED | FILE_FLAG_OPEN_REPARSE_POINT`** + `GetFinalPathNameByHandleW` (`TH-29`)، ويربطه بمنفذ **`CreateIoCompletionPort`** يخدمه خيط مخصص `vortex-io-iocp` يعمل بـ **`GetQueuedCompletionStatusEx(64)`** فوق كتل `#[repr(C)]` `IocpIoOp` مثبتة على الـ Heap (آمنة 100% ضد إلغاء `Future`، وبصفر `spawn_blocking` لكل كتلة!).
   - تُدار نقاط التثبيت المتينة عبر `AbortOnDrop` **`CheckpointCoordinator`** (`ADR-008` + `ADR-022` في `crates/vortex-engine/src/worker/checkpoint.rs`) بتفريغ خلفي غير حاجب عبر `RwLock::read()` عند `>= 128 MiB` (بعد `min(4s, T_cfg)`) أو عند `cfg.checkpoint_interval_secs` (الافتراضي **`20s`**، قابل للضبط ضمن `5..=120s`)، مع حاجز حصري `RwLock::write()` عند `Pause`/`Shutdown`/`Finalize`.
3. **ضغط عكسي عالمي على مستوى العملية (`Process-Global EngineWriteBudget`):**
   - `AlignedSlabPool` (بـ `16 × 2 MiB = 32 MiB` افتراضياً، قابل للضبط حتى `32 × 2 MiB = 64 MiB`) و`EngineContext::write_budget` (`32 MiB` احتياطي) مشتركان **على مستوى العملية بالكامل** بين جميع التحميلات المتزامنة (وليس لكل جلسة منفردة!) — مما يمنع تضخم الذاكرة وانهيار نافذة TCP معاً.

---

### 2.2 المحور الثاني: فك اختناق الشبكة + `HTTP/2` عالي الـ BDP (`Decoupled Read Buffer` + `High-BDP HTTP/2`)

1. **فصل حد ترويسات HTTP (`TH-27`) عن مخزن قراءة البيانات (`512 KiB`):**
   - في `crates/vortex-net/src/connector/dial.rs` و`mod.rs`:
     - رفع مخزن قراءة HTTP/1.1 إلى **`HTTP1_READ_BUF_BYTES = 512 KiB`** مع تفعيل **`.max_header_size(64 * 1024)`** و**`.max_headers(100)`** أصالةً على `http1::Builder`.
     - فرض نفس سقف الـ `64 KiB` / `100` ترويسة على استجابات الـ Response وعلى **Chunked Trailers** داخل `HyperBodyStream` (`crates/vortex-net/src/streams.rs`) مع حارس `Over-Delivery` (`VTX-NET-005`) و`max_header_list_size(64 KiB)` في HTTP/2!
2. **دعم `HTTP/2` الأصيل بمضاعفة نوافذ التدفق (`High-BDP HTTP/2` — `crates/vortex-net/src/connector/h2_pool.rs`):**
   - ضبط `tls_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()]` مع تذكر المضيفين ذوي `http/1.1` فقط (`H1_ONLY_ORIGIN_TTL = 300s`) و`GOAWAY` failover تلقائي (`MAX_POOLED_FAILOVER_RETRIES = 2`).
   - ضبط `hyper::client::conn::http2::Builder` (`configure_high_bdp_h2_builder`):
     - `.initial_stream_window_size(16 * 1024 * 1024)` (`16 MiB` لكل تيار — يشبع خط `1 Gbps` حتى `RTT = 128ms`!)
     - `.initial_connection_window_size(64 * 1024 * 1024)` (`64 MiB` للاتصال الكلي!)
     - **`.adaptive_window(false)` (إلزامي!):** **تحذير هندسي حرج (`C3-004`):** في `hyper 1.13` / `h2`، استدعاء `adaptive_window` بقيمة `true` **يمسح ويُعيد ضبط** كلٍّ من `initial_stream_window_size` و`initial_connection_window_size` إلى **`65,535 B`** فقط! تعطيلها الصريح بـ `.adaptive_window(false)` هو الذي يضمن إرسال نوافذ `16 MiB / 64 MiB` الكاملة من أول إطار `SETTINGS` / `WINDOW_UPDATE`!
     - `.max_frame_size(Some(64 * 1024))` (`64 KiB` frames) و`.max_header_list_size(64 * 1024)` (`TH-27`).
   - **إدارة اتصالات H2 المجمّعة (`Multi-Connection H2`):** حتى `8` اتصالات TCP+TLS+H2 مستقلة لكل `(OriginKey, enforce_public_ip)` مع حارس `Http2StreamLease` (RAII) ودمج الاتصال البارد (`single_flight_lock`) وإلغاء نظيف عبر `RST_STREAM`.

---

### 2.3 المحور الثالث: التوازي التكيّفي الذكي (`BBRv3 / Gradient2 + AIMD Auto-Scaling`) و`SmartHostProfileCache`

1. **فصل قاطع بين "رفض التوازي الصريح" و"تذبذب الشبكة العابر" (`crates/vortex-engine/src/worker/scaling.rs`):**
   - `ErrorCode::NetConnectionLost` **لا** يخفض التوازي ولا يمسّ `SmartHostProfileCache`.
   - `ErrorCode::NetRateLimited (429)` يغذّي **`AdaptiveConcurrencyController::AimdBackoff`** دون قفل دائم.
   - `ErrorCode::ResLinkExpired (403)` / `ResConcurrencyCapped` / `ResQuotaOrCaptcha` على عامل ثانوي (`worker_id > 1`) تقفل `hard_cap` وتسترد العقد ذرياً دون التأثير على العمال السليمين.
2. **ملف قدرات المضيف (`SmartHostProfileCache` في `crates/vortex-engine/src/host_capability/`):**
   - LRU بسعة `512` مضيفاً و`TTL = 30 min` يحفظ `hard_cap`, `half_open_probe_after_ms` (`5 min`), `proven_optimal_workers`, و`prefers_h2`.
3. **إطلاق ذكي بلا تأخير تسلسلي (`Smart Staggered Launch`):**
   - **مضيف معروف وسريع (`proven_optimal_workers = Some(K)` بدون `hard_cap`):** ينطلق فوراً بدفعة متوازية من `min(K, 8)` اتصالات في `t = 0ms`.
   - **مضيف جديد غير معروف:** `Worker #1` في `t = 0ms` ← عند `>= 16 KiB` و`>= 10ms` ينطلق `Worker #2` فقط كحارس استطلاع ← فور نجاح `Worker #2` بـ `206` تنطلق بقية الدفعة الأولية بالتوازي!
4. **متحكم التوسع الديناميكي (`BBRv3 PROBE_CRUISE / Gradient2 + AIMD` — `1..=32` اتصالاً):**
   - يقيّم المحرك كل `1.5s` مستنداً إلى `WSAIoctl(SIO_TCP_INFO)` + مرشح **`60s` Kathleen Nichols `WindowedMinFilter`** (`crates/vortex-domain/src/concurrency/min_filter.rs`) و`RttEwma` ($\alpha = 0.25$) مع تقاعد ذري CAS (`try_claim_retirement_slot`) يمنع انهيار العمال:
     $$g_t = \frac{\text{RTT}_{\min}}{\text{RTT}_{\text{ewma}, t}} \in (0, 1], \qquad U(N) = \hat{V}(N) \cdot \sqrt{g_t}$$
   - يتوسع عند $g_t \ge 0.80$ ونمو فعلي، ويتراجع فور الإشباع إلى `SteadyCruise` لمدة `30s` (راجع [Steady-Line-Rate-And-Zero-Stall-Spec.md](./Steady-Line-Rate-And-Zero-Stall-Spec.md) §2.4).

---

### 2.4 المحور الرابع: توزيع عناوين الـ CDN (`Multi-IP Striping`)، `BufferedProbeStream` المحدود، وتكيّف العقود

1. **توزيع الاتصالات على عناوين الـ Edge IPs المتعددة (`Multi-IP CDN Round-Robin Striping`):**
   - يوزّع `TransportPool` الاتصالات بالتناوب على كل عناوين الـ IP المحلولة المجتازة لحارس `TH-26` (`vortex_domain::is_forbidden_ssrf_ip`)، مع عزل عناوين الـ Edge البطيئة (`60s` TTL) بشرط وجود **`observed_distinct_ips.len() >= 2`** (منع العزل الذاتي لمضيف أحادي IP!).
2. **إلغاء إهدار البايتات المزدوجة في `probe_and_stream` (`BufferedProbeStream` في `crates/vortex-net/src/probe_pump.rs`):**
   - محكوم بـ **`Semaphore` صارم بسعة `16 MiB` (`PROBE_RAM_PUMP_MAX_BYTES`)** وتقطيع شرائح `<= 1 MiB` وحارس **`AbortOnDropHandle`** يوقف المضخة فوراً عند الإسقاط أو بلوغ `stop_at_offset`، مع قص استهلاكي دقيق عند `stop_offset` (`C3-007`)!
3. **التكيّف الفوري لحجم العقد (`crates/vortex-domain/src/segmentation/lease.rs`):**
   - يحسب كل عامل سرعته الأولية خلال `>= 250ms` / `>= 1 MiB` (`EARLY_SPEED_MIN_MS` / `EARLY_SPEED_MIN_BYTES`) ويضبط حجم العقد وفق البروتوكول (بدأت تاريخياً بـ `3.0s` في `Phase 1.7` ورُقّيت في `Phase 1.8` إلى **`12.0s` لـ HTTP/1.1** ضمن `[2 MiB, 64 MiB]` و**`25.0s` لـ HTTP/2** ضمن `[4 MiB, 64 MiB]` مع إزاحة طور $\phi(w) \in [0.72, 1.28]$!).

---

### 2.5 المحور الخامس: مسار ساخن خفيف التزامن (`Seqlock Trackers & Event-Driven Wake`) ووضع نهاية اللعبة (`End-Game`)

1. **إزالة تنافس `shared_map` ودوران الـ `15ms` (`crates/vortex-engine/src/worker/{tracker,range_loop,session}.rs`):**
   - يحتفظ كل عامل بـ `WorkerLiveTracker` محاذي لـ `64 B` (seqlock بلا أقفال)، وتستيقظ العمال الخاملة حدثياً عبر `work_notify` (صفر دوران polling!)، ويُبث التقدم كل `100ms` (`10 Hz` UI Projection) مع استهلاك معالج `< 5%` عند `1 Gbps`!
2. **وضع نهاية اللعبة (`End-Game Mode — Hedged Requests` في `crates/vortex-engine/src/worker/endgame.rs`):**
   - عند دخول آخر `2%` (أو `≤ 16 MiB`)، يطلق `DownloadActor` طلباً مُحاطاً مكرراً (بحد `MAX_CONCURRENT_HEDGES = 2`) للمدى المتبقي لدى العامل المتباطئ مع إلغاء الضحية فور الفوز وضمان الكتابة الأحادية وعزل أي Panic في مهمة الـ Hedge، مع تعطيله تلقائياً على الخوادم المقيدة (`hard_cap == Some(1)`).

---

### 2.6 المحور السادس: الحفاظ على جميع طبقات الأمان (`TH-26` → `TH-33`) بـ `0%` ضريبة أداء

| الضابط الأمني | كيف يعمل مع محرك السرعة القصوى بـ `0%` تكلفة في المسار الساخن |
|---|---|
| **`TH-26` (SSRF + Anti-DNS-Rebinding)** | يُفحص كل IP في قائمة `Multi-IP Striping` مرة واحدة لحظة `resolve_host_ips` قبل `TcpStream::connect` — صفر كلفة أثناء نقل البايتات. |
| **`TH-27` (Header-Bomb + Over-Delivery)** | سقف الترويسات `64 KiB` / `100` ترويسة يُفحص على الرؤوس فقط (مع `max_header_list_size(64 KiB)` في H2)، بينما مخزن القراءة `256–512 KiB` حر بالكامل! وفحص `Over-Delivery` مجرد مقارنة `u64` واحدة لكل كتلة `256 KiB` (`< 1 ns`). |
| **`TH-28` (Origin-Pinned DPAPI Secrets)** | فحص تطابق الأصل يحدث مرة واحدة عند بدء الجلسة فقط. |
| **`TH-29` (NTFS Anti-TOCTOU Reparse-Point)** | `FILE_FLAG_OPEN_REPARSE_POINT` + `GetFinalPathNameByHandleW` يعملان مرة واحدة عند فتح مقبض `FILE_FLAG_OVERLAPPED`، بينما الكتابات المتوازية تعمل مباشرةً على المقبض الموثّق! |
| **`TH-30` → `TH-33`** | فحص أول `512 B` و`RTLO` وحراس IPC و`WebView2` كلها خارج حلقة ضخ البايتات الساخنة (`0 ns` أثر على السرعة!). |

---

## 3. مصفوفة الاختبارات وميزانيات الأداء الإلزامية (`Phase 1.7` Verification Gate)

لا تُغلق `Phase 1.7` إلا بنجاح كافة المقاييس والاختبارات الآلية التالية بنسبة **100%**:

1. **توسيع `tools/test-lab` بمسارات ضغط سرعة واقعية:**
   - `/per-conn-cap/{bps}/{size}`: يقيّد كل اتصال منفرد بسرعة ثابتة (مثلاً `1 MiB/s`) مع دعم حتى `32` اتصالاً — يثبت أن `BBR/Gradient2 Auto-Scaler` يتوسع تلقائياً ويضاعف السرعة أضعافاً مضاعفة مقارنةً بالعدد الثابت!
   - `/transient-reset-once/{size}`: يقطع الاتصال الثاني بـ TCP RST مرة واحدة عابرة — يثبت أن `NetConnectionLost` **لا** يخفض التوازي إلى `1` ولا يسمم `SmartHostProfileCache`!
   - `/tail-straggler/{size}`: يُبطئ آخر جزء `2 MiB` على عامل واحد لـ `50 KiB/s` — يثبت أن `End-Game Hedged Requests` ينقذ التحميل وينهي الملف في جزء من الثانية بتطابق `SHA-256` `100%`!
   - خادم **HTTP/2 TLS** محلي داخل `test-lab` — يثبت تفاوض `ALPN: h2` بنوافذ `16/64 MiB`، ورفض `Header Bomb` (> 64 KiB)، والإلغاء النظيف عبر `RST_STREAM`، والرجوع السلس إلى `HTTP/1.1` عند غياب H2!
2. **اختبار عدّاد التجميع والقرص (`Disk Coalescing & Syscall Budget Test`):**
   - تحميل ملف `64 MiB` عبر `8` عمال متوازيين والتحقق الآلي أن متوسط حجم كل `WriteFile` لا يقل عن **`≥ 1.5 MiB`** وأن عدد استدعاءات الكتابة الكلي **`≤ 64` استدعاءً** (بدلاً من `~4,096` استدعاء سابقاً — تحسّن يفوق `60×`!).
3. **بوابة التحقق والميزانيات الحية (`Wave 5` Verified Gates ✅):**
   - `tools/test-lab/tests/self_test.rs`: تغطية **`35/35` مسار HTTP/1.1 + `3/3` مسارات `spawn_h2()` + H2-TLS** بصفر اعتماد على `sleep` الزمني العشوائي.
   - `tools/bench`: **`3` حزم Criterion (`7` مسارات ساخنة في `engine_hot_paths.rs`, `ipc_and_io.rs`, `observability_redaction.rs`)** + `tools/bench/tests/mvp_budgets.rs` تتحقق آلياً من `< 5%` CPU عند `1 Gbps`، وكفاءة `>= 95%`، وكتابة `20 GiB` Sparse مع `flush` حقيقي، وبصمات `Download` (`312 B < 320 B`) و`AppEvent` (`48 B <= 96 B`)، وحجم `vortex-bridge.exe` (`701.50 KiB` / `718 KB < 760 KB`)، وحزمة الواجهة (`176.06 KiB` gzip `< 200 KiB`)، و`chrome-mv3` (`194.27 KiB`) و`firefox-mv3` (`196.15 KiB`)، والمثبّتين (`NSIS 7.71 MiB` و`MSI 11.01 MiB < 15 MiB`).
   - استمرار نجاح اختبار `Pixeldrain` (`/concurrency-capped/1/8388608`)، وكافة اختبارات الأمان (`TH-01` → `TH-33`)، وتغطية `14` حزمة إنتاجية (`≥ 90%` لـ `error`/`domain`/`engine`)، وبوابة `vortex-arch-check` (`0` استثناء `<= 650` Prod LOC).
