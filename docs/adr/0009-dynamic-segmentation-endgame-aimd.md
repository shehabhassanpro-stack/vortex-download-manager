# ADR-009: التقسيم الهجين بالعقود التكيّفية (Keep-Alive) + End-Game + BBR/Gradient2 Concurrency

- **Status:** Accepted & Implemented
- **Date:** 2026-11-25 (Updated: 2027-01-02)
- **Extended by:** [ADR-021](./0021-ultra-high-throughput-iocp-and-adaptive-transport.md), [ADR-022](./0022-zero-stall-pipelined-io-and-steady-line-rate.md)

## Context
1. في HTTP/1.1، تقليص استجابة مفتوحة (`Range: bytes=start-`) يجبر العميل على إغلاق مقبس TCP وخسارة **Keep-Alive**.
2. التقسيم الثابت يسبب Tail Latency ("التعليق عند 99%").
3. زيادة عدد الاتصالات بلا وعي بزمن الاستجابة تسبب **Bufferbloat** (ارتفاع الـ Ping بشدة) أو حظر `429`.

## Decision Drivers
- استغلال ≥ 95% من سعة الخط مع الحفاظ 100% على HTTP/1.1 Keep-Alive وTLS Session Resumption.
- القضاء التام على تعليق آخر 1%، وعدم رفع الـ Ping أثناء التصفح والألعاب.

## Considered Options
1. **الخوارزمية المركّبة الهجينة:**
   - **Probe مفتوح (`bytes=0-`)** لاتصال #1، بينما تطلب اتصالات HTTP/1.1 الإضافية **عقوداً محددة الطول تكيّفية** فتحافظ على Keep-Alive وتتيح **Work Stealing** مجانياً عند حدود القطع؛ وفي HTTP/2 نلغي الذيل بـ `RST_STREAM` (ولاحقاً `STOP_SENDING` لـ HTTP/3 في `Phase 3`).
   - **End-Game Hedged Requests** لآخر ≤ 2% عند بطء اتصال عن 30% من الوسيط.
   - **متحكم توازي مستوحى من Google BBRv3 وNetflix Gradient2 + AIMD:** يوازن بين السرعة $\hat{V}$ وتدرّج التأخير $g = \text{RTT}_{\min}/\text{RTT}_{\text{ewma}}$ لمنع Bufferbloat، مع قياس الـ RTT مباشرة من نواة النظام بالميكروثانية عبر **`WSAIoctl(SIO_TCP_INFO)`** (`TCP_INFO_v1` ثم رجوع لـ `v0`، مغذّياً مرشح Kathleen Nichols **`WindowedMinFilter` بمدة `60s` كاملة** — بعد إصلاح `C3-002`/`C3-011`) للاتصالات المباشرة، و`quinn::Connection::rtt()` لـ HTTP/3 `(Phase 3)`، و`WindowedMinFilter` لزمن استجابة البروتوكول عند العمل خلف بروكسي.
2. **تنصيف مفتوح ساذج + عدد اتصالات ثابت** — يهدر مصافحات TCP+TLS ويسبب Bufferbloat أو حظر الخادم.

## Decision
اعتماد **التقسيم الهجين بالعقود التكيّفية (`2–64 MiB`) + Work Stealing + End-Game + BBRv3/Gradient2 Concurrency**، مع تعزيز جدول الإقلاع في `Phase 1.6` بالخفض السلس غير القاتل للتوازي (`Non-Fatal Concurrency Step-Down`) لحماية الخوادم المقيدة مثل `Pixeldrain` ([Host-Resilience-And-Contract-Integrity-Spec.md](../Host-Resilience-And-Contract-Integrity-Spec.md))، واستكماله في `Phase 1.7` + `Wave 3` وفق [ADR-021](./0021-ultra-high-throughput-iocp-and-adaptive-transport.md) و[Ultra-High-Throughput-Engine-Spec.md](../Ultra-High-Throughput-Engine-Spec.md) عبر: ① قصر خفض التوازي الدائم على `403`/`429`/`503` فقط دون `NetConnectionLost` العابر، ② ترقية الكاش إلى `SmartHostProfileCache` (`Half-Open Probe` + `proven_optimal_workers`)، ③ تفاوض `ALPN: ["h2", "http/1.1"]` بنوافذ H2 ضخمة (`16/64 MiB`) مع **`.adaptive_window(false)`** صراحةً (لمنع طمس `hyper 1.13` للنوافذ إلى `65,535 B` — `C3-004`) + `Multi-IP CDN Striping`، ④ إطلاق `BBR/Gradient2 Auto-Scaler (1..32)` و`End-Game Hedged Requests` و`Lock-Free AtomicU64 Cursors`، وضبطه لثبات الخط المستقيم في `Phase 1.8` + `Wave 2` وفق [ADR-022](./0022-zero-stall-pipelined-io-and-steady-line-rate.md) و[Steady-Line-Rate-And-Zero-Stall-Spec.md](../Steady-Line-Rate-And-Zero-Stall-Spec.md) عبر: عقود طويلة مُزاحة الطور (`12s` H1.1 / `25s` H2 + استباق `85%` مقيد بـ `effective_hard_cap` و`AbortOnDrop`)، وتراجع `BBRv3 PROBE_CRUISE` عند الإشباع (`< +5%` ← قفل `30s`) مع مسح `WSAIoctl` حي كل `500ms` و`60s WindowedMinFilter` و`RttEwma` وعزل Edge IP البطيء بحارس تعدد العناوين (`observed_distinct_ips >= 2`) ومقدّر `2.5s SlidingWindowSpeed`.

## Consequences
- **إيجابيات:** سرعة قصوى، صفر مصافحات TLS مهدرة، ping منخفض ومستقر، وتفوق علمي وهندسي واضح على IDM وaria2.
- **سلبيات ومقايضات:** يتطلب تتبع $\text{RTT}_{\min}$ (`60s WindowedMinFilter`) وEWMA بدقة (مغطى بوحدات `vortex-domain/src/concurrency/*` و`segmentation/*`).
- **التحقق والفرض:** اختبارات `proptest` + اختبارات `tools/test-lab` (`steady_line_rate.rs`, `host_resilience_and_security.rs`) + حزم `tools/bench` Criterion (`engine_hot_paths`) للتحقق من إعادة استخدام Keep-Alive ونوافذ H2 `16/64 MiB` وعدم تضخم RTT.
