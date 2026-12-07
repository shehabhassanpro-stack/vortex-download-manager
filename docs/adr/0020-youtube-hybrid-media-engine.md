# ADR-020: محرك YouTube والوسائط الهجين (v1.0 First-Class Media Pipeline)

- **Status:** Accepted & Implemented (`P2-T07` + `P2-T08a` + `P2-T08b` ✅)
- **Date:** 2026-11-25 (Updated: 2026-12-06)

## Context
تحميل الفيديوهات وقوائم التشغيل من YouTube ومنصات الفيديو العامة بجودات عالية (`4K/8K 60fps`، `1080p60`، وصوت `MP3/M4A` نقي، مع الترجمات والفصول) هو أحد أهم أسباب استخدام المستخدمين لمديري التحميل. IDM يتعثر كثيراً مع تدفقات يوتيوب المنفصلة (DASH Video + Audio) ومع خنق سرعة طلبات `GET` المفتوحة ومع التغييرات الأسبوعية في سكربتات يوتيوب.

## Decision Drivers
- تجربة مستخدم بضغطة واحدة أجمل وأسهل من IDM (كبسولة عائمة غير مشتتة + نافذة جودات واضحة).
- سرعة خارقة تتجاوز خنق يوتيوب لطلبات التحميل المفتوحة.
- مواكبة تغييرات يوتيوب المستمرة دون الحاجة لإصدار تحديث كامل لـ Vortex كل أسبوع.
- التزام قانوني وأمني صارم (صفر كسر DRM، وصفر ثغرات Command/Argument Injection).

## Considered Options
1. **المعمارية الهجينة ثلاثية المراحل في `vortex-media` (ضمن `v1.0`):**
   - **المرحلة 1 (الاستخراج المرن):** تشغيل محرك `yt-dlp` مُدار ومفحوص البصمة (`SHA-256`) بوضع `--dump-single-json --no-exec --no-config-locations --` لاستخراج روابط البث المباشرة والجودات والترجمات والفصول بأمان.
   - **المرحلة 2 (التسريع الفائق بـ Rust):** يتولى **محرك Vortex الأصلي** تحميل مسار الفيديو ومسار الصوت بالتوازي عبر **طلبات Range محدودة (`8–10 MiB` chunks)** — مما يتجاوز خنق سرعة يوتيوب على الطلبات المفتوحة ويستغل كامل سرعة الخط!
   - **المرحلة 3 (الدمج الفوري):** دمج الفيديو والصوت والترجمة والفصول عبر **`FFmpeg` Sidecar** بوضع `-c copy` (بدون إعادة ترميز = ثوانٍ معدودة).
2. **كتابة مستخرج YouTube يدوي بالكامل من الصفر بـ Rust** — ينكسر كل بضعة أسابيع عند تغيير يوتيوب لتشويش JavaScript ويستنزف وقت الفريق.
3. **ترك `yt-dlp` يحمّل بنفسه بدون محرك Vortex** — يفقد شريط الأجزاء، والجدولة، ومحدد السرعة الهرمي، وتكامل استكمال Vortex الموحد.

## Decision
اعتماد **المعمارية الهجينة ثلاثية المراحل** كميزة أساسية من الدرجة الأولى في **Phase 2 (`v1.0`)**، مع تحديث صامت وموقّع البصمة لمحرك الاستخراج، وحظر قاطع لأي محتوى محمي بـ DRM (`VTX-SEC-002`).

## Consequences
- **إيجابيات:** تفوق ساحق على IDM في الجودة (حتى 4K/8K AV1/VP9 + ترجمات + قوائم تشغيل) وفي السرعة والاعتمادية، مع بقاء المُثبّت الأساسي خفيفاً جداً (**< 15 MB**).
- **ضوابط الحجم والترخيص والأمان (`MediaToolchainManager`):**
  1. **التنزيل عند الطلب حصراً (On-Demand Only):** لا يُدمج `yt-dlp` ولا `ffmpeg` داخل مُثبّت Vortex الأساسي أبداً؛ يُنزَّلان عند أول تحميل فيديو (أو بخطوة اختيارية في Onboarding) إلى `%LOCALAPPDATA%\Vortex\toolchains\` بتوثيق مزدوج (**توقيع Ed25519 للمانيفست + بصمة SHA-256 للملفات**).
  2. **توافق ترخيص `GPL-3.0-or-later` وحجم مصغّر:** نعتمد بناء FFmpeg مصغّر خاص بـ Vortex (`tools/ffmpeg-min-build/`، ~12–15 MB فقط للدمج والصوت) مبني بـ `--enable-gpl --enable-version3` و**بدون أي إضافات `non-free`** (مثل `libfdk-aac`)، مع نشر وصفة البناء الكاملة التزاماً ببنود GPLv3.
- **التحقق والفرض:** اختبار أمني ضد Argument Injection (`TH-19`) + بوابة CI تتحقق أن حجم المُثبّت الأساسي < 15 MB + فحص التوقيع Ed25519 والـ SHA-256.

## Implementation Notes (`crates/vortex-media` — Shipped ✅)
- **هيكل الوحدات (`#![forbid(unsafe_code)]`، كل ملف جديد `<= 650` LOC):**
  - `manifest.rs` + `toolchain.rs` (`P2-T07`): `MediaToolchainManager` أحادي الطيران بتوقيع `Ed25519` مفصول قبل الشبكة، حماية `manifest_epoch` ضد التراجع، فحص رخص SPDX (`GPL-3.0-or-later` / `Unlicense` فقط)، حارس `TH-29` لنقاط إعادة التحليل، وإعادة فحص `verify_installed` قبل كل تشغيل + وصفة `tools/ffmpeg-min-build/`.
  - `models.rs` + `catalog.rs` + `cookies.rs` + `ytdlp.rs` + `muxer.rs` + `track_transfer.rs` + `orchestrator.rs` (`P2-T08a`): سقف `9 MiB` للطلبات (`YOUTUBE_RANGE_LEASE_CAP_BYTES` عبر `max_chunk_lease_bytes` في `vortex-domain`/`vortex-application`/`vortex-net`/`vortex-engine`)، تشغيل `yt-dlp` بلا Shell (`CREATE_NO_WINDOW` + `--no-exec --no-config-locations --ignore-config --`)، ملف الكوكيز المؤقت `EphemeralCookieFile` (صلاحيات المالك `TH-31` ومسح صفري عند `Drop`)، حارس مساحة القرص المسبق `2 * (S_video + S_audio) + 256 MiB` (`VolumeSpaceLedger` → `VTX-DISK-001`)، ودمج ذري عبر `FfmpegMuxer` (`-c copy` / `-movflags +faststart` أو `libmp3lame -q:a 0` مع `FFMETADATA1` وترجمات `en`/`ar`).
  - `hls.rs` + `hls_crypto.rs` + `dash.rs` + `dash_xml.rs` + `dash_segments.rs` + `stream_catalog.rs` + `segment_fetcher.rs` + `streaming.rs` (`P2-T08b`): محللات Rust أصلية لـ HLS (`.m3u8` Master/Media + `#EXT-X-MAP` + `#EXT-X-BYTERANGE`) وDASH (`.mpd` `BaseURL` / `SegmentList` / `SegmentTemplate` + `SegmentTimeline`) بسقوف `≤ 4 MiB` و`≤ 20,000` مقطع ورفض البث الحي، رفض فوري للـ DRM (`VTX-SEC-002`) قبل أي مقطع، فك تشفير `HLS AES-128-CBC` في الذاكرة حصراً عبر `AesKeyCache` (`Zeroizing<[u8; 16]>`) باستخدام RustCrypto `aes 0.9` / `cbc 0.2`، وتجميع متوازٍ محكوم (`1..=8` عمال) يغذّي `FfmpegMuxer` مباشرةً عبر `MediaDownloadOrchestrator::{inspect_stream_manifest, download_stream_profile}`.
