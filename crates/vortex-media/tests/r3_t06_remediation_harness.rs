//! Adversarial Media, Parser, Crypto & Concurrency Harness for `R3-T06`
//! (`C3-043`, `C3-044`, `C3-045`, `C3-046`, `C3-047`, `C3-048` & `W3-R3-18`..`W3-R3-21`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

use std::collections::BTreeMap;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Instant;

use aes::Aes128;
use bytes::Bytes;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockModeEncrypt, KeyIvInit};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;
use vortex_application::{
    AppResult, ByteSource, ByteStream, FileSinkFactory, ProbeOutcome, ResourceInfo,
    ResourceRequest, TransportMetrics,
};
use vortex_domain::{ByteRange, ResumeValidators};
use vortex_error::{ErrorCode, TraceId, VortexError};
use vortex_io::{AlignedSlabPool, SparseFileSinkFactory, VolumeSpaceManager};
use vortex_media::{
    AesKeyCache, DashAddressingPlan, DashLazyTemplateCursor, HlsPlaylist, MediaAuthContext,
    SegmentEncryption, SegmentSpec, SegmentTrackJob, TrackSegmentPlan, decrypt_aes128_cbc_in_place,
    download_segmented_track, parse_dash_mpd, parse_hls_playlist, resolve_hls_iv,
};
use zeroize::Zeroizing;

fn encrypt_aes128(plain: &[u8], key: &[u8; 16], iv: &[u8; 16]) -> Vec<u8> {
    let mut buf = vec![0_u8; plain.len() + 16];
    buf[..plain.len()].copy_from_slice(plain);
    let enc = cbc::Encryptor::<Aes128>::new_from_slices(key, iv).unwrap();
    let len = enc
        .encrypt_padded::<Pkcs7>(&mut buf, plain.len())
        .unwrap()
        .len();
    buf.truncate(len);
    buf
}

struct ChunkedStream {
    chunks: Vec<Bytes>,
    idx: usize,
}

impl ByteStream for ChunkedStream {
    fn poll_next_chunk(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<AppResult<Option<Bytes>>> {
        if self.idx < self.chunks.len() {
            let chunk = self.chunks[self.idx].clone();
            self.idx += 1;
            Poll::Ready(Ok(Some(chunk)))
        } else {
            Poll::Ready(Ok(None))
        }
    }

    fn transport_metrics(&self) -> TransportMetrics {
        TransportMetrics::default()
    }

    fn set_stop_offset(&self, _stop_offset: u64) {}
}

struct WindowTortureSource {
    key: [u8; 16],
    enc_segments: Vec<Vec<u8>>,
    seg0_release: Arc<Notify>,
    seg0_released: AtomicBool,
    seg3_failures_left: AtomicUsize,
    fetched_counts: Mutex<BTreeMap<usize, usize>>,
    live_unflushed_bytes: Arc<AtomicUsize>,
    peak_unflushed_bytes: Arc<AtomicUsize>,
    cancel_on_seg8: Mutex<Option<CancellationToken>>,
}

#[async_trait::async_trait]
impl ByteSource for WindowTortureSource {
    async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
        if req.url.ends_with("/k.key") {
            let info = ResourceInfo {
                final_url: req.url.clone(),
                total_size: Some(16),
                supports_range: false,
                mime_type: None,
                suggested_filename: None,
                raw_suggested_filename: None,
                validators: ResumeValidators::default(),
                server_checksum: None,
                transport_metrics: TransportMetrics::default(),
            };
            return Ok(ProbeOutcome::Transferable {
                info: Box::new(info),
                initial_stream: Box::new(ChunkedStream {
                    chunks: vec![Bytes::copy_from_slice(&self.key)],
                    idx: 0,
                }),
            });
        }

        let seg_idx: usize = req
            .url
            .rsplit('/')
            .next()
            .unwrap()
            .trim_end_matches(".ts")
            .parse()
            .unwrap();

        *self
            .fetched_counts
            .lock()
            .unwrap()
            .entry(seg_idx)
            .or_insert(0) += 1;

        if seg_idx == 0 && !self.seg0_released.load(Ordering::SeqCst) {
            self.seg0_release.notified().await;
        }

        if seg_idx == 3 && self.seg3_failures_left.load(Ordering::SeqCst) > 0 {
            self.seg3_failures_left.fetch_sub(1, Ordering::SeqCst);
            return Err(VortexError::coded(
                ErrorCode::NetRateLimited,
                req.trace_id,
                "injected transient 503 on segment #3",
            ));
        }

        if seg_idx == 8
            && let Some(tok) = self.cancel_on_seg8.lock().unwrap().take()
        {
            tok.cancel();
            return Err(VortexError::coded(
                ErrorCode::NetConnectionLost,
                req.trace_id,
                "paused at segment #8",
            ));
        }

        let payload = &self.enc_segments[seg_idx];
        let live = self
            .live_unflushed_bytes
            .fetch_add(payload.len(), Ordering::SeqCst)
            + payload.len();
        self.peak_unflushed_bytes.fetch_max(live, Ordering::SeqCst);

        // Slice into 512 KiB chunks to exercise incremental semaphore acquisition.
        let chunks: Vec<Bytes> = payload
            .chunks(512 * 1024)
            .map(Bytes::copy_from_slice)
            .collect();
        let info = ResourceInfo {
            final_url: req.url.clone(),
            total_size: Some(u64::try_from(payload.len()).unwrap()),
            supports_range: false,
            mime_type: None,
            suggested_filename: None,
            raw_suggested_filename: None,
            validators: ResumeValidators::default(),
            server_checksum: None,
            transport_metrics: TransportMetrics::default(),
        };
        Ok(ProbeOutcome::Transferable {
            info: Box::new(info),
            initial_stream: Box::new(ChunkedStream { chunks, idx: 0 }),
        })
    }

    async fn open_range(
        &self,
        req: &ResourceRequest,
        _range: ByteRange,
    ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
        Err(VortexError::coded(
            ErrorCode::BugInternalIsolated,
            req.trace_id,
            "unused",
        ))
    }

    fn report_slow_peer(&self, _ip: std::net::IpAddr) {}

    fn quarantine_slow_peer(
        &self,
        _scheme: &str,
        _ip: std::net::IpAddr,
        _ttl: std::time::Duration,
    ) {
    }
}

/// `C3-044` (`W3-R3-18`): `32 MiB` byte-semaphore blocks workers `#9+` while `#0` stalls,
/// transient `503` on `#3` succeeds on retry, and pause/resume skips `#0..#7` via `.ckpt` bitset.
#[tokio::test]
async fn w3_r3_18_bounded_32mib_window_retry_and_ckpt_bitset_resume() {
    let key = *b"W3R318_KEY_BYTES";
    let seg_plain_len = 4 * 1024 * 1024 - 16; // 4 MiB after PKCS#7 padding
    let seg_count = 16_usize;

    let mut plain_segs = Vec::with_capacity(seg_count);
    let mut enc_segs = Vec::with_capacity(seg_count);
    let mut items = Vec::with_capacity(seg_count);

    for i in 0..seg_count {
        let fill = u8::try_from(0x20 + i).unwrap();
        let plain = vec![fill; seg_plain_len];
        let iv = resolve_hls_iv(None, u64::try_from(i).unwrap());
        let ct = encrypt_aes128(&plain, &key, &iv);
        assert_eq!(ct.len(), 4 * 1024 * 1024);
        plain_segs.push(plain);
        enc_segs.push(ct);
        items.push(SegmentSpec {
            url: format!("https://stream.example.test/seg/{i}.ts"),
            byte_range: None,
            encryption: SegmentEncryption::Aes128Cbc {
                key_uri: "https://stream.example.test/k.key".to_owned(),
                iv,
            },
            discontinuity_epoch: 0,
        });
    }

    let plan = TrackSegmentPlan {
        items,
        lazy_dash: None,
        media_segment_count: seg_count,
        ext: "ts".to_owned(),
        estimated_total_bytes: None,
        manifest_origin: vortex_domain::OriginKey::from_url(
            "https://stream.example.test/live.m3u8",
        ),
        manifest_is_https: true,
    };

    let seg0_release = Arc::new(Notify::new());
    let live_unflushed = Arc::new(AtomicUsize::new(0));
    let peak_unflushed = Arc::new(AtomicUsize::new(0));
    let cancel_phase1 = CancellationToken::new();

    let source = Arc::new(WindowTortureSource {
        key,
        enc_segments: enc_segs,
        seg0_release: Arc::clone(&seg0_release),
        seg0_released: AtomicBool::new(false),
        seg3_failures_left: AtomicUsize::new(1),
        fetched_counts: Mutex::new(BTreeMap::new()),
        live_unflushed_bytes: Arc::clone(&live_unflushed),
        peak_unflushed_bytes: Arc::clone(&peak_unflushed),
        cancel_on_seg8: Mutex::new(None),
    });

    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("resumable_track.ts");
    let sink_factory: Arc<dyn FileSinkFactory> = Arc::new(SparseFileSinkFactory::new(
        Arc::new(VolumeSpaceManager::new()),
        Arc::new(AlignedSlabPool::new(256 * 1024, 16)),
    ));
    let key_cache = Arc::new(AesKeyCache::new());

    // Spawn phase 1: segment #0 stalls while #1..#8 try to fill the window.
    let src_bg = Arc::clone(&source);
    let release_bg = Arc::clone(&seg0_release);
    let cancel_bg = cancel_phase1.clone();
    let watcher = tokio::spawn(async move {
        // Wait briefly until stalled workers settle against the 32 MiB budget, then release #0.
        for _ in 0..40 {
            let count = src_bg.fetched_counts.lock().unwrap().len();
            if count >= 8 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        // While #0 is stalled, workers #9..#15 must NOT have fetched past the 32 MiB budget!
        let fetched_while_stalled = src_bg.fetched_counts.lock().unwrap().clone();
        assert!(
            !fetched_while_stalled.contains_key(&10),
            "32 MiB byte semaphore failed to block workers #10+ while #0 stalled: {fetched_while_stalled:?}"
        );
        // Arm pause at segment #8 BEFORE releasing #0 so #0..#7 flush and pause triggers cleanly.
        *src_bg.cancel_on_seg8.lock().unwrap() = Some(cancel_bg);
        src_bg.seg0_released.store(true, Ordering::SeqCst);
        release_bg.notify_waiters();
    });

    let phase1_res = download_segmented_track(SegmentTrackJob {
        byte_source: source.clone(),
        sink_factory: Arc::clone(&sink_factory),
        key_cache: Arc::clone(&key_cache),
        plan: plan.clone(),
        dest_path: dest.clone(),
        auth: MediaAuthContext::default(),
        concurrency: 8,
        cancel: cancel_phase1,
        trace_id: TraceId::new(),
    })
    .await;
    watcher.await.unwrap();

    // Phase 1 must pause cleanly with NetConnectionLost and leave .ckpt + .vortex intact.
    let phase1_err = phase1_res.expect_err("phase 1 should pause at segment #8");
    assert_eq!(phase1_err.code(), ErrorCode::NetConnectionLost);
    assert!(
        dest.with_extension("ts.ckpt").exists(),
        ".ckpt bitset checkpoint must persist on mid-track pause"
    );

    // Segment #3 must have been retried (2 attempts: 1 transient 503 + 1 success).
    let seg3_attempts = *source.fetched_counts.lock().unwrap().get(&3).unwrap_or(&0);
    assert!(
        seg3_attempts >= 2,
        "segment #3 transient error must retry (attempts={seg3_attempts})"
    );

    // Phase 2: resume on the same dest_path — segments #0..#7 MUST be skipped via .ckpt bitset!
    let pre_resume_counts = source.fetched_counts.lock().unwrap().clone();
    let final_bytes = download_segmented_track(SegmentTrackJob {
        byte_source: source.clone(),
        sink_factory,
        key_cache,
        plan,
        dest_path: dest.clone(),
        auth: MediaAuthContext::default(),
        concurrency: 4,
        cancel: CancellationToken::new(),
        trace_id: TraceId::new(),
    })
    .await
    .expect("resume from .ckpt must complete cleanly");

    let post_resume_counts = source.fetched_counts.lock().unwrap().clone();
    for idx in 0..8_usize {
        assert_eq!(
            post_resume_counts.get(&idx),
            pre_resume_counts.get(&idx),
            "segment #{idx} was re-fetched despite being completed in .ckpt!"
        );
    }
    assert!(
        !dest.with_extension("ts.ckpt").exists(),
        ".ckpt must be cleaned up on successful finalize"
    );

    let expected_total: usize = plain_segs.iter().map(Vec::len).sum();
    assert_eq!(final_bytes, u64::try_from(expected_total).unwrap());
    let actual = std::fs::read(&dest).unwrap();
    let mut expected = Vec::with_capacity(expected_total);
    for p in &plain_segs {
        expected.extend_from_slice(p);
    }
    assert_eq!(actual, expected);

    // Verify offloaded in-place AES-128-CBC decrypt on spawn_blocking produces exact plaintext
    // and rejects wrong key with VTX-INTG-001.
    let sample_ct = encrypt_aes128(
        b"OFFLOADED_IN_PLACE_CBC_TEST",
        &key,
        &resolve_hls_iv(None, 7),
    );
    let decrypted_plain = decrypt_aes128_cbc_in_place(
        Bytes::from(sample_ct.clone()),
        Zeroizing::new(key),
        resolve_hls_iv(None, 7),
        TraceId::new(),
    )
    .await
    .unwrap();
    assert_eq!(&decrypted_plain[..], b"OFFLOADED_IN_PLACE_CBC_TEST");
    assert_eq!(
        decrypt_aes128_cbc_in_place(
            Bytes::from(sample_ct),
            Zeroizing::new([0xFF_u8; 16]),
            resolve_hls_iv(None, 7),
            TraceId::new(),
        )
        .await
        .unwrap_err()
        .code(),
        ErrorCode::IntgHashMismatch
    );
}

/// `C3-045` (`W3-R3-19`): Strict RFC 8216 HLS parser (per-URI BYTERANGE, post-segment
/// MEDIA-SEQUENCE rejection, quoted commas at EOF, and `#EXT-X-DISCONTINUITY` epoch transitions).
#[test]
fn w3_r3_19_strict_rfc8216_hls_byterange_sequence_lexer_and_discontinuity() {
    let tid = TraceId::new();

    // (1a) Valid BYTERANGE with EXT-X-MAP + explicit offset + implicit same-URI continuation.
    let valid_br = "\
#EXTM3U
#EXT-X-VERSION:7
#EXT-X-MAP:URI=\"init.mp4\",BYTERANGE=\"800@0\"
#EXTINF:4.0,
#EXT-X-BYTERANGE:1000@800
seg.mp4
#EXTINF:4.0,
#EXT-X-BYTERANGE:1200
seg.mp4
#EXT-X-ENDLIST
";
    let HlsPlaylist::Media(pl) =
        parse_hls_playlist(valid_br.as_bytes(), "https://cdn.example.test/p.m3u8", tid).unwrap()
    else {
        panic!("expected media playlist");
    };
    assert_eq!(pl.segments.len(), 2);
    assert_eq!(pl.segments[0].byte_range.unwrap().offset, 800);
    assert_eq!(pl.segments[1].byte_range.unwrap().offset, 1800);
    assert_eq!(pl.segments[1].byte_range.unwrap().length, 1200);

    // (1b) Implicit BYTERANGE on a DIFFERENT URI ("other.mp4") MUST fail closed (VTX-NET-005).
    let cross_uri_br = "\
#EXTM3U
#EXT-X-MAP:URI=\"init.mp4\",BYTERANGE=\"800@0\"
#EXTINF:4.0,
#EXT-X-BYTERANGE:1000@800
seg.mp4
#EXTINF:4.0,
#EXT-X-BYTERANGE:1200
seg.mp4
#EXTINF:4.0,
#EXT-X-BYTERANGE:500
other.mp4
#EXT-X-ENDLIST
";
    assert_eq!(
        parse_hls_playlist(
            cross_uri_br.as_bytes(),
            "https://cdn.example.test/p.m3u8",
            tid
        )
        .expect_err("implicit BYTERANGE across different URI must fail")
        .code(),
        ErrorCode::NetMalformedResponse
    );

    // (1c) Non-ranged segment resets implicit BYTERANGE continuity per RFC 8216 §4.3.2.2.
    let reset_br = "\
#EXTM3U
#EXTINF:4.0,
#EXT-X-BYTERANGE:1000@0
seg.mp4
#EXTINF:4.0,
full.mp4
#EXTINF:4.0,
#EXT-X-BYTERANGE:500
seg.mp4
#EXT-X-ENDLIST
";
    assert_eq!(
        parse_hls_playlist(reset_br.as_bytes(), "https://cdn.example.test/p.m3u8", tid)
            .expect_err("non-ranged segment must break implicit BYTERANGE chain")
            .code(),
        ErrorCode::NetMalformedResponse
    );

    // (2) Mid-playlist #EXT-X-MEDIA-SEQUENCE after first segment MUST be rejected (RFC 8216 §4.3.3.2).
    let mid_seq = "\
#EXTM3U
#EXTINF:4.0,
s0.ts
#EXT-X-MEDIA-SEQUENCE:9
#EXTINF:4.0,
s1.ts
#EXT-X-ENDLIST
";
    assert_eq!(
        parse_hls_playlist(mid_seq.as_bytes(), "https://cdn.example.test/p.m3u8", tid)
            .expect_err("mid-playlist #EXT-X-MEDIA-SEQUENCE must be rejected")
            .code(),
        ErrorCode::NetMalformedResponse
    );

    // (3) Quoted comma inside CODECS at line EOF parses intact; trailing junk after quote is rejected.
    let master_eof_codecs = "\
#EXTM3U
#EXT-X-STREAM-INF:BANDWIDTH=2500000,RESOLUTION=1280x720,CODECS=\"avc1.640028,mp4a.40.2\"
v720.m3u8
";
    let HlsPlaylist::Master(master) = parse_hls_playlist(
        master_eof_codecs.as_bytes(),
        "https://cdn.example.test/m.m3u8",
        tid,
    )
    .unwrap() else {
        panic!("expected master playlist");
    };
    assert_eq!(
        master.variants[0].codecs.as_deref(),
        Some("avc1.640028,mp4a.40.2")
    );

    let junk_after_quote = "\
#EXTM3U
#EXT-X-STREAM-INF:BANDWIDTH=2500000,CODECS=\"avc1.640028\"GARBAGE
v720.m3u8
";
    assert_eq!(
        parse_hls_playlist(
            junk_after_quote.as_bytes(),
            "https://cdn.example.test/m.m3u8",
            tid
        )
        .expect_err("trailing junk after closing quote must fail")
        .code(),
        ErrorCode::NetMalformedResponse
    );

    // (4) #EXT-X-DISCONTINUITY breaks implicit BYTERANGE continuity and transitions to new init map.
    let discont_br = "\
#EXTM3U
#EXT-X-MAP:URI=\"init0.mp4\"
#EXTINF:4.0,
#EXT-X-BYTERANGE:1000@0
seg.mp4
#EXT-X-DISCONTINUITY
#EXT-X-MAP:URI=\"init1.mp4\"
#EXTINF:4.0,
#EXT-X-BYTERANGE:500
seg.mp4
#EXT-X-ENDLIST
";
    assert_eq!(
        parse_hls_playlist(
            discont_br.as_bytes(),
            "https://cdn.example.test/d.m3u8",
            tid
        )
        .expect_err("#EXT-X-DISCONTINUITY must break implicit BYTERANGE continuity")
        .code(),
        ErrorCode::NetMalformedResponse
    );

    // (4b) Valid #EXT-X-DISCONTINUITY increments discontinuity_epoch to 1 with new #EXT-X-MAP.
    let discont_epochs = "\
#EXTM3U
#EXT-X-MAP:URI=\"init0.mp4\"
#EXTINF:4.0,
ep0_s0.m4s
#EXT-X-DISCONTINUITY
#EXT-X-MAP:URI=\"init1.mp4\"
#EXTINF:4.0,
ep1_s0.m4s
#EXT-X-ENDLIST
";
    let HlsPlaylist::Media(ep_pl) = parse_hls_playlist(
        discont_epochs.as_bytes(),
        "https://cdn.example.test/ep.m3u8",
        tid,
    )
    .unwrap() else {
        panic!("expected media playlist");
    };
    assert_eq!(ep_pl.segments[0].discontinuity_epoch, 0);
    assert!(
        ep_pl.segments[0]
            .init
            .as_ref()
            .unwrap()
            .uri
            .ends_with("/init0.mp4")
    );
    assert_eq!(ep_pl.segments[1].discontinuity_epoch, 1);
    assert!(
        ep_pl.segments[1]
            .init
            .as_ref()
            .unwrap()
            .uri
            .ends_with("/init1.mp4")
    );
    let plan = TrackSegmentPlan::from_hls_media(&ep_pl, None);
    assert_eq!(plan.items.len(), 4); // init0, ep0_s0, init1, ep1_s0
    assert_eq!(plan.items[0].discontinuity_epoch, 0);
    assert_eq!(plan.items[2].discontinuity_epoch, 1);
}

/// `C3-046` (`W3-R3-20`): `10.24M`-segment adversarial `.mpd` rejected in `O(1)` time/memory,
/// while a valid `24,000`-segment `.mpd` parses cleanly in `O(1)` memory.
#[test]
fn w3_r3_20_lazy_dash_rejects_10m_bomb_in_o1_and_accepts_24000_segments() {
    let tid = TraceId::new();
    let bomb_mpd = br#"<?xml version="1.0" encoding="UTF-8"?>
<MPD type="static" mediaPresentationDuration="PT2844H">
  <Period id="p0">
    <AdaptationSet contentType="video" mimeType="video/mp4">
      <SegmentTemplate timescale="1" duration="1" startNumber="1" media="seg_$Number$.m4s"/>
      <Representation id="v1" bandwidth="2000000"/>
    </AdaptationSet>
  </Period>
</MPD>"#;
    let started = Instant::now();
    let err = parse_dash_mpd(bomb_mpd, "https://cdn.example.test/bomb.mpd", tid)
        .expect_err("10.24M-segment MPD bomb must be rejected");
    assert_eq!(err.code(), ErrorCode::SecPolicyViolation);
    assert!(
        started.elapsed().as_millis() < 100,
        "rejection must execute in O(1) time (took {:?})",
        started.elapsed()
    );

    // Valid 24,000-segment MPD MUST succeed (<= 25,000 per-rep cap).
    let valid_24k = br#"<?xml version="1.0" encoding="UTF-8"?>
<MPD type="static" mediaPresentationDuration="PT24000S">
  <Period id="p0">
    <AdaptationSet contentType="video" mimeType="video/mp4">
      <SegmentTemplate timescale="1" duration="1" startNumber="1" media="seg_$Number%05d$.m4s"/>
      <Representation id="v1" bandwidth="2000000"/>
    </AdaptationSet>
  </Period>
</MPD>"#;
    let parsed = parse_dash_mpd(valid_24k, "https://cdn.example.test/long24k.mpd", tid)
        .expect("24,000-segment MPD must parse cleanly under 25,000 lazy ceiling");
    assert_eq!(parsed.periods.len(), 1);
    let rep = &parsed.periods[0].adaptation_sets[0].representations[0];
    assert_eq!(rep.segment_count(), 24_000);
    assert!(
        std::mem::size_of::<DashLazyTemplateCursor>() <= 256,
        "DashLazyTemplateCursor must be <= 256 B"
    );
    let DashAddressingPlan::LazyTemplate(ref cursor) = rep.addressing else {
        panic!("expected DashAddressingPlan::LazyTemplate for 24,000-segment MPD");
    };
    assert_eq!(cursor.len(), 24_000);
    assert_eq!(
        cursor.segment_at(0, tid).unwrap().url,
        "https://cdn.example.test/seg_00001.m4s"
    );
    assert_eq!(
        cursor.segment_at(23_999, tid).unwrap().url,
        "https://cdn.example.test/seg_24000.m4s"
    );
}

/// `C3-047` (`W3-R3-21`): `<SegmentBase>`, `<SegmentTimeline r="-1">` next-`@t` alignment +
/// `presentationTimeOffset`, `u128` high-timescale precision, RFC 3986 `$RepresentationID$`
/// escaping, `%0Nd`/`%u`/`%x`, and `> 32` width rejection.
#[test]
fn w3_r3_21_dash_segment_base_timeline_r_neg1_u128_and_rfc3986_escaping() {
    let tid = TraceId::new();

    // (1) <SegmentBase indexRange="820-940"><Initialization range="0-819"/></SegmentBase>
    let seg_base_mpd = br#"<MPD type="static" mediaPresentationDuration="PT10S">
      <Period id="p0">
        <AdaptationSet contentType="video" mimeType="video/mp4">
          <Representation id="od1" bandwidth="1500000">
            <BaseURL>ondemand.mp4</BaseURL>
            <SegmentBase indexRange="820-940">
              <Initialization range="0-819"/>
            </SegmentBase>
          </Representation>
        </AdaptationSet>
      </Period>
    </MPD>"#;
    let parsed_base = parse_dash_mpd(seg_base_mpd, "https://cdn.example.test/sb.mpd", tid)
        .expect("<SegmentBase> representation must parse cleanly");
    let rep_base = &parsed_base.periods[0].adaptation_sets[0].representations[0];
    assert_eq!(rep_base.id, "od1");
    let init = rep_base.init_segment.as_ref().expect("init range expected");
    assert_eq!(init.byte_range.unwrap().offset, 0);
    assert_eq!(init.byte_range.unwrap().length, 820);
    let DashAddressingPlan::SingleBase {
        ref init_range,
        ref index_range,
        ..
    } = rep_base.addressing
    else {
        panic!("expected DashAddressingPlan::SingleBase for <SegmentBase>");
    };
    assert_eq!(init_range.unwrap().offset, 0);
    assert_eq!(init_range.unwrap().length, 820);
    assert_eq!(index_range.unwrap().offset, 820);
    assert_eq!(index_range.unwrap().length, 121);

    // (2) <SegmentTimeline> with r="-1" followed by next @t and presentationTimeOffset="1000".
    let r_neg1_mpd = br#"<MPD type="static">
      <Period id="p0">
        <AdaptationSet contentType="video" mimeType="video/mp4">
          <SegmentTemplate timescale="1000" presentationTimeOffset="1000" startNumber="1"
                           media="seg_$Time$.m4s">
            <SegmentTimeline>
              <S t="1000" d="2000" r="-1"/>
              <S t="9000" d="1000" r="1"/>
            </SegmentTimeline>
          </SegmentTemplate>
          <Representation id="v1" bandwidth="1000000"/>
        </AdaptationSet>
      </Period>
    </MPD>"#;
    let parsed_tl = parse_dash_mpd(r_neg1_mpd, "https://cdn.example.test/tl.mpd", tid)
        .expect("SegmentTimeline r=-1 bounded by next @t must parse cleanly");
    let tl_rep = &parsed_tl.periods[0].adaptation_sets[0].representations[0];
    assert_eq!(tl_rep.segment_count(), 6);
    let DashAddressingPlan::LazyTemplate(ref tl_cursor) = tl_rep.addressing else {
        panic!("expected LazyTemplate");
    };
    assert_eq!(tl_cursor.presentation_time_offset(), 1000);
    let tl_urls: Vec<String> = tl_cursor.iter(tid).map(|s| s.unwrap().url).collect();
    assert_eq!(
        tl_urls,
        vec![
            "https://cdn.example.test/seg_1000.m4s",
            "https://cdn.example.test/seg_3000.m4s",
            "https://cdn.example.test/seg_5000.m4s",
            "https://cdn.example.test/seg_7000.m4s",
            "https://cdn.example.test/seg_9000.m4s",
            "https://cdn.example.test/seg_10000.m4s",
        ]
    );

    // (3) High-timescale 90_000_000 & >2^53 tick value (zero f64 precision loss via u128).
    let high_ts_mpd = br#"<MPD type="static" mediaPresentationDuration="PT4S">
      <Period id="p0">
        <AdaptationSet contentType="video" mimeType="video/mp4">
          <SegmentTemplate timescale="90000000" startNumber="1" media="hi_$Time$.m4s">
            <SegmentTimeline>
              <S t="9007199254740993" d="90000000" r="1"/>
            </SegmentTimeline>
          </SegmentTemplate>
          <Representation id="hi" bandwidth="1000000"/>
        </AdaptationSet>
      </Period>
    </MPD>"#;
    let parsed_hi = parse_dash_mpd(high_ts_mpd, "https://cdn.example.test/hi.mpd", tid).unwrap();
    let hi_rep = &parsed_hi.periods[0].adaptation_sets[0].representations[0];
    assert_eq!(
        hi_rep.segment_at(0, tid).unwrap().url,
        "https://cdn.example.test/hi_9007199254740993.m4s"
    );
    assert_eq!(
        hi_rep.segment_at(1, tid).unwrap().url,
        "https://cdn.example.test/hi_9007199344740993.m4s"
    );

    // (4) RFC 3986 escaping for $RepresentationID$ = "video/1080p h264" + %05d + %x + width > 32 bomb.
    let escape_mpd = br#"<MPD type="static" mediaPresentationDuration="PT2S">
      <Period id="p0">
        <AdaptationSet contentType="video" mimeType="video/mp4">
          <SegmentTemplate timescale="1" duration="2" startNumber="1"
                           initialization="$RepresentationID$/init.mp4"
                           media="$RepresentationID$/seg_$Number%05d$_$Bandwidth%x$.m4s"/>
          <Representation id="video/1080p h264" bandwidth="255"/>
        </AdaptationSet>
      </Period>
    </MPD>"#;
    let parsed_esc = parse_dash_mpd(escape_mpd, "https://cdn.example.test/esc.mpd", tid)
        .expect("RFC 3986 escaped RepresentationID + %05d + %x must parse cleanly");
    let esc_rep = &parsed_esc.periods[0].adaptation_sets[0].representations[0];
    assert!(
        esc_rep
            .init_segment
            .as_ref()
            .unwrap()
            .url
            .contains("video%2F1080p%20h264/init.mp4"),
        "expected RFC 3986 escaped RepresentationID, got {:?}",
        esc_rep.init_segment
    );
    assert_eq!(
        esc_rep.segment_at(0, tid).unwrap().url,
        "https://cdn.example.test/video%2F1080p%20h264/seg_00001_ff.m4s"
    );

    let width_bomb = br#"<MPD type="static" mediaPresentationDuration="PT2S">
      <Period id="p0">
        <AdaptationSet contentType="video" mimeType="video/mp4">
          <SegmentTemplate timescale="1" duration="2" startNumber="1"
                           media="seg_$Number%099999d$.m4s"/>
          <Representation id="v1" bandwidth="1000000"/>
        </AdaptationSet>
      </Period>
    </MPD>"#;
    assert_eq!(
        parse_dash_mpd(width_bomb, "https://cdn.example.test/wb.mpd", tid)
            .expect_err("%099999d width > 32 must be rejected")
            .code(),
        ErrorCode::SecPolicyViolation
    );
}

/// Security adversary: XML DOCTYPE/ENTITY bomb rejection + Zero-Leakage URL redaction in errors.
#[test]
fn security_adversary_blocks_xml_entity_doctype_and_redacts_secret_urls_in_errors() {
    let tid = TraceId::new();

    let xxe_mpd = br#"<?xml version="1.0"?>
<!DOCTYPE lolz [
  <!ENTITY lol "lol">
  <!ENTITY lol2 "&lol;&lol;&lol;&lol;">
]>
<MPD type="static"><Period><AdaptationSet contentType="video">
  <Representation id="v1" bandwidth="100"><BaseURL>&lol2;.mp4</BaseURL></Representation>
</AdaptationSet></Period></MPD>"#;
    let xxe_err = parse_dash_mpd(xxe_mpd, "https://cdn.example.test/xxe.mpd", tid)
        .expect_err("DOCTYPE / ENTITY bomb must be rejected fail-closed");
    assert_eq!(xxe_err.code(), ErrorCode::SecPolicyViolation);

    // Ensure raw query token in rejected URL is NEVER echoed verbatim in ApiError.technical_detail!
    let secret_m3u8 = b"#EXTM3U\n#EXTINF:2.0,\nftp://cdn.example.test/seg.ts?token=SUPER_SECRET_TOKEN_99\n#EXT-X-ENDLIST\n";
    let err = parse_hls_playlist(
        secret_m3u8,
        "https://cdn.example.test/m.m3u8?api_key=TOP_SECRET_API_KEY",
        tid,
    )
    .expect_err("ftp:// segment must fail");
    let detail = err.as_api_error().technical_detail();
    assert!(
        !detail.contains("SUPER_SECRET_TOKEN_99"),
        "raw segment query token leaked into error detail: {detail}"
    );
    assert!(
        !detail.contains("TOP_SECRET_API_KEY"),
        "raw base URL secret leaked into error detail: {detail}"
    );

    // Boundary/overflow audit: HLS media_sequence u64::MAX overflow must fail closed (no duplicate IVs).
    let seq_overflow = format!(
        "#EXTM3U\n#EXT-X-MEDIA-SEQUENCE:{}\n#EXTINF:2.0,\ns0.ts\n#EXTINF:2.0,\ns1.ts\n#EXT-X-ENDLIST\n",
        u64::MAX
    );
    assert_eq!(
        parse_hls_playlist(
            seq_overflow.as_bytes(),
            "https://cdn.example.test/ov.m3u8",
            tid
        )
        .expect_err("u64::MAX media sequence overflow must fail")
        .code(),
        ErrorCode::NetMalformedResponse
    );

    // Boundary/overflow audit: DASH multi-period 60,000 > 50,000 job cap & <SubRepresentation> DRM.
    let multi_period_bomb = br#"<MPD type="static">
      <Period id="p1" duration="PT20000S"><AdaptationSet contentType="video"><SegmentTemplate timescale="1" duration="1" media="a$Number$.m4s"/><Representation id="v1" bandwidth="100"/></AdaptationSet></Period>
      <Period id="p2" duration="PT20000S"><AdaptationSet contentType="video"><SegmentTemplate timescale="1" duration="1" media="b$Number$.m4s"/><Representation id="v2" bandwidth="100"/></AdaptationSet></Period>
      <Period id="p3" duration="PT20000S"><AdaptationSet contentType="video"><SegmentTemplate timescale="1" duration="1" media="c$Number$.m4s"/><Representation id="v3" bandwidth="100"/></AdaptationSet></Period>
    </MPD>"#;
    assert_eq!(
        parse_dash_mpd(
            multi_period_bomb,
            "https://cdn.example.test/mp_bomb.mpd",
            tid
        )
        .expect_err("60,000 combined DASH segments must exceed 50,000 job ceiling")
        .code(),
        ErrorCode::SecPolicyViolation
    );

    let subrep_drm = br#"<MPD type="static" mediaPresentationDuration="PT4S"><Period>
      <AdaptationSet contentType="video" mimeType="video/mp4">
        <SegmentTemplate timescale="1000" duration="2000" media="s$Number$.m4s"/>
        <Representation id="v1" bandwidth="1000000">
          <SubRepresentation contentComponent="1">
            <ContentProtection schemeIdUri="urn:uuid:e2719d58-a985-b3c9-781a-b030af78d30e"/>
          </SubRepresentation>
        </Representation>
      </AdaptationSet></Period></MPD>"#;
    assert_eq!(
        parse_dash_mpd(subrep_drm, "https://cdn.example.test/subrep.mpd", tid)
            .expect_err("SubRepresentation-level ClearKey DRM must fail closed")
            .code(),
        ErrorCode::SecDrmUnsupported
    );

    // DASH $$ literal escape + %u / %X format specifiers + invalid r="-2".
    let dollar_and_fmt = br#"<MPD type="static" mediaPresentationDuration="PT2S"><Period>
      <AdaptationSet contentType="video" mimeType="video/mp4">
        <SegmentTemplate timescale="1" duration="2" startNumber="10" media="$$_$Number%u$_$Number%04X$.m4s"/>
        <Representation id="v1" bandwidth="500000"/>
      </AdaptationSet></Period></MPD>"#;
    let parsed_fmt =
        parse_dash_mpd(dollar_and_fmt, "https://cdn.example.test/fmt.mpd", tid).unwrap();
    assert_eq!(
        parsed_fmt.periods[0].adaptation_sets[0].representations[0]
            .segment_at(0, tid)
            .unwrap()
            .url,
        "https://cdn.example.test/$_10_000A.m4s"
    );

    let bad_r = br#"<MPD type="static" mediaPresentationDuration="PT10S"><Period>
      <AdaptationSet contentType="video" mimeType="video/mp4">
        <SegmentTemplate timescale="1" media="s$Time$.m4s">
          <SegmentTimeline><S t="0" d="2" r="-2"/></SegmentTimeline>
        </SegmentTemplate>
        <Representation id="v1" bandwidth="500000"/>
      </AdaptationSet></Period></MPD>"#;
    assert_eq!(
        parse_dash_mpd(bad_r, "https://cdn.example.test/badr.mpd", tid)
            .expect_err("r=-2 must fail with VTX-NET-005")
            .code(),
        ErrorCode::NetMalformedResponse
    );
}
