//! Comprehensive `R3-T08` torture, concurrency, cancellation, arithmetic boundary & WebM-to-Opus
//! end-to-end remediation harness (`C3-049`..`C3-053` + `C3-039`).

#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

#[path = "support/contract_shims.rs"]
mod contract_shims;

use std::collections::BTreeMap;
use std::fs;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use axum::Router;
use axum::routing::get;
use bytes::Bytes;
use contract_shims::{
    CustomLedgerSinkFactory, TrackingVolumeSpaceLedger, VALID_MP4_MAGIC, VALID_WEBM_MAGIC,
    install_signed_contract_toolchains,
};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::Barrier;
use tokio_util::sync::CancellationToken;
use vortex_application::{
    AppResult, ByteSource, ByteStream, FileSinkFactory, ProbeOutcome, ResourceInfo,
    ResourceRequest, TransportMetrics,
};
use vortex_domain::{ByteRange, ResumeValidators, SystemClock};
use vortex_error::{ErrorCode, TraceId, VortexError};
use vortex_io::SparseFileSinkFactory;
use vortex_media::{
    AudioTranscodeTarget, MediaAuthContext, MediaDownloadOrchestrator, MediaDownloadRequest,
    MediaOrchestratorConfig, QualityProfile, QualityProfileKind, StreamSource, SubtitleTrack,
    required_media_disk_bytes, sniff_container_from_magic,
};
use vortex_net::{HttpByteSource, HttpClientConfig};

struct BarrierControlledStream {
    first_chunk: Option<Bytes>,
}

impl ByteStream for BarrierControlledStream {
    fn poll_next_chunk(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<AppResult<Option<Bytes>>> {
        if let Some(chunk) = self.first_chunk.take() {
            return Poll::Ready(Ok(Some(chunk)));
        }
        Poll::Pending
    }

    fn transport_metrics(&self) -> TransportMetrics {
        TransportMetrics::default()
    }

    fn set_stop_offset(&self, _stop_offset: u64) {}
}

struct BarrierTrackSource {
    barrier: Arc<Barrier>,
}

#[async_trait]
impl ByteSource for BarrierTrackSource {
    async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
        self.barrier.wait().await;
        let info = ResourceInfo {
            final_url: req.url.clone(),
            total_size: Some(4 * 1024 * 1024),
            supports_range: false,
            mime_type: Some("video/mp4".to_owned()),
            suggested_filename: None,
            raw_suggested_filename: None,
            validators: ResumeValidators::default(),
            server_checksum: None,
            transport_metrics: TransportMetrics::default(),
        };
        Ok(ProbeOutcome::Transferable {
            info: Box::new(info),
            initial_stream: Box::new(BarrierControlledStream {
                first_chunk: Some(Bytes::from(VALID_MP4_MAGIC.to_vec())),
            }),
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

    fn quarantine_slow_peer(&self, _scheme: &str, _ip: std::net::IpAddr, _ttl: Duration) {}
}

/// Proves:
/// 1. `u64::MAX` overflow boundaries in `required_media_disk_bytes` and upfront space reservation
///    never panic and fail closed with `ErrorCode::DiskInsufficientSpace`.
/// 2. Pre-spawn validation rejects an invalid subtitle URL BEFORE spawning video download tasks
///    leaving `0` orphan temp files and `0` leaked ledger reservations.
/// 3. Mid-transfer abrupt cancellation releases `100%` of space reservations and deletes the
///    isolated `.vortex_media_<id>/` staging directory (`0` orphan files).
/// 4. Concurrent downloads targeting the exact same title never collide on staging files and
///    produce distinct non-overwriting outputs (`Same Title.mp4` + `Same Title (1).mp4`).
/// 5. `AudioOnly` `.opus` with lying `ext: "opus"` whose actual bytes are `WebM` EBML still routes
///    through `FFmpeg` (`-vn -c:a copy -f opus`) to emit valid `OggS` + `OpusHead`.
#[tokio::test]
async fn r3_t08_overflow_cancellation_concurrent_collision_and_lying_opus_ext_torture() {
    let tmp = TempDir::new().unwrap();
    let tc_root = tmp.path().join("toolchains");
    let save_dir = tmp.path().join("downloads");
    fs::create_dir_all(&save_dir).unwrap();

    let (tc_mgr, installed, _) = install_signed_contract_toolchains(&tc_root).await;

    // 1. u64::MAX overflow boundary never panics
    let huge_profile = QualityProfile {
        id: "huge".to_owned(),
        label: "8K".to_owned(),
        container_ext: "mp4".to_owned(),
        kind: QualityProfileKind::SplitVideoAudio,
        height: Some(4320),
        fps: Some(60.0),
        video: Some(StreamSource {
            format_id: "v".to_owned(),
            url: "https://cdn.test/v.mp4".to_owned(),
            ext: "mp4".to_owned(),
            vcodec: Some("av01".to_owned()),
            acodec: None,
            width: None,
            height: None,
            fps: None,
            tbr_kbps: None,
            filesize_bytes: Some(u64::MAX - 10),
            is_estimated_size: false,
            http_headers: BTreeMap::new(),
        }),
        audio: Some(StreamSource {
            format_id: "a".to_owned(),
            url: "https://cdn.test/a.m4a".to_owned(),
            ext: "m4a".to_owned(),
            vcodec: None,
            acodec: Some("mp4a".to_owned()),
            width: None,
            height: None,
            fps: None,
            tbr_kbps: None,
            filesize_bytes: Some(1024),
            is_estimated_size: false,
            http_headers: BTreeMap::new(),
        }),
        audio_transcode: AudioTranscodeTarget::Copy,
        total_size_bytes: Some(u64::MAX),
        is_estimated_size: false,
    };
    assert_eq!(required_media_disk_bytes(&huge_profile, true), u64::MAX);

    let ledger = Arc::new(TrackingVolumeSpaceLedger::new(1024 * 1024 * 1024));
    let sink_factory: Arc<dyn FileSinkFactory> = Arc::new(CustomLedgerSinkFactory {
        ledger: Arc::clone(&ledger),
        inner: SparseFileSinkFactory::default(),
    });
    let barrier = Arc::new(Barrier::new(2));
    let barrier_bs: Arc<dyn ByteSource> = Arc::new(BarrierTrackSource {
        barrier: Arc::clone(&barrier),
    });
    let barrier_orch = Arc::new(MediaDownloadOrchestrator::new(
        Arc::clone(&tc_mgr),
        barrier_bs,
        Arc::clone(&sink_factory),
        MediaOrchestratorConfig {
            safety_floor_bytes: 0,
            ..MediaOrchestratorConfig::default()
        },
    ));

    let overflow_err = barrier_orch
        .download_profile(
            &installed,
            MediaDownloadRequest {
                video_title: "Overflow".to_owned(),
                profile: huge_profile,
                selected_subtitles: Vec::new(),
                chapters: Vec::new(),
                save_dir: save_dir.clone(),
                output_filename: Some("overflow.mp4".to_owned()),
                auth: MediaAuthContext::default(),
            },
            &CancellationToken::new(),
            TraceId::new(),
        )
        .await
        .expect_err("u64::MAX reservation must fail closed");
    assert_eq!(overflow_err.code(), ErrorCode::DiskInsufficientSpace);
    assert_eq!(ledger.active_reserved_bytes(), 0);

    // 2. Invalid subtitle URL fails pre-spawn with 0 leaked tasks/files/reservations
    let bad_sub_profile = QualityProfile {
        id: "prog".to_owned(),
        label: "720p".to_owned(),
        container_ext: "mp4".to_owned(),
        kind: QualityProfileKind::Progressive,
        height: Some(720),
        fps: None,
        video: Some(StreamSource {
            format_id: "v".to_owned(),
            url: "https://cdn.test/video.mp4".to_owned(),
            ext: "mp4".to_owned(),
            vcodec: Some("avc1".to_owned()),
            acodec: Some("mp4a".to_owned()),
            width: None,
            height: None,
            fps: None,
            tbr_kbps: None,
            filesize_bytes: Some(1024),
            is_estimated_size: false,
            http_headers: BTreeMap::new(),
        }),
        audio: None,
        audio_transcode: AudioTranscodeTarget::Copy,
        total_size_bytes: Some(1024),
        is_estimated_size: false,
    };
    let bad_sub_err = barrier_orch
        .download_profile(
            &installed,
            MediaDownloadRequest {
                video_title: "Bad Sub".to_owned(),
                profile: bad_sub_profile.clone(),
                selected_subtitles: vec![SubtitleTrack {
                    language: "en".to_owned(),
                    name: None,
                    ext: "vtt".to_owned(),
                    url: "file:///C:/Windows/win.ini".to_owned(),
                    is_auto_generated: false,
                }],
                chapters: Vec::new(),
                save_dir: save_dir.clone(),
                output_filename: Some("bad_sub.mp4".to_owned()),
                auth: MediaAuthContext::default(),
            },
            &CancellationToken::new(),
            TraceId::new(),
        )
        .await
        .expect_err("file:// subtitle URL must fail before spawning video");
    assert_eq!(bad_sub_err.code(), ErrorCode::SecPolicyViolation);
    assert_eq!(ledger.active_reserved_bytes(), 0);
    assert_eq!(fs::read_dir(&save_dir).unwrap().count(), 0);

    // 3. Mid-transfer cancellation via Barrier leaves 0 leaked space reservations & 0 temp files
    let cancel = CancellationToken::new();
    let orch_clone = Arc::clone(&barrier_orch);
    let inst_clone = installed.clone();
    let save_clone = save_dir.clone();
    let cancel_clone = cancel.clone();
    let handle = tokio::spawn(async move {
        orch_clone
            .download_profile(
                &inst_clone,
                MediaDownloadRequest {
                    video_title: "Cancel Midstream".to_owned(),
                    profile: bad_sub_profile,
                    selected_subtitles: Vec::new(),
                    chapters: Vec::new(),
                    save_dir: save_clone,
                    output_filename: Some("cancel_mid.mp4".to_owned()),
                    auth: MediaAuthContext::default(),
                },
                &cancel_clone,
                TraceId::new(),
            )
            .await
    });
    barrier.wait().await;
    tokio::time::sleep(Duration::from_millis(25)).await;
    cancel.cancel();
    let cancel_err = handle
        .await
        .unwrap()
        .expect_err("cancelled download must err");
    assert_eq!(cancel_err.code(), ErrorCode::NetConnectionLost);
    assert_eq!(
        ledger.active_reserved_bytes(),
        0,
        "mid-transfer cancel must release 100% of reservations"
    );
    assert_eq!(
        fs::read_dir(&save_dir).unwrap().count(),
        0,
        "mid-transfer cancel must delete .vortex_media_<id>/ leaving 0 orphans"
    );

    // 4 & 5. Concurrent same-title downloads + AudioOnly `.opus` with lying `ext: "opus"` WebM bytes
    let app = Router::new()
        .route("/v.mp4", get(|| async { VALID_MP4_MAGIC.to_vec() }))
        .route("/lying.opus", get(|| async { VALID_WEBM_MAGIC.to_vec() }));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let http_bs: Arc<dyn ByteSource> = Arc::new(
        HttpByteSource::new(
            Arc::new(SystemClock::new()),
            HttpClientConfig {
                allow_private_network: true,
                ..HttpClientConfig::default()
            },
        )
        .unwrap(),
    );
    let http_orch = Arc::new(MediaDownloadOrchestrator::new(
        Arc::clone(&tc_mgr),
        http_bs,
        sink_factory,
        MediaOrchestratorConfig {
            safety_floor_bytes: 0,
            ..MediaOrchestratorConfig::default()
        },
    ));
    let auth = MediaAuthContext {
        allow_private_redirect: true,
        ..MediaAuthContext::default()
    };

    let same_profile = QualityProfile {
        id: "same".to_owned(),
        label: "720p".to_owned(),
        container_ext: "mp4".to_owned(),
        kind: QualityProfileKind::Progressive,
        height: Some(720),
        fps: None,
        video: Some(StreamSource {
            format_id: "18".to_owned(),
            url: format!("http://{addr}/v.mp4"),
            ext: "mp4".to_owned(),
            vcodec: Some("avc1".to_owned()),
            acodec: Some("mp4a".to_owned()),
            width: None,
            height: None,
            fps: None,
            tbr_kbps: None,
            filesize_bytes: Some(u64::try_from(VALID_MP4_MAGIC.len()).unwrap()),
            is_estimated_size: false,
            http_headers: BTreeMap::new(),
        }),
        audio: None,
        audio_transcode: AudioTranscodeTarget::Copy,
        total_size_bytes: Some(u64::try_from(VALID_MP4_MAGIC.len()).unwrap()),
        is_estimated_size: false,
    };

    let c1 = CancellationToken::new();
    let c2 = CancellationToken::new();
    let (r1, r2) = tokio::join!(
        http_orch.download_profile(
            &installed,
            MediaDownloadRequest {
                video_title: "Same Title".to_owned(),
                profile: same_profile.clone(),
                selected_subtitles: Vec::new(),
                chapters: Vec::new(),
                save_dir: save_dir.clone(),
                output_filename: None,
                auth: auth.clone(),
            },
            &c1,
            TraceId::new(),
        ),
        http_orch.download_profile(
            &installed,
            MediaDownloadRequest {
                video_title: "Same Title".to_owned(),
                profile: same_profile,
                selected_subtitles: Vec::new(),
                chapters: Vec::new(),
                save_dir: save_dir.clone(),
                output_filename: None,
                auth: auth.clone(),
            },
            &c2,
            TraceId::new(),
        ),
    );
    let out1 = r1.expect("concurrent download 1 must succeed");
    let out2 = r2.expect("concurrent download 2 must succeed");
    assert_ne!(
        out1.final_path, out2.final_path,
        "C3-052: concurrent jobs targeting the same title MUST resolve distinct non-overwriting paths"
    );

    // Lying `ext: "opus"` whose wire bytes are WebM EBML MUST still remux via FFmpeg `-f opus`!
    let lying_opus_profile = QualityProfile {
        id: "audio-opus-lying".to_owned(),
        label: "Audio Opus".to_owned(),
        container_ext: "opus".to_owned(),
        kind: QualityProfileKind::AudioOnly,
        height: None,
        fps: None,
        video: None,
        audio: Some(StreamSource {
            format_id: "251".to_owned(),
            url: format!("http://{addr}/lying.opus"),
            ext: "opus".to_owned(), // Lies about container extension!
            vcodec: None,
            acodec: Some("opus".to_owned()),
            width: None,
            height: None,
            fps: None,
            tbr_kbps: Some(160.0),
            filesize_bytes: Some(u64::try_from(VALID_WEBM_MAGIC.len()).unwrap()),
            is_estimated_size: false,
            http_headers: BTreeMap::new(),
        }),
        audio_transcode: AudioTranscodeTarget::Copy,
        total_size_bytes: Some(u64::try_from(VALID_WEBM_MAGIC.len()).unwrap()),
        is_estimated_size: false,
    };
    let lying_res = http_orch
        .download_profile(
            &installed,
            MediaDownloadRequest {
                video_title: "Lying Opus".to_owned(),
                profile: lying_opus_profile,
                selected_subtitles: Vec::new(),
                chapters: Vec::new(),
                save_dir: save_dir.clone(),
                output_filename: None,
                auth,
            },
            &CancellationToken::new(),
            TraceId::new(),
        )
        .await
        .expect("C3-039: lying ext:opus with WebM magic must remux cleanly");
    assert!(
        lying_res.muxed_with_ffmpeg,
        "C3-039: magic-byte WebM audio targeting .opus MUST invoke FFmpeg even when metadata ext says opus"
    );
    assert_eq!(
        sniff_container_from_magic(&fs::read(&lying_res.final_path).unwrap()),
        Some("opus")
    );
    assert_eq!(ledger.active_reserved_bytes(), 0);
    srv.abort();
}

/// Proves `0`-byte track boundary, direct `SpaceReservationGuard::try_grow_reservation` release on
/// drop, and `normalize_segmented_webvtt_chunk` / `select_subtitle_codec_for_container` contracts.
#[tokio::test]
async fn r3_t08_zero_byte_boundary_space_guard_grow_and_webvtt_unit_contracts() {
    use vortex_media::{
        SpaceReservationGuard, normalize_segmented_webvtt_chunk,
        select_subtitle_codec_for_container,
    };

    let tmp = TempDir::new().unwrap();
    let tc_root = tmp.path().join("toolchains");
    let save_dir = tmp.path().join("downloads");
    fs::create_dir_all(&save_dir).unwrap();
    let (tc_mgr, installed, _) = install_signed_contract_toolchains(&tc_root).await;

    // 1. 0-byte progressive track completes cleanly with 0 bytes and 0 leaked reservations
    let app = Router::new().route("/empty.mp4", get(|| async { Vec::<u8>::new() }));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let ledger = Arc::new(TrackingVolumeSpaceLedger::new(128 * 1024 * 1024));
    let sink_factory: Arc<dyn FileSinkFactory> = Arc::new(CustomLedgerSinkFactory {
        ledger: Arc::clone(&ledger),
        inner: SparseFileSinkFactory::default(),
    });
    let bs: Arc<dyn ByteSource> = Arc::new(
        HttpByteSource::new(
            Arc::new(SystemClock::new()),
            HttpClientConfig {
                allow_private_network: true,
                ..HttpClientConfig::default()
            },
        )
        .unwrap(),
    );
    let orch = MediaDownloadOrchestrator::new(
        tc_mgr,
        bs,
        sink_factory,
        MediaOrchestratorConfig {
            safety_floor_bytes: 0,
            ..MediaOrchestratorConfig::default()
        },
    );
    let zero_profile = QualityProfile {
        id: "zero".to_owned(),
        label: "Empty".to_owned(),
        container_ext: "mp4".to_owned(),
        kind: QualityProfileKind::Progressive,
        height: None,
        fps: None,
        video: Some(StreamSource {
            format_id: "0".to_owned(),
            url: format!("http://{addr}/empty.mp4"),
            ext: "mp4".to_owned(),
            vcodec: Some("avc1".to_owned()),
            acodec: None,
            width: None,
            height: None,
            fps: None,
            tbr_kbps: None,
            filesize_bytes: Some(0),
            is_estimated_size: false,
            http_headers: BTreeMap::new(),
        }),
        audio: None,
        audio_transcode: AudioTranscodeTarget::Copy,
        total_size_bytes: Some(0),
        is_estimated_size: false,
    };
    let zero_res = orch
        .download_profile(
            &installed,
            MediaDownloadRequest {
                video_title: "Zero Byte".to_owned(),
                profile: zero_profile,
                selected_subtitles: Vec::new(),
                chapters: Vec::new(),
                save_dir: save_dir.clone(),
                output_filename: Some("zero.mp4".to_owned()),
                auth: MediaAuthContext {
                    allow_private_redirect: true,
                    ..MediaAuthContext::default()
                },
            },
            &CancellationToken::new(),
            TraceId::new(),
        )
        .await
        .expect("0-byte track must not panic or corrupt");
    assert_eq!(zero_res.final_size_bytes, 0);
    assert_eq!(ledger.active_reserved_bytes(), 0);
    srv.abort();

    // 2. Direct SpaceReservationGuard::try_grow_reservation + overflow + Drop release
    {
        let guard = SpaceReservationGuard::reserve_initial_async(
            Arc::clone(&ledger) as Arc<dyn vortex_application::VolumeSpaceLedger>,
            save_dir,
            0,
            0,
            true,
            TraceId::new(),
        )
        .await
        .unwrap();
        assert_eq!(guard.reserved_bytes(), 64 * 1024 * 1024);
        guard
            .try_grow_reservation(32 * 1024 * 1024, TraceId::new())
            .expect("96 MiB <= 128 MiB must succeed");
        assert_eq!(guard.reserved_bytes(), 96 * 1024 * 1024);
        let err = guard
            .try_grow_reservation(64 * 1024 * 1024, TraceId::new())
            .expect_err("160 MiB > 128 MiB must fail");
        assert_eq!(err.code(), ErrorCode::DiskInsufficientSpace);
        let ov = guard
            .try_grow_reservation(u64::MAX, TraceId::new())
            .expect_err("u64::MAX growth must fail overflow");
        assert_eq!(ov.code(), ErrorCode::DiskInsufficientSpace);
    }
    assert_eq!(
        ledger.active_reserved_bytes(),
        0,
        "Drop must release every grown SpaceReservationId"
    );

    // 3. Subtitle codec selection & multi-segment WebVTT normalization
    assert_eq!(
        select_subtitle_codec_for_container("mp4", "vtt"),
        "mov_text"
    );
    assert_eq!(
        select_subtitle_codec_for_container("m4a", "srt"),
        "mov_text"
    );
    assert_eq!(select_subtitle_codec_for_container("mkv", "srt"), "srt");
    assert_eq!(select_subtitle_codec_for_container("mkv", "ass"), "ass");
    assert_eq!(select_subtitle_codec_for_container("webm", "vtt"), "webvtt");

    let mut vtt = Vec::new();
    normalize_segmented_webvtt_chunk(
        0,
        b"\xEF\xBB\xBFWEBVTT\r\nX-TIMESTAMP-MAP=MPEGTS:900000,LOCAL:00:00:00.000\r\n\r\n00:00:00.000 --> 00:00:01.000\r\nOne\r\n",
        &mut vtt,
    );
    normalize_segmented_webvtt_chunk(
        1,
        b"\xEF\xBB\xBFWEBVTT\nX-TIMESTAMP-MAP=MPEGTS:990000,LOCAL:00:00:01.000\n\n00:00:01.000 --> 00:00:02.000\nTwo\n",
        &mut vtt,
    );
    let text = String::from_utf8(vtt).unwrap();
    assert_eq!(text.matches("WEBVTT").count(), 1);
    assert!(!text.contains("X-TIMESTAMP-MAP"));
    assert!(text.contains("One\n\n00:00:01.000 --> 00:00:02.000\nTwo\n"));
}
