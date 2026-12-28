//! Muxer & streaming contract verification suite (`W3-R3-22`..`W3-R3-24` | `C3-051`, `C3-052`,
//! `C3-053` + `C3-039` `-f opus`).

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
use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;

use axum::Router;
use axum::extract::Path as AxumPath;
use axum::routing::get;
use contract_shims::{
    CustomLedgerSinkFactory, TrackingVolumeSpaceLedger, VALID_MP4_MAGIC, VALID_WEBM_MAGIC,
    compiled_contract_shims, install_signed_contract_toolchains, valid_mpegts_bytes,
};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use vortex_application::{ByteSource, FileSinkFactory};
use vortex_domain::SystemClock;
use vortex_error::{ErrorCode, TraceId};
use vortex_io::SparseFileSinkFactory;
use vortex_media::{
    AudioTranscodeTarget, FfmpegMuxer, LocalSubtitleInput, MediaAuthContext, MediaChapter,
    MediaDownloadOrchestrator, MediaDownloadRequest, MediaOrchestratorConfig, MuxConfig,
    MuxRequest, QualityProfile, QualityProfileKind, StreamDownloadRequest, StreamSource,
    sniff_container_from_magic,
};
use vortex_net::{HttpByteSource, HttpClientConfig};

/// `W3-R3-22` (`C3-051`):
/// 1. `.mp4` with 1 video, 1 audio, 2 multi-segment `WebVTT` subtitles (each segment starting with
///    `WEBVTT\nX-TIMESTAMP-MAP=...`), and `ffmetadata` chapters -> normalized single-header `.vtt`
///    + `-c:s mov_text` + `-f ffmetadata`.
/// 2. `.mkv` with `.srt` subtitle -> keeps `-c:s srt`.
/// 3. `Mp3Best` -> reports 0 subtitles, 0 chapters, rejects non-`.mp3` output extensions, and
///    matches `tools/ffmpeg-min-build/build-ffmpeg-min.sh` enabled flags 1:1.
#[tokio::test]
async fn w3_r3_22_c3_051_mp4_mov_text_multi_segment_webvtt_mkv_srt_and_mp3_stream_count() {
    let tmp = TempDir::new().unwrap();
    let tc_root = tmp.path().join("toolchains");
    let work_dir = tmp.path().join("work");
    fs::create_dir_all(&work_dir).unwrap();
    let (tc_mgr, installed, _) = install_signed_contract_toolchains(&tc_root).await;

    // (1) Multi-segment HLS WebVTT + video + audio + chapters into `.mp4`
    let master = "\
#EXTM3U
#EXT-X-VERSION:4
#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID=\"aud\",NAME=\"English\",LANGUAGE=\"en\",DEFAULT=YES,URI=\"audio.m3u8\"
#EXT-X-MEDIA:TYPE=SUBTITLES,GROUP-ID=\"sub\",NAME=\"English\",LANGUAGE=\"en\",URI=\"sub_en.m3u8\"
#EXT-X-MEDIA:TYPE=SUBTITLES,GROUP-ID=\"sub\",NAME=\"Arabic\",LANGUAGE=\"ar\",URI=\"sub_ar.m3u8\"
#EXT-X-STREAM-INF:BANDWIDTH=3000000,RESOLUTION=1280x720,CODECS=\"avc1.640028,mp4a.40.2\",AUDIO=\"aud\",SUBTITLES=\"sub\"
video.m3u8
";
    let vtt_seg0 = "\u{FEFF}WEBVTT\r\nX-TIMESTAMP-MAP=MPEGTS:900000,LOCAL:00:00:00.000\r\n\r\n00:00:00.000 --> 00:00:02.000\r\nLine 1\r\n";
    let vtt_seg1 = "\u{FEFF}WEBVTT\nX-TIMESTAMP-MAP=MPEGTS:1080000,LOCAL:00:00:02.000\n\n00:00:02.000 --> 00:00:04.000\nLine 2\n";
    let ts_seg = valid_mpegts_bytes(2);
    let mp4_audio = VALID_MP4_MAGIC.to_vec();

    let app = Router::new()
        .route("/m/master.m3u8", get(move || async move { master }))
        .route(
            "/m/video.m3u8",
            get(|| async { "#EXTM3U\n#EXTINF:2,\nv0.ts\n#EXT-X-ENDLIST\n" }),
        )
        .route(
            "/m/audio.m3u8",
            get(|| async { "#EXTM3U\n#EXTINF:2,\na0.m4a\n#EXT-X-ENDLIST\n" }),
        )
        .route(
            "/m/sub_en.m3u8",
            get(|| async { "#EXTM3U\n#EXTINF:2,\nen0.vtt\n#EXTINF:2,\nen1.vtt\n#EXT-X-ENDLIST\n" }),
        )
        .route(
            "/m/sub_ar.m3u8",
            get(|| async { "#EXTM3U\n#EXTINF:2,\nar0.vtt\n#EXTINF:2,\nar1.vtt\n#EXT-X-ENDLIST\n" }),
        )
        .route("/m/v0.ts", get(move || async move { ts_seg.clone() }))
        .route("/m/a0.m4a", get(move || async move { mp4_audio.clone() }))
        .route("/m/en0.vtt", get(move || async move { vtt_seg0 }))
        .route("/m/en1.vtt", get(move || async move { vtt_seg1 }))
        .route("/m/ar0.vtt", get(move || async move { vtt_seg0 }))
        .route("/m/ar1.vtt", get(move || async move { vtt_seg1 }));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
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
        Arc::clone(&tc_mgr),
        Arc::clone(&bs),
        Arc::new(SparseFileSinkFactory::default()),
        MediaOrchestratorConfig::default(),
    );
    let auth = MediaAuthContext {
        allow_private_redirect: true,
        ..MediaAuthContext::default()
    };
    let inspected = orch
        .inspect_stream_manifest(
            &format!("http://{addr}/m/master.m3u8"),
            &auth,
            &CancellationToken::new(),
            TraceId::new(),
        )
        .await
        .unwrap();
    let hls_save = tmp.path().join("mp4_sub_out");
    fs::create_dir_all(&hls_save).unwrap();
    let mut stream_req =
        StreamDownloadRequest::new("multi_vtt_mp4", inspected.profiles[0].clone(), hls_save);
    stream_req.auth = auth.clone();
    stream_req.selected_subtitles = inspected.subtitles;
    stream_req.chapters = vec![MediaChapter {
        start_time_secs: 0.0,
        end_time_secs: 4.0,
        title: "Opening".to_owned(),
    }];
    let mp4_res = orch
        .download_stream_profile(
            &installed,
            stream_req,
            &CancellationToken::new(),
            TraceId::new(),
        )
        .await
        .expect("W3-R3-22: multi-segment WebVTT + chapters into MP4 must satisfy contract shim");
    let mp4_bytes = fs::read(&mp4_res.final_path).unwrap();
    let mp4_report = String::from_utf8_lossy(&mp4_bytes);
    assert!(
        mp4_report.contains("-c:s|mov_text"),
        "missing -c:s mov_text: {mp4_report}"
    );
    assert!(
        mp4_report.contains("-f|ffmetadata"),
        "missing -f ffmetadata: {mp4_report}"
    );
    assert_eq!(mp4_res.embedded_subtitles, 2);
    assert_eq!(mp4_res.embedded_chapters, 1);

    // (2) `.mkv` output with `.srt` subtitle keeps `-c:s srt`
    let video_mkv = work_dir.join("v.webm");
    let sub_srt = work_dir.join("en.srt");
    fs::write(&video_mkv, VALID_WEBM_MAGIC).unwrap();
    fs::write(&sub_srt, "1\n00:00:00,000 --> 00:00:02,000\nHello\n").unwrap();
    let muxer = FfmpegMuxer::new(Arc::clone(&tc_mgr), MuxConfig::default());
    let mkv_out = muxer
        .mux(
            &installed,
            &MuxRequest {
                video_path: Some(video_mkv),
                audio_path: None,
                subtitles: vec![LocalSubtitleInput {
                    language: "en".to_owned(),
                    path: sub_srt,
                }],
                chapters: Vec::new(),
                audio_transcode: AudioTranscodeTarget::Copy,
                final_path: work_dir.join("out.mkv"),
                cleanup_temp_inputs: true,
            },
            &CancellationToken::new(),
            TraceId::new(),
        )
        .await
        .expect("MKV with SRT must succeed");
    let mkv_bytes = fs::read(&mkv_out.final_path).unwrap();
    let mkv_audit = String::from_utf8_lossy(&mkv_bytes);
    assert!(
        mkv_audit.contains("-c:s|srt"),
        "MKV must keep -c:s srt: {mkv_audit}"
    );

    // (3) `Mp3Best` reports 0 subtitles & 0 chapters even when caller supplies them, and rejects `.exe`
    let mp3_save = tmp.path().join("mp3_out");
    fs::create_dir_all(&mp3_save).unwrap();
    let mp3_profile = QualityProfile {
        id: "audio-mp3".to_owned(),
        label: "Audio MP3".to_owned(),
        container_ext: "mp3".to_owned(),
        kind: QualityProfileKind::AudioOnly,
        height: None,
        fps: None,
        video: None,
        audio: Some(StreamSource {
            format_id: "140".to_owned(),
            url: format!("http://{addr}/m/a0.m4a"),
            ext: "m4a".to_owned(),
            vcodec: None,
            acodec: Some("mp4a.40.2".to_owned()),
            width: None,
            height: None,
            fps: None,
            tbr_kbps: Some(128.0),
            filesize_bytes: Some(u64::try_from(VALID_MP4_MAGIC.len()).unwrap()),
            is_estimated_size: false,
            http_headers: BTreeMap::new(),
        }),
        audio_transcode: AudioTranscodeTarget::Mp3Best,
        total_size_bytes: Some(u64::try_from(VALID_MP4_MAGIC.len()).unwrap()),
        is_estimated_size: false,
    };
    let mp3_res = orch
        .download_profile(
            &installed,
            MediaDownloadRequest {
                video_title: "Song".to_owned(),
                profile: mp3_profile.clone(),
                selected_subtitles: vec![vortex_media::SubtitleTrack {
                    language: "en".to_owned(),
                    name: Some("English".to_owned()),
                    ext: "vtt".to_owned(),
                    url: format!("http://{addr}/m/en0.vtt"),
                    is_auto_generated: false,
                }],
                chapters: vec![MediaChapter {
                    start_time_secs: 0.0,
                    end_time_secs: 10.0,
                    title: "Intro".to_owned(),
                }],
                save_dir: mp3_save.clone(),
                output_filename: Some("song.mp3".to_owned()),
                auth: auth.clone(),
            },
            &CancellationToken::new(),
            TraceId::new(),
        )
        .await
        .expect("Mp3Best download must succeed");
    assert_eq!(
        mp3_res.embedded_subtitles, 0,
        "C3-051: Mp3Best skips subtitles and MUST report embedded_subtitles == 0"
    );
    assert_eq!(
        mp3_res.embedded_chapters, 0,
        "C3-051: Mp3Best skips chapters and MUST report embedded_chapters == 0"
    );
    assert_eq!(
        sniff_container_from_magic(&fs::read(&mp3_res.final_path).unwrap()),
        Some("mp3")
    );

    // Reject non-mp3 extension (e.g., `.exe`) on Mp3Best!
    let bad_ext_err = orch
        .download_profile(
            &installed,
            MediaDownloadRequest {
                video_title: "Bad".to_owned(),
                profile: mp3_profile,
                selected_subtitles: Vec::new(),
                chapters: Vec::new(),
                save_dir: mp3_save,
                output_filename: Some("dropper.exe".to_owned()),
                auth,
            },
            &CancellationToken::new(),
            TraceId::new(),
        )
        .await
        .expect_err("C3-051: Mp3Best with .exe extension must be rejected");
    assert_eq!(bad_ext_err.code(), ErrorCode::SecPolicyViolation);

    // (4) Cross-check build-ffmpeg-min.sh 1:1 parity
    let recipe_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tools/ffmpeg-min-build/build-ffmpeg-min.sh");
    let recipe = fs::read_to_string(&recipe_path).expect("read build-ffmpeg-min.sh");
    for required in [
        "--enable-protocol=file,pipe",
        "--enable-encoder=aac,libmp3lame,libopus,flac,pcm_s16le,mov_text,srt,subrip,webvtt,ass,ssa",
        "--enable-demuxer=mov,matroska,mpegts,mp3,ogg,flac,aac,ac3,eac3,wav,concat,ffmetadata,srt,webvtt,ass,ttml",
        "--enable-muxer=mp4,mov,ipod,matroska,webm,mpegts,mp3,ogg,opus,flac,adts,wav,ffmetadata,srt,webvtt,ass",
    ] {
        assert!(
            recipe.contains(required),
            "build-ffmpeg-min.sh missing required flag: {required}"
        );
    }

    srv.abort();
}

/// `W3-R3-23` (`C3-052`):
/// 1. Unknown-size HLS download producing `150 MiB` (`15 × 10 MiB`) of tracks on a mock
///    `VolumeSpaceLedger` with only `220 MiB` free (`< 2 × 150 = 300 MiB` mux peak) aborts
///    cleanly with `ErrorCode::DiskInsufficientSpace`, releases all reservations (`0`), and
///    deletes `.vortex_media_<id>/` (`0` orphan files).
/// 2. Video title `"Lecture 1/2: Intro\\Basics"` when `"Lecture 1_2_ Intro_Basics.mp4"` already
///    exists resolves to `"Lecture 1_2_ Intro_Basics (1).mp4"` without overwriting existing file.
#[tokio::test]
async fn w3_r3_23_c3_052_dynamic_2x_space_growth_staging_cleanup_and_slash_title_collision() {
    let tmp = TempDir::new().unwrap();
    let tc_root = tmp.path().join("toolchains");
    let save_dir = tmp.path().join("downloads");
    fs::create_dir_all(&save_dir).unwrap();

    let (tc_mgr, installed, _) = install_signed_contract_toolchains(&tc_root).await;

    // Build a 15-segment × 10 MiB = 150 MiB unknown-size HLS playlist (`no bandwidth_bps`).
    let mut playlist = String::from("#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-TARGETDURATION:4\n");
    for i in 0..15 {
        let _ = writeln!(playlist, "#EXTINF:4.0,\nseg_{i}.ts");
    }
    playlist.push_str("#EXT-X-ENDLIST\n");

    let seg_10m = Arc::new(valid_mpegts_bytes((10 * 1024 * 1024) / 188 + 1));
    let small_mp4 = Arc::new(VALID_MP4_MAGIC.to_vec());

    let app = Router::new()
        .route(
            "/big/index.m3u8",
            get(move || async move { playlist.clone() }),
        )
        .route(
            "/big/{seg}",
            get(move |AxumPath(_seg): AxumPath<String>| {
                let data = Arc::clone(&seg_10m);
                async move { (*data).clone() }
            }),
        )
        .route(
            "/small/clip.mp4",
            get(move || {
                let data = Arc::clone(&small_mp4);
                async move { (*data).clone() }
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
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
    let ledger = Arc::new(TrackingVolumeSpaceLedger::new(220 * 1024 * 1024));
    let sink_factory: Arc<dyn FileSinkFactory> = Arc::new(CustomLedgerSinkFactory {
        ledger: Arc::clone(&ledger),
        inner: SparseFileSinkFactory::default(),
    });
    let orch = MediaDownloadOrchestrator::new(
        Arc::clone(&tc_mgr),
        bs,
        sink_factory,
        MediaOrchestratorConfig {
            safety_floor_bytes: 0,
            ..MediaOrchestratorConfig::default()
        },
    );
    let auth = MediaAuthContext {
        allow_private_redirect: true,
        ..MediaAuthContext::default()
    };

    // (1) Unknown-size 150 MiB HLS on 220 MiB free disk -> dynamic 2x reservation aborts with VTX-DISK-001
    let inspected = orch
        .inspect_stream_manifest(
            &format!("http://{addr}/big/index.m3u8"),
            &auth,
            &CancellationToken::new(),
            TraceId::new(),
        )
        .await
        .unwrap();
    assert!(
        inspected.profiles[0].estimated_size_bytes.is_none(),
        "test fixture must be unknown-size"
    );
    let mut big_req = StreamDownloadRequest::new(
        "huge_unknown_hls",
        inspected.profiles[0].clone(),
        save_dir.clone(),
    );
    big_req.auth = auth.clone();
    big_req.max_segment_concurrency = 2;

    let disk_err = orch
        .download_stream_profile(
            &installed,
            big_req,
            &CancellationToken::new(),
            TraceId::new(),
        )
        .await
        .expect_err("W3-R3-23: dynamic 2x growth must abort with DiskInsufficientSpace once 2 * written > 220 MiB");
    assert_eq!(disk_err.code(), ErrorCode::DiskInsufficientSpace);
    assert_eq!(
        ledger.active_reserved_bytes(),
        0,
        "all dynamic reservations MUST be released on failure"
    );
    assert_eq!(
        fs::read_dir(&save_dir).unwrap().count(),
        0,
        "StagingCleanupGuard MUST delete .vortex_media_<id>/ leaving 0 orphan files"
    );

    // (2) Slash/backslash title sanitization + collision resolution (zero silent overwrite!)
    let existing_path = save_dir.join("Lecture 1_2_ Intro_Basics.mp4");
    fs::write(&existing_path, b"PRE_EXISTING_USER_FILE_DO_NOT_OVERWRITE").unwrap();

    let small_profile = QualityProfile {
        id: "prog-small".to_owned(),
        label: "720p".to_owned(),
        container_ext: "mp4".to_owned(),
        kind: QualityProfileKind::Progressive,
        height: Some(720),
        fps: None,
        video: Some(StreamSource {
            format_id: "18".to_owned(),
            url: format!("http://{addr}/small/clip.mp4"),
            ext: "mp4".to_owned(),
            vcodec: Some("avc1".to_owned()),
            acodec: Some("mp4a".to_owned()),
            width: Some(1280),
            height: Some(720),
            fps: Some(30.0),
            tbr_kbps: Some(500.0),
            filesize_bytes: Some(u64::try_from(VALID_MP4_MAGIC.len()).unwrap()),
            is_estimated_size: false,
            http_headers: BTreeMap::new(),
        }),
        audio: None,
        audio_transcode: AudioTranscodeTarget::Copy,
        total_size_bytes: Some(u64::try_from(VALID_MP4_MAGIC.len()).unwrap()),
        is_estimated_size: false,
    };
    let title_res = orch
        .download_profile(
            &installed,
            MediaDownloadRequest {
                video_title: "Lecture 1/2: Intro\\Basics".to_owned(),
                profile: small_profile,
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
        .expect("slash-title download must succeed");
    assert_eq!(
        title_res.final_path.file_name().and_then(|n| n.to_str()),
        Some("Lecture 1_2_ Intro_Basics (1).mp4"),
        "W3-R3-23: slash/backslash title MUST preserve prefix and resolve collision to ` (1).mp4`"
    );
    assert_eq!(
        fs::read(&existing_path).unwrap(),
        b"PRE_EXISTING_USER_FILE_DO_NOT_OVERWRITE",
        "existing file MUST NOT be overwritten"
    );

    srv.abort();
}

/// `W3-R3-24` (`C3-053`) + `C3-039`:
/// 1. Positive `.mp4` + `.vtt` (`-c:s mov_text`) and `.opus` (`-f opus` from `WebM` EBML) through
///    strict `ContractFfmpegShim` produce valid `ftyp` and `OggS` + `OpusHead` magic bytes.
/// 2. Negative invocations directly against `ContractFfmpegShim` without `-c:s mov_text`,
///    without `-f opus`, without `-protocol_whitelist file`, or with `WebM` bytes labeled `-f mov`
///    exit non-zero (`exit(2)`), proving false-green stubs are eliminated.
#[tokio::test]
async fn w3_r3_24_c3_053_and_c3_039_contract_shims_verify_positive_and_reject_negative_invocations()
{
    let tmp = TempDir::new().unwrap();
    let tc_root = tmp.path().join("toolchains");
    let work_dir = tmp.path().join("work");
    fs::create_dir_all(&work_dir).unwrap();

    let (tc_mgr, installed, _) = install_signed_contract_toolchains(&tc_root).await;
    let muxer = FfmpegMuxer::new(Arc::clone(&tc_mgr), MuxConfig::default());

    // (1a) Positive WebM -> .opus remux (`C3-039`)
    let webm_audio = work_dir.join("audio_track.webm");
    fs::write(&webm_audio, VALID_WEBM_MAGIC).unwrap();
    let opus_out_path = work_dir.join("remuxed.opus");
    let opus_out = muxer
        .mux(
            &installed,
            &MuxRequest {
                video_path: None,
                audio_path: Some(webm_audio.clone()),
                subtitles: Vec::new(),
                chapters: Vec::new(),
                audio_transcode: AudioTranscodeTarget::Copy,
                final_path: opus_out_path.clone(),
                cleanup_temp_inputs: false,
            },
            &CancellationToken::new(),
            TraceId::new(),
        )
        .await
        .expect("C3-039: WebM -> .opus remux must pass contract shim");
    let opus_bytes = fs::read(&opus_out.final_path).unwrap();
    assert_eq!(
        sniff_container_from_magic(&opus_bytes),
        Some("opus"),
        "output .opus MUST carry OggS + OpusHead magic"
    );

    // (1b) Positive MP4 + VTT (`-c:s mov_text`)
    let mp4_in = work_dir.join("v.mp4");
    let vtt_in = work_dir.join("en.vtt");
    fs::write(&mp4_in, VALID_MP4_MAGIC).unwrap();
    fs::write(&vtt_in, "WEBVTT\n\n00:00:00.000 --> 00:00:02.000\nHi\n").unwrap();
    let mp4_out = muxer
        .mux(
            &installed,
            &MuxRequest {
                video_path: Some(mp4_in.clone()),
                audio_path: None,
                subtitles: vec![LocalSubtitleInput {
                    language: "en".to_owned(),
                    path: vtt_in.clone(),
                }],
                chapters: Vec::new(),
                audio_transcode: AudioTranscodeTarget::Copy,
                final_path: work_dir.join("valid_sub.mp4"),
                cleanup_temp_inputs: false,
            },
            &CancellationToken::new(),
            TraceId::new(),
        )
        .await
        .expect("MP4 + VTT must pass contract shim");
    assert_eq!(
        sniff_container_from_magic(&fs::read(&mp4_out.final_path).unwrap()),
        Some("mp4")
    );

    // (2) Negative invocations against the strict contract shim MUST exit non-zero!
    let shim_exe = &compiled_contract_shims().ffmpeg_exe_path;
    let mp4_file_arg = format!("file:{}", mp4_in.display());
    let vtt_file_arg = format!("file:{}", vtt_in.display());
    let webm_file_arg = format!("file:{}", webm_audio.display());
    let neg_out_mp4 = format!("file:{}", work_dir.join("neg.mp4.vortex.muxing").display());
    let neg_out_opus = format!("file:{}", work_dir.join("neg.opus.vortex.muxing").display());

    // Neg A: MP4 + VTT with `-c copy` (missing `-c:s mov_text`) -> MUST exit non-zero
    let st_no_mov_text = Command::new(shim_exe)
        .env_clear()
        .args([
            "-nostdin",
            "-y",
            "-loglevel",
            "error",
            "-protocol_whitelist",
            "file",
            "-f",
            "mov",
            "-i",
            &mp4_file_arg,
            "-protocol_whitelist",
            "file",
            "-f",
            "webvtt",
            "-i",
            &vtt_file_arg,
            "-c",
            "copy",
            "-f",
            "mp4",
            &neg_out_mp4,
        ])
        .status()
        .unwrap();
    assert!(
        !st_no_mov_text.success(),
        "W3-R3-24: contract shim MUST reject MP4 + VTT without -c:s mov_text"
    );

    // Neg B: Raw WebM bytes passed as `-f mov` -> MUST exit non-zero
    let st_wrong_magic = Command::new(shim_exe)
        .env_clear()
        .args([
            "-nostdin",
            "-y",
            "-loglevel",
            "error",
            "-protocol_whitelist",
            "file",
            "-f",
            "mov",
            "-i",
            &webm_file_arg,
            "-c",
            "copy",
            "-f",
            "mp4",
            &neg_out_mp4,
        ])
        .status()
        .unwrap();
    assert!(
        !st_wrong_magic.success(),
        "W3-R3-24: contract shim MUST reject WebM EBML magic disguised as -f mov"
    );

    // Neg C: `.opus` output missing `-f opus` -> MUST exit non-zero
    let st_no_opus_fmt = Command::new(shim_exe)
        .env_clear()
        .args([
            "-nostdin",
            "-y",
            "-loglevel",
            "error",
            "-protocol_whitelist",
            "file",
            "-f",
            "matroska",
            "-i",
            &webm_file_arg,
            "-vn",
            "-c:a",
            "copy",
            "-f",
            "webm",
            &neg_out_opus,
        ])
        .status()
        .unwrap();
    assert!(
        !st_no_opus_fmt.success(),
        "W3-R3-24: contract shim MUST reject .opus output without -f opus"
    );

    // Neg D: Missing `-protocol_whitelist file` -> MUST exit non-zero
    let st_no_wl = Command::new(shim_exe)
        .env_clear()
        .args([
            "-nostdin",
            "-y",
            "-loglevel",
            "error",
            "-f",
            "mov",
            "-i",
            &mp4_file_arg,
            "-c",
            "copy",
            "-f",
            "mp4",
            &neg_out_mp4,
        ])
        .status()
        .unwrap();
    assert!(
        !st_no_wl.success(),
        "W3-R3-24: contract shim MUST reject missing -protocol_whitelist file"
    );
}
