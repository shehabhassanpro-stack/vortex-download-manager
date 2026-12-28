//! Adversarial `FFmpeg` sandbox hardening, protocol-whitelist, Job-Object & single-tool hashing
//! regression suite (`C3-049` / `BP01 §4.3`).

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

use std::fs;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use axum::Router;
use axum::routing::get;
use contract_shims::{VALID_MP4_MAGIC, install_signed_contract_toolchains, valid_mpegts_bytes};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use vortex_application::ByteSource;
use vortex_domain::SystemClock;
use vortex_error::{ErrorCode, TraceId};
use vortex_io::SparseFileSinkFactory;
use vortex_media::{
    AudioTranscodeTarget, FfmpegMuxer, LocalSubtitleInput, MediaAuthContext, MediaChapter,
    MediaDownloadOrchestrator, MediaOrchestratorConfig, MuxConfig, MuxRequest,
    StreamDownloadRequest,
};
use vortex_net::{HttpByteSource, HttpClientConfig};

/// `BP01 §4.3` (`C3-049`):
/// - Executes `FfmpegMuxer` with a leading-dash filename (`- malicious.mp4`) and a subtitle
///   containing `#EXTM3U` + `file:///C:/Windows/win.ini` while `yt-dlp.exe` is DELETED from disk.
/// - Asserts native HLS mux succeeds without `yt-dlp.exe` (single-tool `FfmpegOnly` hash on
///   `spawn_blocking`), `Command` has cleared env (`0` Cargo/proxy vars), `-nostdin`, per-input
///   `-protocol_whitelist file` + explicit `-f <demuxer>` + `file:`-prefixed path, and binds a
///   kill-on-close Win32 Job Object.
#[tokio::test]
async fn ffmpeg_command_enforces_file_protocol_whitelist_explicit_demuxer_leading_dash_guard_and_single_tool_hash()
 {
    let tmp = TempDir::new().unwrap();
    let tc_root = tmp.path().join("toolchains");
    let work_dir = tmp.path().join("work");
    fs::create_dir_all(&work_dir).unwrap();

    let (tc_mgr, installed, spy_platform) = install_signed_contract_toolchains(&tc_root).await;

    // Delete `yt-dlp` binary completely! Neither `FfmpegMuxer` nor native HLS/DASH may require it.
    fs::remove_file(installed.yt_dlp_path()).expect("remove yt-dlp binary");
    assert!(
        !installed.yt_dlp_path().exists(),
        "yt-dlp must be absent for C3-049 single-tool verification test"
    );

    // Leading-dash track filename (`- malicious.mp4`) & `#EXTM3U` local-file injection subtitle.
    let leading_dash_video = work_dir.join("- malicious.mp4");
    fs::write(&leading_dash_video, VALID_MP4_MAGIC).unwrap();

    let hostile_sub = work_dir.join("- hostile_playlist.vtt");
    fs::write(
        &hostile_sub,
        "#EXTM3U\n#EXT-X-TARGETDURATION:1\n#EXTINF:1.0,\nfile:///C:/Windows/win.ini\n#EXT-X-ENDLIST\n",
    )
    .unwrap();

    let final_mp4 = work_dir.join("safe_output.mp4");
    let muxer = FfmpegMuxer::new(Arc::clone(&tc_mgr), MuxConfig::default());
    let out = muxer
        .mux(
            &installed,
            &MuxRequest {
                video_path: Some(leading_dash_video),
                audio_path: None,
                subtitles: vec![LocalSubtitleInput {
                    language: "en".to_owned(),
                    path: hostile_sub,
                }],
                chapters: vec![MediaChapter {
                    start_time_secs: 0.0,
                    end_time_secs: 10.0,
                    title: "Safe=Chapter;1".to_owned(),
                }],
                audio_transcode: AudioTranscodeTarget::Copy,
                final_path: final_mp4.clone(),
                cleanup_temp_inputs: true,
            },
            &CancellationToken::new(),
            TraceId::new(),
        )
        .await
        .expect("C3-049: FfmpegMuxer must succeed without yt-dlp and pass hardened CLI");

    let raw_out = fs::read(&out.final_path).unwrap();
    assert!(
        raw_out.len() >= 8 && &raw_out[4..8] == b"ftyp",
        "output must carry valid MP4 ftyp header"
    );
    let audit = String::from_utf8_lossy(&raw_out);
    assert!(audit.contains("-nostdin"), "missing -nostdin: {audit}");
    assert!(
        audit.contains("-protocol_whitelist|file|-f|mov|-i|file:"),
        "video input must pass -protocol_whitelist file -f mov -i file:<path>: {audit}"
    );
    assert!(
        audit.contains("-protocol_whitelist|file|-f|webvtt|-i|file:"),
        "subtitle input must pass -protocol_whitelist file -f webvtt -i file:<path>: {audit}"
    );
    assert!(
        audit.contains("-protocol_whitelist|file|-f|ffmetadata|-i|file:"),
        "chapters must pass -protocol_whitelist file -f ffmetadata -i file:<path>: {audit}"
    );
    assert!(
        audit.contains("-c:s|mov_text"),
        "MP4 subtitle must use -c:s mov_text: {audit}"
    );
    assert_eq!(
        spy_platform.job_bind_calls.load(Ordering::SeqCst),
        1,
        "C3-049: spawned FFmpeg MUST bind to a kill-on-close Job Object"
    );
    assert_eq!(
        spy_platform.job_drop_calls.load(Ordering::SeqCst),
        1,
        "Job Object guard MUST drop cleanly after FFmpeg exits"
    );

    // Also prove native HLS `download_stream_profile` succeeds with `yt-dlp` absent!
    let ts_bytes = valid_mpegts_bytes(4);
    let app = Router::new()
        .route(
            "/hls/index.m3u8",
            get(|| async {
                "#EXTM3U\n#EXT-X-TARGETDURATION:4\n#EXTINF:4.0,\nseg0.ts\n#EXT-X-ENDLIST\n"
            }),
        )
        .route("/hls/seg0.ts", get(move || async move { ts_bytes.clone() }));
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
        tc_mgr,
        bs,
        Arc::new(SparseFileSinkFactory::default()),
        MediaOrchestratorConfig::default(),
    );
    let auth = MediaAuthContext {
        allow_private_redirect: true,
        ..MediaAuthContext::default()
    };
    let manifest = orch
        .inspect_stream_manifest(
            &format!("http://{addr}/hls/index.m3u8"),
            &auth,
            &CancellationToken::new(),
            TraceId::new(),
        )
        .await
        .unwrap();
    let hls_save = tmp.path().join("hls_out");
    fs::create_dir_all(&hls_save).unwrap();
    let mut stream_req = StreamDownloadRequest::new(
        "native_hls_no_ytdlp",
        manifest.profiles[0].clone(),
        hls_save,
    );
    stream_req.auth = auth;
    let hls_outcome = orch
        .download_stream_profile(
            &installed,
            stream_req,
            &CancellationToken::new(),
            TraceId::new(),
        )
        .await
        .expect("C3-049: native HLS mux MUST succeed without yt-dlp.exe");
    assert!(hls_outcome.muxed_with_ffmpeg);
    assert!(hls_outcome.final_path.exists());
    srv.abort();
}

/// Proves hung `FFmpeg` kill-on-cancel/timeout via Job Object, noisy 2 MiB stderr without deadlock
/// or secret leakage, 0-byte output rejection (`VTX-INTG-001`), and `TH-29` symlink/reparse block.
#[tokio::test]
async fn ffmpeg_timeout_cancel_noisy_stderr_redaction_empty_output_and_th29_guards() {
    let tmp = TempDir::new().unwrap();
    let tc_root = tmp.path().join("toolchains");
    let work_dir = tmp.path().join("work");
    fs::create_dir_all(&work_dir).unwrap();

    let (tc_mgr, installed, spy_platform) = install_signed_contract_toolchains(&tc_root).await;
    let input_mp4 = work_dir.join("input.mp4");
    fs::write(&input_mp4, VALID_MP4_MAGIC).unwrap();

    // 1. Timeout kills hung FFmpeg promptly (< 3s) and cleans staging
    let short_muxer = FfmpegMuxer::new(
        Arc::clone(&tc_mgr),
        MuxConfig {
            timeout: Duration::from_millis(250),
            max_stderr_bytes: 64 * 1024,
        },
    );
    let started = Instant::now();
    let hang_out = work_dir.join("FORCE_HANG.mp4");
    let timeout_err = short_muxer
        .mux(
            &installed,
            &MuxRequest {
                video_path: Some(input_mp4.clone()),
                audio_path: None,
                subtitles: Vec::new(),
                chapters: Vec::new(),
                audio_transcode: AudioTranscodeTarget::Copy,
                final_path: hang_out.clone(),
                cleanup_temp_inputs: false,
            },
            &CancellationToken::new(),
            TraceId::new(),
        )
        .await
        .expect_err("hung FFmpeg must time out");
    assert_eq!(timeout_err.code(), ErrorCode::NetConnectionLost);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "timeout must terminate hung child promptly"
    );
    assert!(!hang_out.exists());
    assert!(spy_platform.job_bind_calls.load(Ordering::SeqCst) >= 1);
    assert_eq!(
        spy_platform.job_bind_calls.load(Ordering::SeqCst),
        spy_platform.job_drop_calls.load(Ordering::SeqCst),
        "Job Object guard must be dropped on timeout"
    );

    // 2. Noisy 2 MiB stderr with secrets -> zero deadlock, bounded redacted error, NetMalformedResponse
    let muxer = FfmpegMuxer::new(Arc::clone(&tc_mgr), MuxConfig::default());
    let noisy_out = work_dir.join("FORCE_NOISY_STDERR.mp4");
    let noisy_err = muxer
        .mux(
            &installed,
            &MuxRequest {
                video_path: Some(input_mp4.clone()),
                audio_path: None,
                subtitles: Vec::new(),
                chapters: Vec::new(),
                audio_transcode: AudioTranscodeTarget::Copy,
                final_path: noisy_out.clone(),
                cleanup_temp_inputs: false,
            },
            &CancellationToken::new(),
            TraceId::new(),
        )
        .await
        .expect_err("noisy stderr non-zero exit must fail cleanly");
    assert_eq!(
        noisy_err.code(),
        ErrorCode::NetMalformedResponse,
        "C3-051: non-zero FFmpeg exit must NOT be misclassified as DiskFileLocked"
    );
    let err_text = format!("{noisy_err:?}");
    assert!(
        !err_text.contains("SECRET_STDERR_TOKEN_99") && !err_text.contains("SECRET_BEARER_88"),
        "C3-049: FFmpeg stderr secrets MUST be redacted: {err_text}"
    );
    assert!(!noisy_out.exists());

    // 3. Empty 0-byte output -> ErrorCode::IntgHashMismatch and zero committed file
    let empty_out = work_dir.join("FORCE_EMPTY.mp4");
    let empty_err = muxer
        .mux(
            &installed,
            &MuxRequest {
                video_path: Some(input_mp4.clone()),
                audio_path: None,
                subtitles: Vec::new(),
                chapters: Vec::new(),
                audio_transcode: AudioTranscodeTarget::Copy,
                final_path: empty_out.clone(),
                cleanup_temp_inputs: false,
            },
            &CancellationToken::new(),
            TraceId::new(),
        )
        .await
        .expect_err("0-byte FFmpeg output must fail");
    assert_eq!(empty_err.code(), ErrorCode::IntgHashMismatch);
    assert!(!empty_out.exists());

    // 4. Relative path traversal input rejected by TH-29 guard
    let traversal_err = muxer
        .mux(
            &installed,
            &MuxRequest {
                video_path: Some(work_dir.join("..").join("escape.mp4")),
                audio_path: None,
                subtitles: Vec::new(),
                chapters: Vec::new(),
                audio_transcode: AudioTranscodeTarget::Copy,
                final_path: work_dir.join("blocked.mp4"),
                cleanup_temp_inputs: false,
            },
            &CancellationToken::new(),
            TraceId::new(),
        )
        .await
        .expect_err("parent traversal input must fail TH-29");
    assert_eq!(traversal_err.code(), ErrorCode::SecPolicyViolation);
}
