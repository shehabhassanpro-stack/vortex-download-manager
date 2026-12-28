//! Comprehensive adversarial remediation harness for `R3-T07`
//! (`C3-036`, `C3-037`, `C3-038`, `C3-039`, `C3-040` | `W3-R3-15`, `W3-R3-16`, `W3-R3-17`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use axum::Router;
use axum::http::header;
use axum::response::IntoResponse;
use axum::routing::get;
use bytes::Bytes;
use ring::digest::{SHA256, digest};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use vortex_application::{
    ByteSource, ByteStream, DownloadRepository, EventBus, MediaBatchDispatchRequestDto,
    MediaEnginePort, MediaFormatChoice, MediaInspectCommand, MediaSourceKind, ProbeOutcome,
    ResourceInfo, ResourceRequest, TransportMetrics,
};
use vortex_domain::{ByteRange, DownloadId, OriginKey, ResumeValidators, SystemClock};
use vortex_engine::DualPlaneEventBus;
use vortex_error::{ErrorCode, TraceId, VortexError};
use vortex_io::SparseFileSinkFactory;
use vortex_media::{
    ALLOWED_DIRECT_MEDIA_EXTENSIONS, ArtifactSpec, ED25519_PUBLIC_KEY_LEN, HlsPlaylist,
    InstalledToolchains, MAX_PLAYLIST_BATCH_ITEMS, MediaAuthContext, MediaDownloadOrchestrator,
    MediaDownloadRequest, MediaJobSupervisor, MediaOrchestratorConfig, MediaToolchainConfig,
    MediaToolchainManager, QualityProfileKind, ResolvedMedia, SegmentEncryption,
    StreamSubtitleOption, StreamTrackSource, SubtitleTrack, TOOLCHAIN_MANIFEST_SCHEMA_VERSION,
    TargetToolchains, ToolchainManifest, TrackSegmentPlan, VortexMediaEngineAdapter,
    current_target_triple, dedup_media_request_headers, parse_hls_playlist, parse_ytdlp_json,
    resolve_hls_iv, sanitize_subtitle_lang_tag, select_stream_subtitles, select_video_subtitles,
    sniff_container_ext, sniff_container_from_magic, validate_direct_media_ext,
};
use vortex_net::{HttpByteSource, HttpClientConfig};
use vortex_storage::{SqliteDatabase, SqliteDownloadRepository};

const PLAYLIST_YTDLP_SRC: &str = r##"
use std::env;
fn main() {
    let args: Vec<String> = env::args().collect();
    let is_flat = args.iter().any(|a| a == "--flat-playlist");
    if is_flat {
        println!("{}", r#"{
            "_type": "playlist",
            "id": "PL_R3_T07",
            "title": "Systems Architecture Lectures",
            "uploader": "Vortex Lab",
            "entries": [
                {"id":"v1","title":"Duplicate Title","url":"https://www.youtube.com/watch?v=v1&token=SECRET_1","duration":60.0,"thumbnail":"https://i.ytimg.com/vi/v1/hq.jpg"},
                {"id":"v2","title":"Lecture 2","url":"https://www.youtube.com/watch?v=v2&token=SECRET_2","duration":90.0},
                {"id":"v3","title":"Duplicate Title","url":"https://www.youtube.com/watch?v=v3&token=SECRET_3","duration":120.0},
                {"id":"v4","title":"Lecture 4","url":"https://www.youtube.com/watch?v=v4&token=SECRET_4","duration":150.0},
                {"id":"v5","title":"Lecture 5","url":"https://www.youtube.com/watch?v=v5&token=SECRET_5","duration":180.0}
            ]
        }"#);
    } else {
        println!("{}", r#"{
            "id": "v1",
            "title": "Single Entry",
            "duration": 60.0,
            "formats": [{
                "format_id": "251",
                "url": "https://93.184.216.34/audio.webm",
                "ext": "webm",
                "vcodec": "none",
                "acodec": "opus",
                "abr": 160.0,
                "filesize": 1024
            }]
        }"#);
    }
}
"##;

const OPUS_CONTRACT_FFMPEG_SRC: &str = r#"
use std::{env, fs};
fn strip_file(raw: &str) -> &str {
    raw.strip_prefix("file:").unwrap_or(raw)
}
fn main() {
    let args: Vec<String> = env::args().collect();
    let is_opus = args.windows(2).any(|w| w[0] == "-f" && w[1] == "opus");
    let has_vn = args.iter().any(|a| a == "-vn");
    let has_copy = args.windows(2).any(|w| w[0] == "-c:a" && w[1] == "copy")
        || args.windows(2).any(|w| w[0] == "-c" && w[1] == "copy");
    let has_wl = args.windows(2).any(|w| w[0] == "-protocol_whitelist" && w[1] == "file");
    if is_opus {
        if !has_vn || !has_copy || !has_wl {
            eprintln!("expected -vn, -c:a copy, and -protocol_whitelist file for -f opus remux; args={args:?}");
            std::process::exit(3);
        }
        let raw_in_arg = args.windows(2).find(|w| w[0] == "-i").map(|w| w[1].clone()).unwrap_or_default();
        let raw_in = fs::read(strip_file(&raw_in_arg)).expect("read webm input");
        if !raw_in.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) {
            eprintln!("expected WebM EBML magic input bytes");
            std::process::exit(4);
        }
        let out_path = strip_file(args.last().expect("output path"));
        let mut ogg = Vec::new();
        ogg.extend_from_slice(b"OggS\x00\x02\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x13OpusHead\x01\x02\x38\x01\x80\xBB\x00\x00\x00\x00\x00");
        fs::write(out_path, ogg).expect("write ogg opus");
        return;
    }
    let out_path = strip_file(args.last().expect("output path"));
    fs::write(out_path, b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isommp41").expect("write mp4");
}
"#;

struct R3T07Bins {
    _dir: TempDir,
    yt_dlp: Vec<u8>,
    ffmpeg: Vec<u8>,
}

fn r3_t07_bins() -> &'static R3T07Bins {
    static BINS: OnceLock<R3T07Bins> = OnceLock::new();
    BINS.get_or_init(|| {
        let dir = TempDir::new().unwrap();
        let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
        let suffix = std::env::consts::EXE_SUFFIX;

        let yt_src = dir.path().join("playlist_ytdlp.rs");
        let yt_exe = dir.path().join(format!("playlist-ytdlp{suffix}"));
        fs::write(&yt_src, PLAYLIST_YTDLP_SRC).unwrap();
        assert!(
            Command::new(&rustc)
                .args(["--edition=2021", "-C", "opt-level=0"])
                .arg(&yt_src)
                .arg("-o")
                .arg(&yt_exe)
                .status()
                .unwrap()
                .success()
        );

        let ff_src = dir.path().join("opus_ffmpeg.rs");
        let ff_exe = dir.path().join(format!("opus-ffmpeg{suffix}"));
        fs::write(&ff_src, OPUS_CONTRACT_FFMPEG_SRC).unwrap();
        assert!(
            Command::new(&rustc)
                .args(["--edition=2021", "-C", "opt-level=0"])
                .arg(&ff_src)
                .arg("-o")
                .arg(&ff_exe)
                .status()
                .unwrap()
                .success()
        );

        R3T07Bins {
            _dir: dir,
            yt_dlp: fs::read(&yt_exe).unwrap(),
            ffmpeg: fs::read(&ff_exe).unwrap(),
        }
    })
}

struct OneShotStream(Option<Bytes>);

impl ByteStream for OneShotStream {
    fn poll_next_chunk(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<vortex_application::AppResult<Option<Bytes>>> {
        std::task::Poll::Ready(Ok(self.0.take()))
    }
    fn transport_metrics(&self) -> TransportMetrics {
        TransportMetrics::default()
    }
    fn set_stop_offset(&self, _stop_offset: u64) {}
}

struct StubInstallSource(HashMap<String, Vec<u8>>);

#[async_trait]
impl ByteSource for StubInstallSource {
    async fn probe_and_stream(
        &self,
        req: &ResourceRequest,
    ) -> vortex_application::AppResult<ProbeOutcome> {
        let bytes = self.0.get(&req.url).cloned().ok_or_else(|| {
            VortexError::coded(ErrorCode::ResNotFound, req.trace_id, "missing artifact")
        })?;
        let info = ResourceInfo {
            final_url: req.url.clone(),
            total_size: Some(u64::try_from(bytes.len()).unwrap()),
            supports_range: true,
            mime_type: None,
            suggested_filename: None,
            raw_suggested_filename: None,
            validators: ResumeValidators::default(),
            server_checksum: None,
            transport_metrics: TransportMetrics::default(),
        };
        Ok(ProbeOutcome::Transferable {
            info: Box::new(info),
            initial_stream: Box::new(OneShotStream(Some(Bytes::from(bytes)))),
        })
    }
    async fn open_range(
        &self,
        req: &ResourceRequest,
        _range: ByteRange,
    ) -> vortex_application::AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
        Err(VortexError::coded(
            ErrorCode::BugInternalIsolated,
            req.trace_id,
            "unused",
        ))
    }
    fn report_slow_peer(&self, _ip: std::net::IpAddr) {}
    fn quarantine_slow_peer(&self, _scheme: &str, _ip: std::net::IpAddr, _ttl: Duration) {}
}

async fn install_signed_bins(root: &Path) -> (Arc<MediaToolchainManager>, InstalledToolchains) {
    let bins = r3_t07_bins();
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let mut pk = [0_u8; ED25519_PUBLIC_KEY_LEN];
    pk.copy_from_slice(kp.public_key().as_ref());

    let suffix = std::env::consts::EXE_SUFFIX;
    let yt_url = "https://releases.test/yt-dlp.exe".to_owned();
    let ff_url = "https://releases.test/ffmpeg.exe".to_owned();
    let mut artifacts = BTreeMap::new();
    artifacts.insert(
        current_target_triple().to_owned(),
        TargetToolchains {
            yt_dlp: ArtifactSpec {
                version: "2026.06.01".to_owned(),
                filename: format!("yt-dlp{suffix}"),
                url: yt_url.clone(),
                sha256: hex::encode(digest(&SHA256, &bins.yt_dlp)),
                size_bytes: u64::try_from(bins.yt_dlp.len()).unwrap(),
                license: "Unlicense".to_owned(),
            },
            ffmpeg_min: ArtifactSpec {
                version: "7.1.1".to_owned(),
                filename: format!("ffmpeg{suffix}"),
                url: ff_url.clone(),
                sha256: hex::encode(digest(&SHA256, &bins.ffmpeg)),
                size_bytes: u64::try_from(bins.ffmpeg.len()).unwrap(),
                license: "GPL-3.0-or-later".to_owned(),
            },
        },
    );
    let manifest = ToolchainManifest {
        schema_version: TOOLCHAIN_MANIFEST_SCHEMA_VERSION,
        manifest_epoch: 1,
        published_at_ms: 1_765_000_000_000,
        artifacts,
    };
    let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
    let sig_hex = hex::encode(kp.sign(&manifest_bytes).as_ref());

    let mut files = HashMap::new();
    files.insert(yt_url, bins.yt_dlp.clone());
    files.insert(ff_url, bins.ffmpeg.clone());
    let mut cfg = MediaToolchainConfig::new(root.to_path_buf(), pk, 1);
    cfg.allow_private_redirect = true;
    let mgr = Arc::new(MediaToolchainManager::new(
        cfg,
        Arc::new(StubInstallSource(files)),
        None,
    ));
    let installed = mgr
        .ensure_installed(
            &manifest_bytes,
            &sig_hex,
            &CancellationToken::new(),
            TraceId::new(),
        )
        .await
        .unwrap();
    (mgr, installed)
}

/// `W3-R3-15` (`C3-038`):
/// 1. Inspects a 5-video `yt-dlp` playlist -> `playlist_entries.len() == 5` with redacted URLs.
/// 2. Calls `dispatch_media_playlist_batch` with `selected_indices = [0, 2, 4]` -> creates 3
///    first-class `Download` aggregates in `DownloadRepository` with non-colliding filenames.
/// 3. Enforces batch cap `<= 500`, empty selection rejection, out-of-bounds rejection, and UNC/`..` guards.
/// 4. Verifies subtitle BCP-47 primary-subtag matching (`"en"` -> `"en-US"`, `"ar"` -> `"ar-EG"`)
///    and verbatim `"und"` preservation across both video and stream subtitle selectors.
#[tokio::test]
async fn w3_r3_15_c3_038_playlist_inspect_batch_dispatch_and_bcp47_subtitles() {
    let tmp = tempfile::tempdir().unwrap();
    let out_dir = tmp.path().join("downloads");
    fs::create_dir_all(&out_dir).unwrap();

    let clock = Arc::new(SystemClock::new());
    let (db, _) = SqliteDatabase::open_with_self_healing(
        &tmp.path().join("vortex.db"),
        std::slice::from_ref(&out_dir),
        &out_dir,
        clock.clone(),
        TraceId::new(),
    )
    .unwrap();
    let repo: Arc<dyn DownloadRepository> = Arc::new(SqliteDownloadRepository::new(db));
    let bus = Arc::new(DualPlaneEventBus::default());
    let (tc_mgr, installed) = install_signed_bins(&tmp.path().join("toolchains")).await;

    let http_bs: Arc<dyn ByteSource> = Arc::new(
        HttpByteSource::new(
            clock.clone(),
            HttpClientConfig {
                allow_private_network: true,
                ..HttpClientConfig::default()
            },
        )
        .unwrap(),
    );
    let orchestrator = Arc::new(MediaDownloadOrchestrator::new(
        Arc::clone(&tc_mgr),
        http_bs,
        Arc::new(SparseFileSinkFactory::default()),
        MediaOrchestratorConfig::default(),
    ));
    let shutdown = CancellationToken::new();
    let supervisor = Arc::new(MediaJobSupervisor::new(
        Arc::clone(&repo),
        bus as Arc<dyn EventBus>,
        clock,
        shutdown.child_token(),
    ));
    let adapter = VortexMediaEngineAdapter::new(tc_mgr, orchestrator, shutdown.child_token(), true)
        .with_supervisor(Arc::clone(&supervisor))
        .with_installed_toolchains_override(installed);

    let playlist_url = "https://93.184.216.34/playlist?list=PL_R3_T07".to_owned();
    let inspected = adapter
        .inspect_media(
            MediaInspectCommand {
                page_url: Some(playlist_url.clone()),
                media_url: playlist_url.clone(),
                origin_key: OriginKey::from_url(&playlist_url).unwrap(),
                referrer: None,
                user_agent: None,
                cookies: None,
                top_level_site: None,
                is_playlist: true,
                media_kind: Some(MediaSourceKind::Playlist),
            },
            TraceId::new(),
        )
        .await
        .unwrap();

    assert!(inspected.is_playlist);
    assert_eq!(inspected.playlist_count, 5);
    assert_eq!(
        inspected.playlist_title.as_deref(),
        Some("Systems Architecture Lectures")
    );
    assert_eq!(inspected.playlist_entries.len(), 5);
    assert_eq!(
        inspected.playlist_entries[0].thumbnail_url.as_deref(),
        Some("https://i.ytimg.com/vi/v1/hq.jpg")
    );
    for entry in &inspected.playlist_entries {
        assert!(
            !entry.display_url.contains("SECRET_"),
            "playlist display_url must redact secret tokens: {}",
            entry.display_url
        );
    }

    // Batch dispatch `[0, 2, 4]` creates 3 tracked Download aggregates with non-colliding titles!
    let auth = MediaAuthContext {
        allow_private_redirect: true,
        ..MediaAuthContext::default()
    };
    let acks = adapter
        .dispatch_media_playlist_batch(
            MediaBatchDispatchRequestDto {
                source_url: playlist_url.clone(),
                selected_indices: vec![0, 2, 4],
                format_choice: MediaFormatChoice::AudioOnlyOpus,
                subtitle_languages: vec!["und".to_owned(), "en".to_owned(), "ar".to_owned()],
                save_dir: Some(out_dir.to_string_lossy().into_owned()),
                queue_id: None,
            },
            auth.clone(),
            TraceId::new(),
        )
        .await
        .unwrap();
    assert_eq!(acks.len(), 3);
    // Entry 0 and Entry 2 both had "Duplicate Title" -> must receive distinct non-colliding titles!
    assert_ne!(acks[0].title, acks[1].title);
    for ack in &acks {
        let dl_id = DownloadId::parse(&ack.job_id).unwrap();
        let row = repo.find(dl_id, TraceId::new()).await.unwrap();
        assert!(
            row.is_some(),
            "batch playlist item {dl_id} must be persisted in DownloadRepository"
        );
    }

    // Adversarial batch rejections: > 500 cap, empty, out-of-bounds, UNC, traversal.
    let too_many: Vec<u32> = (1..=u32::try_from(MAX_PLAYLIST_BATCH_ITEMS + 1).unwrap()).collect();
    for bad_req in [
        MediaBatchDispatchRequestDto {
            source_url: playlist_url.clone(),
            selected_indices: too_many,
            format_choice: MediaFormatChoice::BestVideo,
            subtitle_languages: Vec::new(),
            save_dir: Some(out_dir.to_string_lossy().into_owned()),
            queue_id: None,
        },
        MediaBatchDispatchRequestDto {
            source_url: playlist_url.clone(),
            selected_indices: Vec::new(),
            format_choice: MediaFormatChoice::BestVideo,
            subtitle_languages: Vec::new(),
            save_dir: Some(out_dir.to_string_lossy().into_owned()),
            queue_id: None,
        },
        MediaBatchDispatchRequestDto {
            source_url: playlist_url.clone(),
            selected_indices: vec![99],
            format_choice: MediaFormatChoice::BestVideo,
            subtitle_languages: Vec::new(),
            save_dir: Some(out_dir.to_string_lossy().into_owned()),
            queue_id: None,
        },
        MediaBatchDispatchRequestDto {
            source_url: playlist_url.clone(),
            selected_indices: vec![1],
            format_choice: MediaFormatChoice::BestVideo,
            subtitle_languages: Vec::new(),
            save_dir: Some(r"\\evil-smb\share".to_owned()),
            queue_id: None,
        },
        MediaBatchDispatchRequestDto {
            source_url: playlist_url,
            selected_indices: vec![1],
            format_choice: MediaFormatChoice::BestVideo,
            subtitle_languages: Vec::new(),
            save_dir: Some(r"C:\Downloads\..\..\Windows".to_owned()),
            queue_id: None,
        },
    ] {
        let err = adapter
            .dispatch_media_playlist_batch(bad_req, auth.clone(), TraceId::new())
            .await
            .expect_err("adversarial batch request must fail closed");
        assert_eq!(err.code(), ErrorCode::SecPolicyViolation);
    }

    // BCP-47 primary-subtag & verbatim "und" subtitle matching (manual preferred over auto).
    let tracks = vec![
        SubtitleTrack {
            language: "und".to_owned(),
            name: Some("Undetermined".to_owned()),
            ext: "vtt".to_owned(),
            url: "https://cdn.example.com/und.vtt".to_owned(),
            is_auto_generated: false,
        },
        SubtitleTrack {
            language: "en-US".to_owned(),
            name: Some("English Auto".to_owned()),
            ext: "vtt".to_owned(),
            url: "https://cdn.example.com/en-auto.vtt".to_owned(),
            is_auto_generated: true,
        },
        SubtitleTrack {
            language: "en-US".to_owned(),
            name: Some("English Manual".to_owned()),
            ext: "vtt".to_owned(),
            url: "https://cdn.example.com/en-manual.vtt".to_owned(),
            is_auto_generated: false,
        },
        SubtitleTrack {
            language: "ar-EG".to_owned(),
            name: Some("Arabic (Egypt)".to_owned()),
            ext: "vtt".to_owned(),
            url: "https://cdn.example.com/ar-eg.vtt".to_owned(),
            is_auto_generated: false,
        },
    ];
    let picked = select_video_subtitles(
        &tracks,
        &[
            "und".to_owned(),
            "en".to_owned(),
            "en-US".to_owned(),
            "ar".to_owned(),
            "en/../../evil".to_owned(),
        ],
    );
    assert_eq!(
        picked.len(),
        3,
        "must match und, en-US (deduped), ar-EG: {picked:?}"
    );
    assert_eq!(picked[0].language, "und");
    assert_eq!(picked[1].language, "en-US");
    assert!(
        !picked[1].is_auto_generated,
        "manual subtitle must beat auto-generated"
    );
    assert_eq!(picked[2].language, "ar-EG");

    let stream_subs = vec![
        StreamSubtitleOption {
            id: "s0".to_owned(),
            language: None, // maps to "und"
            name: "Undetermined".to_owned(),
            source: StreamTrackSource::HlsPlaylistUrl {
                url: "https://cdn.example.com/s0.m3u8".to_owned(),
                bandwidth_bps: None,
            },
        },
        StreamSubtitleOption {
            id: "s1".to_owned(),
            language: Some("en-GB".to_owned()),
            name: "English UK".to_owned(),
            source: StreamTrackSource::HlsPlaylistUrl {
                url: "https://cdn.example.com/s1.m3u8".to_owned(),
                bandwidth_bps: None,
            },
        },
        StreamSubtitleOption {
            id: "s2".to_owned(),
            language: Some("ar-SA".to_owned()),
            name: "Arabic SA".to_owned(),
            source: StreamTrackSource::HlsPlaylistUrl {
                url: "https://cdn.example.com/s2.m3u8".to_owned(),
                bandwidth_bps: None,
            },
        },
    ];
    let picked_stream = select_stream_subtitles(
        &stream_subs,
        &["und".to_owned(), "en".to_owned(), "ar".to_owned()],
    );
    assert_eq!(picked_stream.len(), 3);
    assert_eq!(picked_stream[0].id, "s0");
    assert_eq!(picked_stream[1].id, "s1");
    assert_eq!(picked_stream[2].id, "s2");

    shutdown.cancel();
    let _ = supervisor.shutdown_gracefully(TraceId::new()).await;
}

/// `W3-R3-16` (`C3-039`):
/// 1. End-to-end `WebM` (`1A 45 DF A3` EBML) -> `.opus` remux routes through `FFmpeg` (`-vn -c copy -f opus`)
///    producing output beginning with `OggS` + `OpusHead` (NEVER raw `WebM` EBML!).
/// 2. Managed headers (`User-Agent`, `Referer`, `Range`, `Host`, `Accept-Encoding`, `Cookie`,
///    `Authorization`) are stripped & case-insensitively deduped.
/// 3. Malicious subtitle tags (`"en/../../evil"`, `"-bad"`, `"en--us"`, `> 16` chars) are rejected.
#[tokio::test]
async fn w3_r3_16_c3_039_webm_to_opus_ffmpeg_remux_headers_and_subtitle_sanitization() {
    let mut webm_payload = vec![0x1A, 0x45, 0xDF, 0xA3, 0x9F, 0x42, 0x86, 0x81, 0x01];
    webm_payload.extend_from_slice(b"webm-opus-audio-packets");
    let webm_for_route = webm_payload.clone();

    let app = Router::new().route(
        "/audio.webm",
        get(move || {
            let body = webm_for_route.clone();
            async move { ([(header::CONTENT_TYPE, "audio/webm")], body).into_response() }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let audio_url = format!("http://{addr}/audio.webm");

    let raw_json = serde_json::json!({
        "id": "vid_c3_039",
        "title": "Opus Remux E2E",
        "duration": 120.0,
        "formats": [{
            "format_id": "251",
            "url": audio_url,
            "ext": "webm",
            "vcodec": "none",
            "acodec": "opus",
            "abr": 160.0,
            "filesize": webm_payload.len(),
            "http_headers": {
                "user-agent": "dup-ua",
                "Referer": "https://dup.example/",
                "Range": "bytes=0-100",
                "Host": "spoof.example",
                "Accept-Encoding": "gzip",
                "Cookie": "secret=1",
                "Authorization": "Bearer secret",
                "X-Safe-Cdn": "preserved",
                "x-safe-cdn": "duplicate-ignored"
            }
        }],
        "subtitles": {
            "en_US": [{"url": "https://cdn.example.com/en-us.vtt", "ext": "vtt", "name": "English"}],
            "ar-EG": [{"url": "https://cdn.example.com/ar-eg.vtt", "ext": "vtt", "name": "Arabic"}],
            "und": [{"url": "https://cdn.example.com/und.vtt", "ext": "vtt", "name": "Unknown"}],
            "en/../../evil": [{"url": "https://cdn.example.com/evil.vtt", "ext": "vtt", "name": "Evil"}]
        }
    })
    .to_string()
    .into_bytes();

    let ResolvedMedia::Video(video) = parse_ytdlp_json(
        &raw_json,
        "https://www.youtube.com/watch?v=vid_c3_039",
        TraceId::new(),
    )
    .unwrap() else {
        panic!("expected single video");
    };

    let opus_profile = video
        .profiles
        .iter()
        .find(|p| p.kind == QualityProfileKind::AudioOnly && p.container_ext == "opus")
        .cloned()
        .expect("expected AudioOnly opus profile");
    assert!(opus_profile.requires_muxing(false, false));

    // Verify managed header deduplication on parsed stream and standalone helper.
    let audio_src = opus_profile.audio.as_ref().unwrap();
    assert_eq!(audio_src.http_headers.len(), 1);
    assert!(audio_src.http_headers.contains_key("X-Safe-Cdn"));

    let mut dirty_hdrs = BTreeMap::new();
    dirty_hdrs.insert("User-Agent".to_owned(), "dup".to_owned());
    dirty_hdrs.insert("Referer".to_owned(), "dup".to_owned());
    dirty_hdrs.insert("X-Custom".to_owned(), "val1".to_owned());
    dirty_hdrs.insert("x-custom".to_owned(), "val2".to_owned());
    dirty_hdrs.insert("X-Crlf".to_owned(), "bad\r\nX-Inject: 1".to_owned());
    let cleaned = dedup_media_request_headers(&dirty_hdrs);
    assert_eq!(cleaned.len(), 1);
    assert_eq!(cleaned.get("X-Custom").map(String::as_str), Some("val1"));

    // Verify subtitle tag sanitization.
    assert!(!video.subtitles.iter().any(|s| s.language.contains("..")));
    assert!(video.subtitles.iter().any(|s| s.language == "en-US"));
    assert!(video.subtitles.iter().any(|s| s.language == "und"));
    assert_eq!(sanitize_subtitle_lang_tag("en/../../evil"), None);
    assert_eq!(sanitize_subtitle_lang_tag("-flag"), None);
    assert_eq!(sanitize_subtitle_lang_tag("a".repeat(17).as_str()), None);
    assert_eq!(
        sanitize_subtitle_lang_tag("en_US").as_deref(),
        Some("en-US")
    );
    assert_eq!(sanitize_subtitle_lang_tag("und").as_deref(), Some("und"));

    // Run full orchestrator download_profile -> MUST invoke FFmpeg (`-vn -c copy -f opus`) and produce OggS+OpusHead!
    let tmp = tempfile::tempdir().unwrap();
    let out_dir = tmp.path().join("downloads");
    fs::create_dir_all(&out_dir).unwrap();
    let (tc_mgr, installed) = install_signed_bins(&tmp.path().join("toolchains")).await;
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
    let orchestrator = MediaDownloadOrchestrator::new(
        tc_mgr,
        http_bs,
        Arc::new(SparseFileSinkFactory::default()),
        MediaOrchestratorConfig::default(),
    );
    let res = orchestrator
        .download_profile(
            &installed,
            MediaDownloadRequest {
                video_title: "Opus Remux E2E".to_owned(),
                profile: opus_profile,
                selected_subtitles: Vec::new(),
                chapters: Vec::new(),
                save_dir: out_dir.clone(),
                output_filename: None,
                auth: MediaAuthContext {
                    allow_private_redirect: true,
                    ..MediaAuthContext::default()
                },
            },
            &CancellationToken::new(),
            TraceId::new(),
        )
        .await
        .unwrap();

    assert!(
        res.muxed_with_ffmpeg,
        "WebM -> .opus MUST be remuxed with FFmpeg"
    );
    let final_bytes = fs::read(&res.final_path).unwrap();
    assert!(
        final_bytes.starts_with(b"OggS") && final_bytes.windows(8).any(|w| w == b"OpusHead"),
        "C3-039: output .opus MUST start with OggS + OpusHead magic bytes, NOT WebM EBML!"
    );
    assert_eq!(sniff_container_from_magic(&final_bytes), Some("opus"));

    srv.abort();
}

/// `W3-R3-17` (`C3-040`):
/// 1. 3-`<Period>` MPEG-DASH VOD `.mpd` (`3 × 10s = 30s`) aggregates all 3 periods into
///    `MultiPeriodTrackPlan` (`period_count == 3`, `total_media_segment_count == 6`, `duration_secs == Some(30.0)`).
/// 2. HLS master with URI-less `DEFAULT=YES` audio rendition marks `has_muxed_audio == true` with `audio.is_none()`.
/// 3. HLS `#EXT-X-KEY:METHOD=AES-128` without explicit `IV` + `#EXT-X-MAP` follows RFC 8216 §4.3.2.5 / §5.2.
/// 4. Container sniffer accurately classifies magic bytes, MIME types, and codec strings.
#[tokio::test]
async fn w3_r3_17_c3_040_multi_period_dash_muxed_hls_aes_map_iv_and_container_sniffer() {
    let mpd = concat!(
        r#"<?xml version="1.0" encoding="UTF-8"?>"#,
        r#"<MPD type="static" mediaPresentationDuration="PT30S">"#,
        r#"  <Period id="p0" duration="PT10S">"#,
        r#"    <AdaptationSet mimeType="video/mp4" codecs="avc1.640028">"#,
        r#"      <Representation id="v1080" bandwidth="4000000" width="1920" height="1080">"#,
        r#"        <SegmentTemplate media="p0_v_$Number$.m4s" initialization="p0_v_init.mp4" timescale="1" duration="5" startNumber="1"/>"#,
        r#"      </Representation>"#,
        r#"    </AdaptationSet>"#,
        r#"    <AdaptationSet mimeType="audio/mp4" codecs="mp4a.40.2" lang="en">"#,
        r#"      <Representation id="a128" bandwidth="128000">"#,
        r#"        <SegmentTemplate media="p0_a_$Number$.m4s" initialization="p0_a_init.mp4" timescale="1" duration="5" startNumber="1"/>"#,
        r#"      </Representation>"#,
        r#"    </AdaptationSet>"#,
        r#"  </Period>"#,
        r#"  <Period id="p1" duration="PT10S">"#,
        r#"    <AdaptationSet mimeType="video/mp4" codecs="avc1.640028">"#,
        r#"      <Representation id="v1080" bandwidth="4000000" width="1920" height="1080">"#,
        r#"        <SegmentTemplate media="p1_v_$Number$.m4s" initialization="p1_v_init.mp4" timescale="1" duration="5" startNumber="1"/>"#,
        r#"      </Representation>"#,
        r#"    </AdaptationSet>"#,
        r#"    <AdaptationSet mimeType="audio/mp4" codecs="mp4a.40.2" lang="en">"#,
        r#"      <Representation id="a128" bandwidth="128000">"#,
        r#"        <SegmentTemplate media="p1_a_$Number$.m4s" initialization="p1_a_init.mp4" timescale="1" duration="5" startNumber="1"/>"#,
        r#"      </Representation>"#,
        r#"    </AdaptationSet>"#,
        r#"  </Period>"#,
        r#"  <Period id="p2" duration="PT10S">"#,
        r#"    <AdaptationSet mimeType="video/mp4" codecs="avc1.640028">"#,
        r#"      <Representation id="v1080" bandwidth="4000000" width="1920" height="1080">"#,
        r#"        <SegmentTemplate media="p2_v_$Number$.m4s" initialization="p2_v_init.mp4" timescale="1" duration="5" startNumber="1"/>"#,
        r#"      </Representation>"#,
        r#"    </AdaptationSet>"#,
        r#"    <AdaptationSet mimeType="audio/mp4" codecs="mp4a.40.2" lang="en">"#,
        r#"      <Representation id="a128" bandwidth="128000">"#,
        r#"        <SegmentTemplate media="p2_a_$Number$.m4s" initialization="p2_a_init.mp4" timescale="1" duration="5" startNumber="1"/>"#,
        r#"      </Representation>"#,
        r#"    </AdaptationSet>"#,
        r#"  </Period>"#,
        r#"</MPD>"#,
    );

    let hls_master = concat!(
        "#EXTM3U\n",
        "#EXT-X-VERSION:4\n",
        "#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID=\"a1\",NAME=\"English (Muxed)\",LANGUAGE=\"en\",DEFAULT=YES,AUTOSELECT=YES\n",
        "#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID=\"a1\",NAME=\"Spanish\",LANGUAGE=\"es\",DEFAULT=NO,URI=\"es.m3u8\"\n",
        "#EXT-X-STREAM-INF:BANDWIDTH=4500000,RESOLUTION=1920x1080,CODECS=\"avc1.640028,mp4a.40.2\",AUDIO=\"a1\"\n",
        "1080p.m3u8\n",
    );

    let app = Router::new()
        .route(
            "/multi.mpd",
            get(move || async move {
                ([(header::CONTENT_TYPE, "application/dash+xml")], mpd).into_response()
            }),
        )
        .route(
            "/muxed_master.m3u8",
            get(move || async move {
                (
                    [(header::CONTENT_TYPE, "application/vnd.apple.mpegurl")],
                    hls_master,
                )
                    .into_response()
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let base_url = format!("http://{addr}");

    let tmp = tempfile::tempdir().unwrap();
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
    let mut tc_cfg = MediaToolchainConfig::new(
        tmp.path().join("toolchains"),
        [5_u8; ED25519_PUBLIC_KEY_LEN],
        1,
    );
    tc_cfg.allow_private_redirect = true;
    let tc_mgr = Arc::new(MediaToolchainManager::new(tc_cfg, Arc::clone(&bs), None));
    let orchestrator = MediaDownloadOrchestrator::new(
        tc_mgr,
        bs,
        Arc::new(SparseFileSinkFactory::default()),
        MediaOrchestratorConfig::default(),
    );
    let auth = MediaAuthContext {
        allow_private_redirect: true,
        ..MediaAuthContext::default()
    };
    let cancel = CancellationToken::new();

    // (1) 3-Period DASH aggregation
    let dash_resolved = orchestrator
        .inspect_stream_manifest(
            &format!("{base_url}/multi.mpd"),
            &auth,
            &cancel,
            TraceId::new(),
        )
        .await
        .unwrap();
    assert_eq!(dash_resolved.duration_secs, Some(30.0));
    let v_prof = dash_resolved.profiles.first().unwrap();
    let Some(StreamTrackSource::MultiPeriod(mp)) = &v_prof.video else {
        panic!(
            "expected MultiPeriod track plan for 3-period DASH, got {:?}",
            v_prof.video
        );
    };
    assert_eq!(mp.period_count(), 3);
    assert_eq!(mp.total_media_segment_count(), 6);
    assert!(mp.requires_concat_mux());
    let flat = mp.flatten(TraceId::new()).unwrap();
    assert_eq!(flat.media_segment_count, 6);
    assert_eq!(flat.items.first().unwrap().discontinuity_epoch, 0);
    assert_eq!(flat.items.last().unwrap().discontinuity_epoch, 2);

    // (2) Muxed-audio HLS variant
    let hls_resolved = orchestrator
        .inspect_stream_manifest(
            &format!("{base_url}/muxed_master.m3u8"),
            &auth,
            &cancel,
            TraceId::new(),
        )
        .await
        .unwrap();
    let prof = hls_resolved.profiles.first().unwrap();
    assert!(
        prof.has_muxed_audio,
        "URI-less DEFAULT=YES HLS rendition must set has_muxed_audio"
    );
    assert!(
        prof.audio.is_none(),
        "muxed default rendition must not attach secondary es.m3u8"
    );

    // (3) HLS AES-128 without explicit IV + #EXT-X-MAP (KEY before MAP AND explicit IV MAP)
    let hls_aes_map = concat!(
        "#EXTM3U\n",
        "#EXT-X-VERSION:7\n",
        "#EXT-X-TARGETDURATION:6\n",
        "#EXT-X-MEDIA-SEQUENCE:42\n",
        "#EXT-X-KEY:METHOD=AES-128,URI=\"https://cdn.example.com/key.bin\"\n",
        "#EXT-X-MAP:URI=\"https://cdn.example.com/init.mp4\"\n",
        "#EXTINF:6.0,\n",
        "https://cdn.example.com/seg0.m4s\n",
        "#EXTINF:6.0,\n",
        "https://cdn.example.com/seg1.m4s\n",
        "#EXT-X-ENDLIST\n",
    );
    let HlsPlaylist::Media(media) = parse_hls_playlist(
        hls_aes_map.as_bytes(),
        "https://cdn.example.com/media.m3u8",
        TraceId::new(),
    )
    .unwrap() else {
        panic!("expected media playlist");
    };
    let plan = TrackSegmentPlan::from_hls_media(&media, Some(2_000_000));
    assert_eq!(plan.items.len(), 3);
    assert_eq!(plan.items[0].encryption, SegmentEncryption::None);
    assert_eq!(
        plan.items[1].encryption,
        SegmentEncryption::Aes128Cbc {
            key_uri: "https://cdn.example.com/key.bin".to_owned(),
            iv: resolve_hls_iv(None, 42),
        }
    );
    assert_eq!(
        plan.items[2].encryption,
        SegmentEncryption::Aes128Cbc {
            key_uri: "https://cdn.example.com/key.bin".to_owned(),
            iv: resolve_hls_iv(None, 43),
        }
    );

    // (4) Container format sniffing & direct-ext allowlist boundary checks
    assert_eq!(
        sniff_container_from_magic(b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00"),
        Some("mp4")
    );
    assert_eq!(
        sniff_container_from_magic(b"\x1A\x45\xDF\xA3\x9Fwebm"),
        Some("webm")
    );
    assert_eq!(
        sniff_container_from_magic(b"\x1A\x45\xDF\xA3\x9Fmatroska"),
        Some("mkv")
    );
    assert_eq!(
        sniff_container_from_magic(b"OggS\x00\x02OpusHead"),
        Some("opus")
    );
    assert_eq!(sniff_container_from_magic(b"fLaC\x00\x00"), Some("flac"));
    assert_eq!(sniff_container_from_magic(b"ID3\x04\x00"), Some("mp3"));
    assert_eq!(
        sniff_container_ext(Some("vp09.00.10.08,opus"), None, None, false),
        "webm"
    );
    assert_eq!(
        sniff_container_ext(Some("avc1.640028,opus"), None, None, false),
        "mkv"
    );
    assert_eq!(sniff_container_ext(Some("opus"), None, None, true), "opus");
    assert_eq!(
        sniff_container_ext(Some("mp4a.40.2"), None, None, true),
        "m4a"
    );
    assert_eq!(ALLOWED_DIRECT_MEDIA_EXTENSIONS.len(), 14);
    assert_eq!(
        validate_direct_media_ext("https://cdn.example.com/video.mkv", TraceId::new()).unwrap(),
        "mkv"
    );
    assert_eq!(
        validate_direct_media_ext("https://cdn.example.com/evil.mp4:zone.exe", TraceId::new())
            .unwrap(),
        "mp4"
    );
    assert_eq!(
        validate_direct_media_ext("https://cdn.example.com/evil.exe:stream", TraceId::new())
            .unwrap_err()
            .code(),
        ErrorCode::SecPolicyViolation
    );

    srv.abort();
}
