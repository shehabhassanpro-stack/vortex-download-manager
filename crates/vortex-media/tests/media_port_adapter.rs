//! Integration tests for Level 3 [`VortexMediaEngineAdapter`] (`MediaEnginePort` — `P2-T09`, `C3-041`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use axum::Router;
use axum::extract::State;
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
    AppResult, ByteSource, ByteStream, MediaDownloadDispatchCommand, MediaEnginePort,
    MediaInspectCommand, MediaSourceKind, ProbeOutcome, ResourceInfo, ResourceRequest,
    TransportMetrics,
};
use vortex_domain::{ByteRange, ResumeValidators, SystemClock};
use vortex_error::{ErrorCode, TraceId};
use vortex_io::SparseFileSinkFactory;
use vortex_media::{
    ArtifactSpec, ED25519_PUBLIC_KEY_LEN, MediaDownloadOrchestrator, MediaOrchestratorConfig,
    MediaToolchainConfig, MediaToolchainManager, PlaylistEntry, ResolvedPlaylist,
    StreamSubtitleOption, StreamTrackSource, SubtitleTrack, TOOLCHAIN_MANIFEST_SCHEMA_VERSION,
    TargetToolchains, ToolchainManifest, VortexMediaEngineAdapter, current_target_triple,
    is_direct_media_ext, resolved_playlist_to_dto, select_stream_subtitles, select_video_subtitles,
    validate_direct_media_ext,
};
use vortex_net::{HttpByteSource, HttpClientConfig};
use vortex_observability::SecretString;

const VALID_MP4_MAGIC: &[u8] = b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isommp41";

const FAKE_ADAPTER_YTDLP_SRC: &str = r##"
fn extract_param(url: &str, key: &str) -> Option<String> {
    let query = url.split_once('?')?.1;
    let prefix = format!("{key}=");
    for pair in query.split('&') {
        if let Some(v) = pair.strip_prefix(&prefix) {
            return Some(v.to_owned());
        }
    }
    None
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let is_flat = args.iter().any(|a| a == "--flat-playlist");
    let dash_pos = args.iter().position(|a| a == "--").unwrap_or(args.len());
    let url = args.get(dash_pos + 1).cloned().unwrap_or_default();

    if is_flat || url.contains("mode=playlist") {
        println!(
            r#"{{"_type":"playlist","id":"pl42","title":"Adapter Mix","uploader":"VortexLab","entries":[{{"id":"e1","title":"Clip One","url":"https://93.184.216.34/watch?v=e1&token=SECRET_ONE","duration":42.2}},{{"id":"e2","title":"Clip Two","url":"https://93.184.216.34/watch?v=e2&token=SECRET_TWO","duration":88.7}}]}}"#
        );
        return;
    }

    let port = extract_param(&url, "port").unwrap_or_else(|| "80".to_owned());
    println!(
        r#"{{"id":"vid42","title":"Adapter Video","uploader":"VortexLab","duration":12.4,"formats":[{{"format_id":"22","url":"http://127.0.0.1:{port}/clip.mp4","ext":"mp4","vcodec":"avc1","acodec":"mp4a","height":720,"fps":30.0,"filesize":4096}}],"subtitles":{{"en-US":[{{"url":"http://127.0.0.1:{port}/sub_en.vtt","ext":"vtt","name":"English"}}],"ar-EG":[{{"url":"http://127.0.0.1:{port}/sub_ar.vtt","ext":"vtt","name":"Arabic"}}]}}}}"#
    );
}
"##;

const FAKE_ADAPTER_FFMPEG_SRC: &str = r#"
use std::fs;
use std::path::PathBuf;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(last) = args.last() else {
        std::process::exit(2);
    };
    let out_raw = last.strip_prefix("file:").unwrap_or(last);
    let out_path = PathBuf::from(out_raw);
    let mut payload = b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isommp41".to_vec();
    payload.extend_from_slice(b"VORTEX_ADAPTER_MUXED");
    fs::write(&out_path, &payload).expect("write muxed output");
}
"#;

struct AdapterFakeBins {
    _dir: TempDir,
    yt_dlp: Vec<u8>,
    ffmpeg: Vec<u8>,
}

fn adapter_fake_bins() -> &'static AdapterFakeBins {
    static BINS: OnceLock<AdapterFakeBins> = OnceLock::new();
    BINS.get_or_init(|| {
        let dir = TempDir::new().unwrap();
        let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
        let suffix = std::env::consts::EXE_SUFFIX;

        let yt_src = dir.path().join("adapter_ytdlp.rs");
        let yt_exe = dir.path().join(format!("adapter_ytdlp{suffix}"));
        fs::write(&yt_src, FAKE_ADAPTER_YTDLP_SRC).unwrap();
        let st1 = Command::new(&rustc)
            .args(["--edition=2021", "-C", "opt-level=0"])
            .arg(&yt_src)
            .arg("-o")
            .arg(&yt_exe)
            .status()
            .unwrap();
        assert!(st1.success());

        let ff_src = dir.path().join("adapter_ffmpeg.rs");
        let ff_exe = dir.path().join(format!("adapter_ffmpeg{suffix}"));
        fs::write(&ff_src, FAKE_ADAPTER_FFMPEG_SRC).unwrap();
        let st2 = Command::new(&rustc)
            .args(["--edition=2021", "-C", "opt-level=0"])
            .arg(&ff_src)
            .arg("-o")
            .arg(&ff_exe)
            .status()
            .unwrap();
        assert!(st2.success());

        AdapterFakeBins {
            _dir: dir,
            yt_dlp: fs::read(&yt_exe).unwrap(),
            ffmpeg: fs::read(&ff_exe).unwrap(),
        }
    })
}

struct OneShotBytesStream(Option<Bytes>);

impl ByteStream for OneShotBytesStream {
    fn poll_next_chunk(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<AppResult<Option<Bytes>>> {
        std::task::Poll::Ready(Ok(self.0.take()))
    }

    fn transport_metrics(&self) -> TransportMetrics {
        TransportMetrics::default()
    }

    fn set_stop_offset(&self, _stop_offset: u64) {}
}

/// Delegates real HTTP requests to `inner` while serving signed HTTPS sidecar artifacts offline.
struct OverlayByteSource {
    artifacts: HashMap<String, Vec<u8>>,
    inner: Arc<dyn ByteSource>,
}

#[async_trait]
impl ByteSource for OverlayByteSource {
    async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
        if let Some(payload) = self.artifacts.get(&req.url) {
            let info = ResourceInfo {
                final_url: req.url.clone(),
                total_size: Some(u64::try_from(payload.len()).unwrap()),
                supports_range: true,
                mime_type: Some("application/octet-stream".to_owned()),
                suggested_filename: None,
                raw_suggested_filename: None,
                validators: ResumeValidators::default(),
                server_checksum: None,
                transport_metrics: TransportMetrics::default(),
            };
            return Ok(ProbeOutcome::Transferable {
                info: Box::new(info),
                initial_stream: Box::new(OneShotBytesStream(Some(Bytes::from(payload.clone())))),
            });
        }
        self.inner.probe_and_stream(req).await
    }

    async fn open_range(
        &self,
        req: &ResourceRequest,
        range: ByteRange,
    ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
        self.inner.open_range(req, range).await
    }

    fn report_slow_peer(&self, ip: std::net::IpAddr) {
        self.inner.report_slow_peer(ip);
    }

    fn quarantine_slow_peer(&self, scheme: &str, ip: std::net::IpAddr, ttl: Duration) {
        self.inner.quarantine_slow_peer(scheme, ip, ttl);
    }
}

#[derive(Clone, Default)]
struct ServerCounters {
    master_hits: Arc<AtomicUsize>,
}

async fn start_media_test_server() -> (String, u16, ServerCounters, tokio::task::JoinHandle<()>) {
    let counters = ServerCounters::default();
    let app = Router::new()
        .route(
            "/master.m3u8",
            get(|State(state): State<ServerCounters>| async move {
                state.master_hits.fetch_add(1, Ordering::SeqCst);
                let body = concat!(
                    "#EXTM3U\n",
                    "#EXT-X-VERSION:3\n",
                    "#EXT-X-MEDIA:TYPE=SUBTITLES,GROUP-ID=\"subs\",NAME=\"Arabic\",LANGUAGE=\"ar\",URI=\"sub_ar.m3u8\"\n",
                    "#EXT-X-MEDIA:TYPE=SUBTITLES,GROUP-ID=\"subs\",NAME=\"English\",LANGUAGE=\"en\",URI=\"sub_en.m3u8\"\n",
                    "#EXT-X-STREAM-INF:BANDWIDTH=5000000,RESOLUTION=1920x1080,FRAME-RATE=60.000,SUBTITLES=\"subs\"\n",
                    "1080p.m3u8\n",
                    "#EXT-X-STREAM-INF:BANDWIDTH=2500000,RESOLUTION=1280x720,FRAME-RATE=30.000,SUBTITLES=\"subs\"\n",
                    "720p.m3u8\n",
                );
                ([(header::CONTENT_TYPE, "application/vnd.apple.mpegurl")], body).into_response()
            }),
        )
        .route(
            "/1080p.m3u8",
            get(|| async {
                let body = concat!(
                    "#EXTM3U\n",
                    "#EXT-X-TARGETDURATION:6\n",
                    "#EXTINF:6.0,\n",
                    "seg0.ts\n",
                    "#EXT-X-ENDLIST\n",
                );
                ([(header::CONTENT_TYPE, "application/vnd.apple.mpegurl")], body).into_response()
            }),
        )
        .route(
            "/seg0.ts",
            get(|| async {
                let mut ts = vec![0_u8; 188 * 4];
                for i in 0..4 {
                    if let Some(slot) = ts.get_mut(i * 188) {
                        *slot = 0x47;
                    }
                }
                ([(header::CONTENT_TYPE, "video/mp2t")], ts).into_response()
            }),
        )
        .route(
            "/drm.m3u8",
            get(|| async {
                let body = concat!(
                    "#EXTM3U\n",
                    "#EXT-X-TARGETDURATION:6\n",
                    "#EXT-X-KEY:METHOD=SAMPLE-AES,URI=\"skd://fairplay-key\"\n",
                    "#EXTINF:6.0,\n",
                    "seg0.ts\n",
                    "#EXT-X-ENDLIST\n",
                );
                ([(header::CONTENT_TYPE, "application/vnd.apple.mpegurl")], body).into_response()
            }),
        )
        .route(
            "/clip.mp4",
            get(|| async {
                let mut payload = VALID_MP4_MAGIC.to_vec();
                payload.resize(4096, 0x42);
                ([(header::CONTENT_TYPE, "video/mp4")], payload).into_response()
            }),
        )
        .route(
            "/sub_en.vtt",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/vtt")],
                    "WEBVTT\n\n00:00:00.000 --> 00:00:02.000\nHello world\n",
                )
                    .into_response()
            }),
        )
        .route(
            "/sub_ar.vtt",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/vtt")],
                    "WEBVTT\n\n00:00:00.000 --> 00:00:02.000\nMarhaba\n",
                )
                    .into_response()
            }),
        )
        .with_state(counters.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), addr.port(), counters, handle)
}

fn build_signed_adapter(
    tmp: &std::path::Path,
    cancel: &CancellationToken,
) -> VortexMediaEngineAdapter {
    let bins = adapter_fake_bins();
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let mut pub_key = [0_u8; ED25519_PUBLIC_KEY_LEN];
    pub_key.copy_from_slice(kp.public_key().as_ref());

    let suffix = std::env::consts::EXE_SUFFIX;
    let yt_url = "https://releases.test/adapter-ytdlp.exe".to_owned();
    let ff_url = "https://releases.test/adapter-ffmpeg.exe".to_owned();
    let mut artifacts = BTreeMap::new();
    artifacts.insert(
        current_target_triple().to_owned(),
        TargetToolchains {
            yt_dlp: ArtifactSpec {
                version: "2026.06.01".to_owned(),
                filename: format!("yt-dlp{suffix}"),
                url: yt_url.clone(),
                sha256: hex::encode(digest(&SHA256, &bins.yt_dlp).as_ref()),
                size_bytes: u64::try_from(bins.yt_dlp.len()).unwrap(),
                license: "Unlicense".to_owned(),
            },
            ffmpeg_min: ArtifactSpec {
                version: "7.1.1".to_owned(),
                filename: format!("ffmpeg{suffix}"),
                url: ff_url.clone(),
                sha256: hex::encode(digest(&SHA256, &bins.ffmpeg).as_ref()),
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
    let raw = serde_json::to_vec(&manifest).unwrap();
    let sig = hex::encode(kp.sign(&raw).as_ref());

    let clock = Arc::new(SystemClock::new());
    let http: Arc<dyn ByteSource> = Arc::new(
        HttpByteSource::new(
            clock,
            HttpClientConfig {
                allow_private_network: true,
                ..HttpClientConfig::default()
            },
        )
        .unwrap(),
    );
    let byte_source: Arc<dyn ByteSource> = Arc::new(OverlayByteSource {
        artifacts: HashMap::from([(yt_url, bins.yt_dlp.clone()), (ff_url, bins.ffmpeg.clone())]),
        inner: http,
    });

    let mut tc_cfg = MediaToolchainConfig::new(tmp.join("toolchains"), pub_key, 1);
    tc_cfg.allow_private_redirect = true;
    let tc_mgr = Arc::new(
        MediaToolchainManager::new(tc_cfg, Arc::clone(&byte_source), None)
            .with_signed_manifest(raw, sig),
    );
    let orchestrator = Arc::new(MediaDownloadOrchestrator::new(
        Arc::clone(&tc_mgr),
        byte_source,
        Arc::new(SparseFileSinkFactory::default()),
        MediaOrchestratorConfig::default(),
    ));
    VortexMediaEngineAdapter::new(tc_mgr, orchestrator, cancel.clone(), true)
}

#[tokio::test]
async fn adapter_inspects_hls_rejects_drm_downloads_direct_and_redacts_secrets() {
    let (base_url, _port, _counters, srv) = start_media_test_server().await;
    let tmp = tempfile::tempdir().unwrap();
    let clock = Arc::new(SystemClock::new());

    let byte_source: Arc<dyn ByteSource> = Arc::new(
        HttpByteSource::new(
            clock,
            HttpClientConfig {
                allow_private_network: true,
                ..HttpClientConfig::default()
            },
        )
        .unwrap(),
    );
    let sink_factory = Arc::new(SparseFileSinkFactory::default());
    let mut tc_cfg = MediaToolchainConfig::new(
        tmp.path().join("toolchains"),
        [0_u8; ED25519_PUBLIC_KEY_LEN],
        1,
    );
    tc_cfg.allow_private_redirect = true;
    let tc_mgr = Arc::new(MediaToolchainManager::new(
        tc_cfg,
        Arc::clone(&byte_source),
        None,
    ));
    let orchestrator = Arc::new(MediaDownloadOrchestrator::new(
        Arc::clone(&tc_mgr),
        byte_source,
        sink_factory,
        MediaOrchestratorConfig::default(),
    ));
    let cancel = CancellationToken::new();
    let adapter = VortexMediaEngineAdapter::new(tc_mgr, orchestrator, cancel.clone(), true);

    // 1. Inspect native HLS `.m3u8` without needing `yt-dlp` / `ffmpeg` installed!
    let inspect_url = format!("{base_url}/master.m3u8");
    let inspect_cmd = MediaInspectCommand {
        page_url: Some(format!("{base_url}/watch")),
        origin_key: vortex_domain::OriginKey::from_url(&inspect_url).unwrap(),
        media_url: inspect_url,
        referrer: Some(format!("{base_url}/watch")),
        user_agent: Some("VortexTest/1.0".to_owned()),
        cookies: Some(SecretString::from("super_secret_cookie=DO_NOT_LOG")),
        top_level_site: Some(base_url.clone()),
        is_playlist: false,
        media_kind: Some(MediaSourceKind::Hls),
    };
    let debug_str = format!("{inspect_cmd:?}");
    assert!(!debug_str.contains("DO_NOT_LOG"));

    let inspected = adapter
        .inspect_media(inspect_cmd, TraceId::new())
        .await
        .unwrap();
    assert_eq!(inspected.resolved_kind, MediaSourceKind::Hls);
    assert_eq!(inspected.options.len(), 2);
    assert_eq!(inspected.options.first().and_then(|o| o.height), Some(1080));
    assert_eq!(inspected.options.first().and_then(|o| o.fps), Some(60));
    assert_eq!(inspected.options.get(1).and_then(|o| o.height), Some(720));
    assert_eq!(inspected.subtitles.len(), 2);

    // 2. DRM `SAMPLE-AES` manifest fails immediately with `VTX-SEC-002`!
    let drm_url = format!("{base_url}/drm.m3u8");
    let drm_err = adapter
        .inspect_media(
            MediaInspectCommand {
                page_url: None,
                origin_key: vortex_domain::OriginKey::from_url(&drm_url).unwrap(),
                media_url: drm_url,
                referrer: None,
                user_agent: None,
                cookies: None,
                top_level_site: None,
                is_playlist: false,
                media_kind: Some(MediaSourceKind::Hls),
            },
            TraceId::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(drm_err.code(), ErrorCode::SecDrmUnsupported);

    // 3. Direct stream inspect & background download works without sidecar toolchains!
    let clip_url = format!("{base_url}/clip.mp4");
    let direct_info = adapter
        .inspect_media(
            MediaInspectCommand {
                page_url: None,
                origin_key: vortex_domain::OriginKey::from_url(&clip_url).unwrap(),
                media_url: clip_url.clone(),
                referrer: None,
                user_agent: None,
                cookies: None,
                top_level_site: None,
                is_playlist: false,
                media_kind: Some(MediaSourceKind::Direct),
            },
            TraceId::new(),
        )
        .await
        .unwrap();
    assert_eq!(direct_info.resolved_kind, MediaSourceKind::Direct);
    assert_eq!(direct_info.options.len(), 1);
    assert_eq!(
        direct_info.options.first().map(|o| o.format_id.as_str()),
        Some("direct")
    );

    let out_dir = tmp.path().join("downloads");
    fs::create_dir_all(&out_dir).unwrap();
    let dl_cmd = MediaDownloadDispatchCommand {
        page_url: Some(format!("{base_url}/watch")),
        origin_key: vortex_domain::OriginKey::from_url(&clip_url).unwrap(),
        media_url: clip_url,
        format_id: "direct".to_owned(),
        subtitle_langs: vec![],
        referrer: Some(format!("{base_url}/watch")),
        user_agent: Some("VortexTest/1.0".to_owned()),
        cookies: Some(SecretString::from("auth=TOP_SECRET_VALUE")),
        top_level_site: None,
        is_playlist: false,
        title: Some("Sample Clip".to_owned()),
        media_kind: Some(MediaSourceKind::Direct),
        save_dir: out_dir.clone(),
    };
    assert!(!format!("{dl_cmd:?}").contains("TOP_SECRET_VALUE"));

    let ack = adapter
        .dispatch_media_download(dl_cmd, TraceId::new())
        .await
        .unwrap();
    assert!(ack.accepted);
    assert_eq!(ack.format_id, "direct");

    // Wait briefly for the spawned direct transfer to commit atomically on disk
    let expected_file = out_dir.join("Sample Clip.mp4");
    for _ in 0..40 {
        if expected_file.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(expected_file.exists(), "direct media file was not created");
    assert_eq!(fs::read(&expected_file).unwrap().len(), 4096);

    cancel.cancel();
    srv.abort();
}

#[tokio::test]
async fn adapter_dispatches_hls_stream_job_and_isolates_inspection_cache_by_auth() {
    let (base_url, _port, counters, srv) = start_media_test_server().await;
    let tmp = tempfile::tempdir().unwrap();
    let cancel = CancellationToken::new();
    let adapter = build_signed_adapter(tmp.path(), &cancel);

    let master_url = format!("{base_url}/master.m3u8");
    let origin = vortex_domain::OriginKey::from_url(&master_url).unwrap();

    // 1. Inspect with Alice's cookie -> populates InspectionCache (1 origin fetch).
    let inspected = adapter
        .inspect_media(
            MediaInspectCommand {
                page_url: Some(format!("{base_url}/watch")),
                origin_key: origin.clone(),
                media_url: master_url.clone(),
                referrer: Some(format!("{base_url}/watch")),
                user_agent: Some("VortexAdapter/1.0".to_owned()),
                cookies: Some(SecretString::from("sess=ALICE_TOKEN")),
                top_level_site: None,
                is_playlist: false,
                media_kind: Some(MediaSourceKind::Hls),
            },
            TraceId::new(),
        )
        .await
        .unwrap();
    assert_eq!(inspected.resolved_kind, MediaSourceKind::Hls);
    assert_eq!(counters.master_hits.load(Ordering::SeqCst), 1);

    // 2. Dispatch stream download with Alice's same auth -> hits cache (still 1 origin fetch!).
    let out_dir = tmp.path().join("hls_out");
    fs::create_dir_all(&out_dir).unwrap();
    let ack = adapter
        .dispatch_media_download(
            MediaDownloadDispatchCommand {
                page_url: Some(format!("{base_url}/watch")),
                origin_key: origin.clone(),
                media_url: master_url.clone(),
                format_id: "best".to_owned(),
                subtitle_langs: Vec::new(),
                referrer: Some(format!("{base_url}/watch")),
                user_agent: Some("VortexAdapter/1.0".to_owned()),
                cookies: Some(SecretString::from("sess=ALICE_TOKEN")),
                top_level_site: None,
                is_playlist: false,
                title: Some("Cached HLS Stream".to_owned()),
                media_kind: Some(MediaSourceKind::Hls),
                save_dir: out_dir.clone(),
            },
            TraceId::new(),
        )
        .await
        .unwrap();
    assert!(ack.accepted);
    assert_eq!(counters.master_hits.load(Ordering::SeqCst), 1);

    let expected_file = out_dir.join("Cached HLS Stream.mp4");
    for _ in 0..80 {
        if expected_file.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(expected_file.exists(), "HLS stream job did not commit file");
    let committed = fs::read(&expected_file).unwrap();
    assert!(committed.starts_with(VALID_MP4_MAGIC));

    // 3. Inspecting same URL under Bob's cookie MUST miss Alice's cache partition.
    let _ = adapter
        .inspect_media(
            MediaInspectCommand {
                page_url: Some(format!("{base_url}/watch")),
                origin_key: origin,
                media_url: master_url,
                referrer: Some(format!("{base_url}/watch")),
                user_agent: Some("VortexAdapter/1.0".to_owned()),
                cookies: Some(SecretString::from("sess=BOB_TOKEN")),
                top_level_site: None,
                is_playlist: false,
                media_kind: Some(MediaSourceKind::Hls),
            },
            TraceId::new(),
        )
        .await
        .unwrap();
    assert_eq!(counters.master_hits.load(Ordering::SeqCst), 2);

    cancel.cancel();
    srv.abort();
}

#[tokio::test]
async fn adapter_inspects_playlist_dispatches_ytdlp_job_and_rejects_playlist_single_dispatch() {
    let (_base_url, port, _counters, srv) = start_media_test_server().await;
    let tmp = tempfile::tempdir().unwrap();
    let cancel = CancellationToken::new();
    let adapter = build_signed_adapter(tmp.path(), &cancel);

    // 1. Playlist inspection returns redacted display URLs & playlist metadata.
    let playlist_url = "https://93.184.216.34/playlist?mode=playlist".to_owned();
    let pl_dto = adapter
        .inspect_media(
            MediaInspectCommand {
                page_url: Some("https://93.184.216.34/channel".to_owned()),
                origin_key: vortex_domain::OriginKey::from_url(&playlist_url).unwrap(),
                media_url: playlist_url.clone(),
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
    assert!(pl_dto.is_playlist);
    assert_eq!(pl_dto.resolved_kind, MediaSourceKind::Playlist);
    assert_eq!(pl_dto.playlist_count, 2);
    assert!(
        pl_dto
            .playlist_entries
            .iter()
            .all(|e| !e.display_url.contains("SECRET_"))
    );

    // 2. Attempting single-video dispatch against a playlist URL MUST fail closed (`SecPolicyViolation`).
    let out_dir = tmp.path().join("ytdlp_out");
    fs::create_dir_all(&out_dir).unwrap();
    let pl_dispatch_err = adapter
        .dispatch_media_download(
            MediaDownloadDispatchCommand {
                page_url: None,
                origin_key: vortex_domain::OriginKey::from_url(&playlist_url).unwrap(),
                media_url: playlist_url,
                format_id: "best".to_owned(),
                subtitle_langs: Vec::new(),
                referrer: None,
                user_agent: None,
                cookies: None,
                top_level_site: None,
                is_playlist: false,
                title: None,
                media_kind: Some(MediaSourceKind::Youtube),
                save_dir: out_dir.clone(),
            },
            TraceId::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(pl_dispatch_err.code(), ErrorCode::SecPolicyViolation);

    // 3. Single-video `yt-dlp` inspect + `dispatch_ytdlp_job` with subtitles commits final file.
    let video_url = format!("https://93.184.216.34/watch?v=vid42&port={port}");
    let inspected = adapter
        .inspect_media(
            MediaInspectCommand {
                page_url: None,
                origin_key: vortex_domain::OriginKey::from_url(&video_url).unwrap(),
                media_url: video_url.clone(),
                referrer: None,
                user_agent: None,
                cookies: None,
                top_level_site: None,
                is_playlist: false,
                media_kind: Some(MediaSourceKind::Youtube),
            },
            TraceId::new(),
        )
        .await
        .unwrap();
    assert_eq!(inspected.resolved_kind, MediaSourceKind::Youtube);
    assert_eq!(inspected.title, "Adapter Video");
    assert_eq!(inspected.subtitles.len(), 2);

    let ack = adapter
        .dispatch_media_download(
            MediaDownloadDispatchCommand {
                page_url: None,
                origin_key: vortex_domain::OriginKey::from_url(&video_url).unwrap(),
                media_url: video_url,
                format_id: "best".to_owned(),
                subtitle_langs: vec!["en".to_owned(), "ar".to_owned()],
                referrer: None,
                user_agent: None,
                cookies: None,
                top_level_site: None,
                is_playlist: false,
                title: Some("Adapter Video".to_owned()),
                media_kind: Some(MediaSourceKind::Youtube),
                save_dir: out_dir.clone(),
            },
            TraceId::new(),
        )
        .await
        .unwrap();
    assert!(ack.accepted);

    let expected_file = out_dir.join("Adapter Video.mp4");
    for _ in 0..80 {
        if expected_file.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        expected_file.exists(),
        "yt-dlp hybrid job did not commit file"
    );
    assert!(
        fs::read(&expected_file)
            .unwrap()
            .starts_with(VALID_MP4_MAGIC)
    );

    cancel.cancel();
    srv.abort();
}

#[test]
fn adapter_subtitle_selection_playlist_projection_and_direct_ext_contracts() {
    let trace = TraceId::new();
    assert!(is_direct_media_ext("MP4"));
    assert!(!is_direct_media_ext("exe"));
    assert_eq!(
        validate_direct_media_ext("https://cdn.test/dropper.mp4.exe", trace)
            .unwrap_err()
            .code(),
        ErrorCode::SecPolicyViolation
    );

    let stream_subs = vec![
        StreamSubtitleOption {
            id: "sub-en".to_owned(),
            language: Some("en-US".to_owned()),
            name: "English".to_owned(),
            source: StreamTrackSource::HlsPlaylistUrl {
                url: "https://cdn.test/en.m3u8".to_owned(),
                bandwidth_bps: None,
            },
        },
        StreamSubtitleOption {
            id: "sub-und".to_owned(),
            language: None,
            name: "Default".to_owned(),
            source: StreamTrackSource::HlsPlaylistUrl {
                url: "https://cdn.test/und.m3u8".to_owned(),
                bandwidth_bps: None,
            },
        },
    ];
    let picked_stream = select_stream_subtitles(
        &stream_subs,
        &["en".to_owned(), "und".to_owned(), "en-US".to_owned()],
    );
    assert_eq!(picked_stream.len(), 2);
    assert_eq!(picked_stream.first().map(|s| s.id.as_str()), Some("sub-en"));
    assert_eq!(picked_stream.get(1).map(|s| s.id.as_str()), Some("sub-und"));

    let video_subs = vec![
        SubtitleTrack {
            language: "en-US".to_owned(),
            name: Some("Auto".to_owned()),
            url: "https://cdn.test/auto.vtt".to_owned(),
            ext: "vtt".to_owned(),
            is_auto_generated: true,
        },
        SubtitleTrack {
            language: "en-US".to_owned(),
            name: Some("Manual".to_owned()),
            url: "https://cdn.test/manual.vtt".to_owned(),
            ext: "vtt".to_owned(),
            is_auto_generated: false,
        },
    ];
    let picked_video = select_video_subtitles(&video_subs, &["en".to_owned()]);
    assert_eq!(picked_video.len(), 1);
    assert!(!picked_video.first().unwrap().is_auto_generated);

    let pl = ResolvedPlaylist {
        id: "pl".to_owned(),
        title: "Playlist".to_owned(),
        sanitized_title: "Playlist".to_owned(),
        uploader: None,
        source_url: "https://example.test/pl".to_owned(),
        entries: vec![PlaylistEntry {
            index: 1,
            id: "1".to_owned(),
            title: "One".to_owned(),
            sanitized_title: "One".to_owned(),
            url: "https://example.test/v?secret=SHOULD_NOT_SHOW".to_owned(),
            duration_secs: Some(15.6),
            uploader: None,
            thumbnail_url: None,
        }],
    };
    let dto = resolved_playlist_to_dto(&pl, None);
    assert_eq!(dto.playlist_count, 1);
    assert!(
        !dto.playlist_entries
            .first()
            .unwrap()
            .display_url
            .contains("SHOULD_NOT_SHOW")
    );
}

#[tokio::test]
async fn adapter_rejects_invalid_urls_disallowed_extensions_and_unknown_format_ids() {
    let (base_url, _port, _counters, srv) = start_media_test_server().await;
    let tmp = tempfile::tempdir().unwrap();
    let cancel = CancellationToken::new();
    let adapter = build_signed_adapter(tmp.path(), &cancel);

    // 1. Invalid referrer scheme (`file://`) rejected fail-closed.
    let master_url = format!("{base_url}/master.m3u8");
    let bad_ref = adapter
        .inspect_media(
            MediaInspectCommand {
                page_url: None,
                origin_key: vortex_domain::OriginKey::from_url(&master_url).unwrap(),
                media_url: master_url.clone(),
                referrer: Some("file:///etc/passwd".to_owned()),
                user_agent: None,
                cookies: None,
                top_level_site: None,
                is_playlist: false,
                media_kind: Some(MediaSourceKind::Hls),
            },
            TraceId::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(bad_ref.code(), ErrorCode::SecPolicyViolation);

    // 2. Direct `.exe` download rejected fail-closed.
    let evil_url = format!("{base_url}/payload.exe");
    let bad_ext = adapter
        .dispatch_media_download(
            MediaDownloadDispatchCommand {
                page_url: None,
                origin_key: vortex_domain::OriginKey::from_url(&evil_url).unwrap(),
                media_url: evil_url,
                format_id: "direct".to_owned(),
                subtitle_langs: Vec::new(),
                referrer: None,
                user_agent: None,
                cookies: None,
                top_level_site: None,
                is_playlist: false,
                title: None,
                media_kind: Some(MediaSourceKind::Direct),
                save_dir: tmp.path().to_path_buf(),
            },
            TraceId::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(bad_ext.code(), ErrorCode::SecPolicyViolation);

    // 3. Unknown HLS `format_id` fails cleanly with `ResNotFound`.
    let missing_fmt = adapter
        .dispatch_media_download(
            MediaDownloadDispatchCommand {
                page_url: None,
                origin_key: vortex_domain::OriginKey::from_url(&master_url).unwrap(),
                media_url: master_url,
                format_id: "nonexistent-8k-9999".to_owned(),
                subtitle_langs: Vec::new(),
                referrer: None,
                user_agent: None,
                cookies: None,
                top_level_site: None,
                is_playlist: false,
                title: None,
                media_kind: Some(MediaSourceKind::Hls),
                save_dir: tmp.path().to_path_buf(),
            },
            TraceId::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(missing_fmt.code(), ErrorCode::ResNotFound);

    cancel.cancel();
    srv.abort();
}
