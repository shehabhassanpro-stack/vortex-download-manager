//! Integration tests for Level 3 [`VortexMediaEngineAdapter`] (`MediaEnginePort` — `P2-T09`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::http::header;
use axum::response::IntoResponse;
use axum::routing::get;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use vortex_application::{
    ByteSource, MediaDownloadDispatchCommand, MediaEnginePort, MediaInspectCommand, MediaSourceKind,
};
use vortex_domain::SystemClock;
use vortex_error::{ErrorCode, TraceId};
use vortex_io::SparseFileSinkFactory;
use vortex_media::{
    ED25519_PUBLIC_KEY_LEN, MediaDownloadOrchestrator, MediaOrchestratorConfig,
    MediaToolchainConfig, MediaToolchainManager, VortexMediaEngineAdapter,
};
use vortex_net::{HttpByteSource, HttpClientConfig};
use vortex_observability::SecretString;

async fn start_media_test_server() -> (String, tokio::task::JoinHandle<()>) {
    let app = Router::new()
        .route(
            "/master.m3u8",
            get(|| async {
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
                let payload = vec![0x42_u8; 4096];
                ([(header::CONTENT_TYPE, "video/mp4")], payload).into_response()
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), handle)
}

#[tokio::test]
async fn adapter_inspects_hls_rejects_drm_downloads_direct_and_redacts_secrets() {
    let (base_url, srv) = start_media_test_server().await;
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
    std::fs::create_dir_all(&out_dir).unwrap();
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
    assert_eq!(std::fs::read(&expected_file).unwrap().len(), 4096);

    cancel.cancel();
    srv.abort();
}
