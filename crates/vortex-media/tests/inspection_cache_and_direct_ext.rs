//! Adversarial security & regression tests for `C3-037` (`BP01 §2.5` & `§4.3`):
//! - Auth-partitioned `O(1)` LRU `InspectionCache` (`(url, auth_digest, kind, is_playlist)`)
//! - Zero signed-URL `Referer` fabrication when `referrer` and `page_url` are `None`
//! - `403` / `ResLinkExpired` cache eviction + fresh retry
//! - Strict `ALLOWED_DIRECT_MEDIA_EXTENSIONS` allowlist blocking `.exe`/`.bat`/`.ps1`/masquerades
//! - `page_url` / `referrer` / `top_level_site` validation & zero-leakage `Debug`

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::get;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use vortex_application::{
    ByteSource, MediaDownloadDispatchCommand, MediaEnginePort, MediaInspectCommand, MediaSourceKind,
};
use vortex_domain::{OriginKey, SystemClock};
use vortex_error::{ErrorCode, TraceId};
use vortex_io::SparseFileSinkFactory;
use vortex_media::{
    ED25519_PUBLIC_KEY_LEN, InstalledTool, InstalledToolchains, MediaDownloadOrchestrator,
    MediaOrchestratorConfig, MediaToolchainConfig, MediaToolchainManager, VortexMediaEngineAdapter,
};
use vortex_net::{HttpByteSource, HttpClientConfig};
use vortex_observability::SecretString;

#[derive(Clone, Default)]
struct ProbeState {
    manifest_hits: Arc<AtomicUsize>,
    seen_referers: Arc<Mutex<Vec<Option<String>>>>,
    seen_cookies: Arc<Mutex<Vec<Option<String>>>>,
    require_user_a: bool,
}

async fn manifest_handler(State(st): State<ProbeState>, headers: HeaderMap) -> impl IntoResponse {
    st.manifest_hits.fetch_add(1, Ordering::SeqCst);
    let referer = headers
        .get(header::REFERER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let cookie = headers
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    st.seen_referers.lock().unwrap().push(referer);
    st.seen_cookies.lock().unwrap().push(cookie.clone());

    if st.require_user_a && cookie.as_deref() != Some("sid=USER_A") {
        return (StatusCode::FORBIDDEN, "forbidden for unauthenticated user").into_response();
    }

    let body = concat!(
        "#EXTM3U\n",
        "#EXT-X-VERSION:3\n",
        "#EXT-X-TARGETDURATION:6\n",
        "#EXTINF:6.0,\n",
        "seg0.ts\n",
        "#EXT-X-ENDLIST\n",
    );
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/vnd.apple.mpegurl")],
        body,
    )
        .into_response()
}

async fn start_auth_probe_server(
    require_user_a: bool,
) -> (String, ProbeState, tokio::task::JoinHandle<()>) {
    let state = ProbeState {
        require_user_a,
        ..ProbeState::default()
    };
    let app = Router::new()
        .route("/vid.m3u8", get(manifest_handler))
        .route(
            "/seg0.ts",
            get(|| async { ([0x47_u8; 188].to_vec()).into_response() }),
        )
        .with_state(state.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), state, handle)
}

fn build_test_adapter(
    tmp: &tempfile::TempDir,
    override_tools: Option<InstalledToolchains>,
) -> VortexMediaEngineAdapter {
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
        [7_u8; ED25519_PUBLIC_KEY_LEN],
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
    let adapter =
        VortexMediaEngineAdapter::new(tc_mgr, orchestrator, CancellationToken::new(), true);
    if let Some(tools) = override_tools {
        adapter.with_installed_toolchains_override(tools)
    } else {
        adapter
    }
}

fn dummy_installed_toolchains(tmp: &tempfile::TempDir) -> InstalledToolchains {
    let exe = tmp.path().join("fake_ffmpeg.exe");
    std::fs::write(&exe, b"stub").unwrap();
    let tool = |name: &str| InstalledTool {
        tool: name.to_owned(),
        version: "1.0.0".to_owned(),
        executable_path: exe.clone(),
        sha256: "00".repeat(32),
        size_bytes: 4,
        license: "GPL-3.0-or-later".to_owned(),
    };
    InstalledToolchains {
        target_triple: "x86_64-pc-windows-msvc".to_owned(),
        manifest_epoch: 1,
        yt_dlp: tool("yt-dlp"),
        ffmpeg_min: tool("ffmpeg-min"),
    }
}

/// `BP01 §4.3` (`C3-037`):
/// 1. `inspect_media` with `cookies = Some("sid=USER_A")`, `referrer = None`, `page_url = None`
///    MUST NOT fabricate `Referer` from signed `media_url?sig=SECRET_URL`.
/// 2. Subsequent `dispatch_media_download` on the exact same URL with `cookies = None` MUST MISS
///    `USER_A`'s cache entry (`auth_digest` mismatch) and re-fetch (receiving `403` -> error).
/// 3. `MediaSourceKind::Direct` for `.exe`/`.bat`/`.ps1`/double-ext/trailing-dot MUST be rejected
///    fail-closed with `ErrorCode::SecPolicyViolation` (`VTX-SEC-001`).
#[tokio::test]
async fn inspection_cache_partitions_by_auth_digest_never_leaks_signed_referer_and_blocks_direct_exe()
 {
    let (base_url, state, srv) = start_auth_probe_server(true).await;
    let tmp = tempfile::tempdir().unwrap();
    let adapter = build_test_adapter(&tmp, Some(dummy_installed_toolchains(&tmp)));

    let signed_url = format!("{base_url}/vid.m3u8?sig=SECRET_URL_TOKEN_999");
    let origin_key = OriginKey::from_url(&signed_url).unwrap();

    // (1) Authenticated USER_A inspects with referrer=None, page_url=None.
    let inspected = adapter
        .inspect_media(
            MediaInspectCommand {
                page_url: None,
                media_url: signed_url.clone(),
                origin_key: origin_key.clone(),
                referrer: None,
                user_agent: Some("VortexTest/1.0".to_owned()),
                cookies: Some(SecretString::from("sid=USER_A")),
                top_level_site: None,
                is_playlist: false,
                media_kind: Some(MediaSourceKind::Hls),
            },
            TraceId::new(),
        )
        .await
        .unwrap();
    assert_eq!(inspected.resolved_kind, MediaSourceKind::Hls);
    assert_eq!(state.manifest_hits.load(Ordering::SeqCst), 1);

    // Outbound Referer MUST be None (ZERO leakage of `sig=SECRET_URL_TOKEN_999` into Referer!).
    {
        let referers = state.seen_referers.lock().unwrap();
        assert_eq!(
            referers.as_slice(),
            &[None],
            "C3-037: outbound Referer must NOT be fabricated from signed media_url: {referers:?}"
        );
    }

    // (2) Unauthenticated caller (`cookies = None`) dispatches the exact same signed_url.
    // MUST MISS USER_A's cache entry and hit the server (which returns 403 Forbidden!).
    let out_dir = tmp.path().join("downloads");
    std::fs::create_dir_all(&out_dir).unwrap();
    let unauth_res = adapter
        .dispatch_media_download(
            MediaDownloadDispatchCommand {
                page_url: None,
                media_url: signed_url.clone(),
                origin_key: origin_key.clone(),
                format_id: "best".to_owned(),
                subtitle_langs: Vec::new(),
                referrer: None,
                user_agent: Some("VortexTest/1.0".to_owned()),
                cookies: None,
                top_level_site: None,
                is_playlist: false,
                title: None,
                media_kind: Some(MediaSourceKind::Hls),
                save_dir: out_dir.clone(),
            },
            TraceId::new(),
        )
        .await;
    assert!(
        unauth_res.is_err(),
        "C3-037: unauthenticated dispatch MUST miss USER_A's InspectionCache and fail 403, got {unauth_res:?}"
    );
    assert_eq!(
        state.manifest_hits.load(Ordering::SeqCst),
        2,
        "C3-037: unauthenticated dispatch MUST perform a network fetch rather than reusing USER_A's cached manifest"
    );

    // (3) Direct media extension allowlist blocks executables & scripts fail-closed.
    for malicious_path in [
        "/dropper.exe",
        "/script.bat",
        "/payload.ps1",
        "/movie.mp4.exe",
        "/dropper.exe.",
        "/trap.lnk",
        "/payload.msi",
    ] {
        let evil_url = format!("{base_url}{malicious_path}");
        let evil_origin = OriginKey::from_url(&evil_url).unwrap();
        let inspect_err = adapter
            .inspect_media(
                MediaInspectCommand {
                    page_url: None,
                    media_url: evil_url.clone(),
                    origin_key: evil_origin.clone(),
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
            .expect_err(&format!(
                "C3-037: inspect_media MUST reject Direct executable `{malicious_path}`"
            ));
        assert_eq!(inspect_err.code(), ErrorCode::SecPolicyViolation);

        let dispatch_err = adapter
            .dispatch_media_download(
                MediaDownloadDispatchCommand {
                    page_url: None,
                    media_url: evil_url,
                    origin_key: evil_origin,
                    format_id: "direct".to_owned(),
                    subtitle_langs: Vec::new(),
                    referrer: None,
                    user_agent: None,
                    cookies: None,
                    top_level_site: None,
                    is_playlist: false,
                    title: None,
                    media_kind: Some(MediaSourceKind::Direct),
                    save_dir: out_dir.clone(),
                },
                TraceId::new(),
            )
            .await
            .expect_err(&format!(
                "C3-037: dispatch_media_download MUST reject Direct executable `{malicious_path}`"
            ));
        assert_eq!(dispatch_err.code(), ErrorCode::SecPolicyViolation);
    }

    srv.abort();
}

/// `C3-037` adversarial URL hygiene: non-http(s) `page_url` / `referrer` / `top_level_site`
/// MUST fail closed with `ErrorCode::SecPolicyViolation`.
#[tokio::test]
async fn media_adapter_rejects_malicious_page_url_referrer_and_top_level_site() {
    let tmp = tempfile::tempdir().unwrap();
    let adapter = build_test_adapter(&tmp, None);
    let url = "https://cdn.example.com/clip.mp4".to_owned();
    let origin = OriginKey::from_url(&url).unwrap();

    for (page_url, referrer, top_level_site) in [
        (Some("javascript:alert(1)".to_owned()), None, None),
        (None, Some("file:///C:/Windows/win.ini".to_owned()), None),
        (None, None, Some("ftp://evil.example/site".to_owned())),
        (
            Some("https://ok.example/p\r\nX-Injected: 1".to_owned()),
            None,
            None,
        ),
    ] {
        let err = adapter
            .inspect_media(
                MediaInspectCommand {
                    page_url,
                    media_url: url.clone(),
                    origin_key: origin.clone(),
                    referrer,
                    user_agent: None,
                    cookies: None,
                    top_level_site,
                    is_playlist: false,
                    media_kind: Some(MediaSourceKind::Direct),
                },
                TraceId::new(),
            )
            .await
            .expect_err("C3-037: unsafe page_url/referrer/top_level_site MUST be rejected");
        assert_eq!(err.code(), ErrorCode::SecPolicyViolation);
    }
}

/// `C3-037` LRU eviction ceiling (`16` entries), `top_level_site` partitioning, and zero-leakage
/// `Debug` output on `VortexMediaEngineAdapter` & `MediaAuthContext`.
#[tokio::test]
async fn inspection_cache_bounds_at_16_entries_lru_partitions_top_level_site_and_redacts_debug() {
    let (base_url, state, srv) = start_auth_probe_server(false).await;
    let tmp = tempfile::tempdir().unwrap();
    let adapter = build_test_adapter(&tmp, Some(dummy_installed_toolchains(&tmp)));

    // Inspect 18 distinct signed URLs; LRU capacity (16) evicts oldest entries 0 & 1 while retaining hot #17.
    for idx in 0..18_usize {
        let u = format!("{base_url}/vid.m3u8?item={idx}");
        let _ = adapter
            .inspect_media(
                MediaInspectCommand {
                    page_url: Some(format!("{base_url}/page/{idx}")),
                    media_url: u.clone(),
                    origin_key: OriginKey::from_url(&u).unwrap(),
                    referrer: None,
                    user_agent: None,
                    cookies: Some(SecretString::from("sid=TOP_SECRET_LRU_COOKIE")),
                    top_level_site: Some(base_url.clone()),
                    is_playlist: false,
                    media_kind: Some(MediaSourceKind::Hls),
                },
                TraceId::new(),
            )
            .await
            .unwrap();
    }
    assert_eq!(state.manifest_hits.load(Ordering::SeqCst), 18);

    // Zero raw secret leakage in adapter Debug formatting.
    let dbg = format!("{adapter:?}");
    assert!(!dbg.contains("TOP_SECRET_LRU_COOKIE"));

    // Entry #0 was evicted by O(1) LRU -> dispatching it must re-fetch from server (hit #19).
    let out_dir = tmp.path().join("downloads");
    std::fs::create_dir_all(&out_dir).unwrap();
    let evicted_url = format!("{base_url}/vid.m3u8?item=0");
    let _ = adapter
        .dispatch_media_download(
            MediaDownloadDispatchCommand {
                page_url: Some(format!("{base_url}/page/0")),
                media_url: evicted_url.clone(),
                origin_key: OriginKey::from_url(&evicted_url).unwrap(),
                format_id: "best".to_owned(),
                subtitle_langs: Vec::new(),
                referrer: None,
                user_agent: None,
                cookies: Some(SecretString::from("sid=TOP_SECRET_LRU_COOKIE")),
                top_level_site: Some(base_url.clone()),
                is_playlist: false,
                title: None,
                media_kind: Some(MediaSourceKind::Hls),
                save_dir: out_dir.clone(),
            },
            TraceId::new(),
        )
        .await;
    assert_eq!(
        state.manifest_hits.load(Ordering::SeqCst),
        19,
        "C3-037: evicted entry #0 MUST trigger a fresh fetch (O(1) LRU capacity = 16)"
    );

    // Entry #17 with a DIFFERENT `top_level_site` MUST miss #17's cached entry (hit #20)!
    let hot_url = format!("{base_url}/vid.m3u8?item=17");
    let _ = adapter
        .dispatch_media_download(
            MediaDownloadDispatchCommand {
                page_url: Some(format!("{base_url}/page/17")),
                media_url: hot_url.clone(),
                origin_key: OriginKey::from_url(&hot_url).unwrap(),
                format_id: "best".to_owned(),
                subtitle_langs: Vec::new(),
                referrer: None,
                user_agent: None,
                cookies: Some(SecretString::from("sid=TOP_SECRET_LRU_COOKIE")),
                top_level_site: Some("https://other-partition.example".to_owned()),
                is_playlist: false,
                title: None,
                media_kind: Some(MediaSourceKind::Hls),
                save_dir: out_dir,
            },
            TraceId::new(),
        )
        .await;
    assert_eq!(
        state.manifest_hits.load(Ordering::SeqCst),
        20,
        "C3-037: differing top_level_site MUST partition InspectionCache keys"
    );

    srv.abort();
}
