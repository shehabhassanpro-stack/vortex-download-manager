//! Deterministic offline & local-server `HLS` / `DASH` + `AES-128` E2E tests (`P2-T08b`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Command as StdCommand;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use aes::Aes128;
use axum::Router;
use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::get;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockModeEncrypt, KeyIvInit};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use vortex_application::{
    AppResult, ByteSource, ByteStream, FileSinkFactory, ProbeOutcome, ResourceInfo,
    ResourceRequest, TransportMetrics,
};
use vortex_domain::{ByteRange, ResumeValidators, SystemClock};
use vortex_error::{ErrorCode, Recoverability, TraceId, VortexError};
use vortex_io::{AlignedSlabPool, SparseFileSinkFactory, VolumeSpaceManager};
use vortex_media::{
    ArtifactSpec, InstalledToolchains, MAX_STREAM_MANIFEST_BYTES, MAX_STREAM_SEGMENTS,
    MediaAuthContext, MediaDownloadOrchestrator, MediaOrchestratorConfig, MediaToolchainConfig,
    MediaToolchainManager, StreamDownloadRequest, StreamManifestFormat,
    TOOLCHAIN_MANIFEST_SCHEMA_VERSION, TargetToolchains, ToolchainManifest, current_target_triple,
    decrypt_aes128_cbc, parse_dash_mpd, parse_hls_playlist, resolve_hls_iv,
};
use vortex_net::{HttpByteSource, HttpClientConfig};

fn encrypt_aes128_cbc(plaintext: &[u8], key: &[u8; 16], iv: &[u8; 16]) -> Vec<u8> {
    let mut buf = vec![0_u8; plaintext.len() + 16];
    buf[..plaintext.len()].copy_from_slice(plaintext);
    let encryptor = cbc::Encryptor::<Aes128>::new_from_slices(key, iv).unwrap();
    let len = encryptor
        .encrypt_padded::<Pkcs7>(&mut buf, plaintext.len())
        .unwrap()
        .len();
    buf.truncate(len);
    buf
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn cached_contract_ffmpeg_bytes() -> &'static [u8] {
    static BIN: OnceLock<Vec<u8>> = OnceLock::new();
    BIN.get_or_init(|| {
        let dir = tempfile::tempdir().expect("tempdir for fake ffmpeg");
        let src_path = dir.path().join("fake_ffmpeg.rs");
        let exe_path = dir.path().join(format!("fake_ffmpeg{}", std::env::consts::EXE_SUFFIX));
        let src = r#"
use std::convert::TryFrom;
use std::env;
use std::fs;
use std::io::Write;

fn strip_file(raw: &str) -> &str {
    raw.strip_prefix("file:").expect("expected file: prefix on ffmpeg path")
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    assert!(args.iter().any(|a| a == "-nostdin"), "missing -nostdin");
    assert!(env::var_os("CARGO_MANIFEST_DIR").is_none(), "parent env leaked");
    let mut inputs: Vec<(String, String)> = Vec::new();
    let mut cur_wl = false;
    let mut cur_fmt: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "-protocol_whitelist" && i + 1 < args.len() {
            cur_wl = args[i + 1] == "file";
            i += 2;
        } else if args[i] == "-f" && i + 1 < args.len() {
            cur_fmt = Some(args[i + 1].clone());
            i += 2;
        } else if args[i] == "-i" && i + 1 < args.len() {
            assert!(cur_wl, "missing -protocol_whitelist file before -i");
            let fmt = cur_fmt.take().expect("missing explicit -f <demuxer> before -i");
            inputs.push((fmt, strip_file(&args[i + 1]).to_owned()));
            cur_wl = false;
            i += 2;
        } else {
            i += 1;
        }
    }
    let has_copy = args.windows(2).any(|w| w[0] == "-c" && w[1] == "copy")
        || (args.windows(2).any(|w| w[0] == "-c:v" && w[1] == "copy")
            && args.windows(2).any(|w| w[0] == "-c:a" && w[1] == "copy"));
    assert!(has_copy, "expected stream-copy flags");
    let has_sub = inputs.iter().any(|(d, _)| matches!(d.as_str(), "webvtt" | "srt" | "ass" | "ttml"));
    if cur_fmt.as_deref() == Some("mp4") && has_sub {
        assert!(args.windows(2).any(|w| w[0] == "-c:s" && w[1] == "mov_text"), "MP4 subtitles require -c:s mov_text");
    }
    let output_path = strip_file(args.last().expect("missing output path"));
    let mut out = fs::File::create(output_path).expect("create output");
    if inputs.len() == 1 {
        let data = fs::read(&inputs[0].1).expect("read single input");
        out.write_all(&data).expect("write single output");
    } else {
        out.write_all(b"VTXMUX2:").expect("write header");
        for (_fmt, inp) in &inputs {
            let data = fs::read(inp).expect("read multi input");
            let len_u32 = u32::try_from(data.len()).expect("len u32");
            out.write_all(&len_u32.to_be_bytes()).expect("write len");
            out.write_all(&data).expect("write track");
        }
    }
    out.flush().expect("flush");
}
"#;
        std::fs::write(&src_path, src).unwrap();
        let status = StdCommand::new("rustc")
            .args(["--edition=2021", "-C", "opt-level=0", "-o"])
            .arg(&exe_path)
            .arg(&src_path)
            .status()
            .expect("invoke rustc for fake ffmpeg");
        assert!(status.success(), "rustc failed compiling fake ffmpeg");
        std::fs::read(&exe_path).unwrap()
    })
}

struct TestToolchainHarness {
    _temp: tempfile::TempDir,
    orchestrator: MediaDownloadOrchestrator,
    toolchains: InstalledToolchains,
    save_dir: PathBuf,
}

struct HttpsToolStream(Option<bytes::Bytes>);

impl ByteStream for HttpsToolStream {
    fn poll_next_chunk(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<AppResult<Option<bytes::Bytes>>> {
        std::task::Poll::Ready(Ok(self.0.take()))
    }

    fn transport_metrics(&self) -> TransportMetrics {
        TransportMetrics::default()
    }

    fn set_stop_offset(&self, _stop_offset: u64) {}
}

struct HttpsToolFixtureSource {
    ffmpeg: Arc<Vec<u8>>,
    ytdlp: Arc<Vec<u8>>,
}

#[async_trait::async_trait]
impl ByteSource for HttpsToolFixtureSource {
    async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
        let data = if req.url.ends_with("/tools/ffmpeg.exe") {
            Arc::clone(&self.ffmpeg)
        } else if req.url.ends_with("/tools/yt-dlp.exe") {
            Arc::clone(&self.ytdlp)
        } else {
            return Err(VortexError::coded(
                ErrorCode::ResNotFound,
                req.trace_id,
                "unknown fixture tool",
            ));
        };
        let info = ResourceInfo {
            final_url: req.url.clone(),
            total_size: Some(u64::try_from(data.len()).unwrap()),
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
            initial_stream: Box::new(HttpsToolStream(Some(bytes::Bytes::copy_from_slice(&data)))),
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

async fn setup_orchestrator_with_signed_ffmpeg(
    byte_source: Arc<dyn ByteSource>,
) -> TestToolchainHarness {
    let temp = tempfile::tempdir().unwrap();
    let build_dir = temp.path().join("build");
    let toolchains_root = temp.path().join("toolchains");
    let save_dir = temp.path().join("downloads");
    std::fs::create_dir_all(&build_dir).unwrap();
    std::fs::create_dir_all(&save_dir).unwrap();

    let fake_ffmpeg_bytes = Arc::new(cached_contract_ffmpeg_bytes().to_vec());
    let fake_ytdlp_bytes = Arc::new(b"FAKE-YTDLP-PLACEHOLDER".to_vec());
    let tool_source: Arc<dyn ByteSource> = Arc::new(HttpsToolFixtureSource {
        ffmpeg: Arc::clone(&fake_ffmpeg_bytes),
        ytdlp: Arc::clone(&fake_ytdlp_bytes),
    });

    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let keypair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let pub_key: [u8; 32] = keypair.public_key().as_ref().try_into().unwrap();
    let manifest_bytes = build_signed_manifest(&fake_ffmpeg_bytes, &fake_ytdlp_bytes);
    let sig_hex = hex::encode(keypair.sign(&manifest_bytes).as_ref());

    let mut tc_cfg = MediaToolchainConfig::new(toolchains_root, pub_key, 1);
    tc_cfg.allow_private_redirect = true;
    let tc_mgr = Arc::new(MediaToolchainManager::new(tc_cfg, tool_source, None));
    let toolchains = tc_mgr
        .ensure_installed(
            &manifest_bytes,
            &sig_hex,
            &CancellationToken::new(),
            TraceId::new(),
        )
        .await
        .unwrap();

    let sink_factory: Arc<dyn FileSinkFactory> = Arc::new(SparseFileSinkFactory::new(
        Arc::new(VolumeSpaceManager::new()),
        Arc::new(AlignedSlabPool::new(64 * 1024, 16)),
    ));
    let orchestrator = MediaDownloadOrchestrator::new(
        tc_mgr,
        byte_source,
        sink_factory,
        MediaOrchestratorConfig::default(),
    );

    TestToolchainHarness {
        _temp: temp,
        orchestrator,
        toolchains,
        save_dir,
    }
}

fn build_signed_manifest(ffmpeg: &[u8], ytdlp: &[u8]) -> Vec<u8> {
    let suffix = std::env::consts::EXE_SUFFIX;
    let mut artifacts = BTreeMap::new();
    artifacts.insert(
        current_target_triple().to_owned(),
        TargetToolchains {
            yt_dlp: ArtifactSpec {
                version: "2026.12.06".to_owned(),
                filename: format!("yt-dlp{suffix}"),
                url: "https://toolchains.test/tools/yt-dlp.exe".to_owned(),
                sha256: sha256_hex(ytdlp),
                size_bytes: u64::try_from(ytdlp.len()).unwrap(),
                license: "Unlicense".to_owned(),
            },
            ffmpeg_min: ArtifactSpec {
                version: "7.1.0".to_owned(),
                filename: format!("ffmpeg{suffix}"),
                url: "https://toolchains.test/tools/ffmpeg.exe".to_owned(),
                sha256: sha256_hex(ffmpeg),
                size_bytes: u64::try_from(ffmpeg.len()).unwrap(),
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
    serde_json::to_vec(&manifest).unwrap()
}

fn local_http_source(allow_private_network: bool) -> Arc<dyn ByteSource> {
    let cfg = HttpClientConfig {
        allow_private_network,
        ..HttpClientConfig::default()
    };
    Arc::new(HttpByteSource::new(Arc::new(SystemClock::new()), cfg).unwrap())
}

fn serve_byte_range_response(data: &[u8], headers: &HeaderMap) -> axum::response::Response {
    let strong_etag = format!("\"{}\"", sha256_hex(data));
    if let Some(range_val) = headers
        .get(header::RANGE)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("bytes="))
        && let Some((s, e)) = range_val.split_once('-')
        && let Ok(start) = s.parse::<usize>()
        && !data.is_empty()
        && start < data.len()
    {
        let parsed_end = if e.is_empty() {
            Some(data.len() - 1)
        } else {
            e.parse::<usize>().ok().map(|v| v.min(data.len() - 1))
        };
        if let Some(end) = parsed_end
            && start <= end
        {
            let slice = data[start..=end].to_vec();
            let cr = format!("bytes {start}-{end}/{}", data.len());
            return (
                StatusCode::PARTIAL_CONTENT,
                [(header::CONTENT_RANGE, cr), (header::ETAG, strong_etag)],
                slice,
            )
                .into_response();
        }
    }
    (StatusCode::OK, [(header::ETAG, strong_etag)], data.to_vec()).into_response()
}

#[derive(Clone)]
struct HlsServerState {
    master_m3u8: String,
    media_1080_m3u8: String,
    byterange_m3u8: String,
    key_bytes: Vec<u8>,
    bad_key_bytes: Vec<u8>,
    init_mp4: Vec<u8>,
    enc_segments: Vec<Vec<u8>>,
    ranged_pack: Vec<u8>,
    key_fetches: Arc<AtomicUsize>,
    segment_fetches: Arc<AtomicUsize>,
}

struct HlsFixture {
    addr: SocketAddr,
    key: [u8; 16],
    expected_plain: Vec<u8>,
    expected_byterange_plain: Vec<u8>,
    key_fetches: Arc<AtomicUsize>,
    segment_fetches: Arc<AtomicUsize>,
}

async fn spawn_hls_fixture() -> HlsFixture {
    let key: [u8; 16] = *b"VORTEX_AES128_KY";
    let media_seq: u64 = 100;
    let init_mp4 = b"FTYP_MOOV_INIT_HEADER_BYTES_0123456789".to_vec();
    let plain_segments: Vec<Vec<u8>> = (0..4)
        .map(|i| {
            let mut v = format!("MOOF_MDAT_SEG_{i}_").into_bytes();
            v.extend(std::iter::repeat_n(
                u8::try_from(0x30 + i).unwrap(),
                1024 + i * 37,
            ));
            v
        })
        .collect();
    let enc_segments: Vec<Vec<u8>> = plain_segments
        .iter()
        .enumerate()
        .map(|(i, plain)| {
            let iv = resolve_hls_iv(None, media_seq + u64::try_from(i).unwrap());
            encrypt_aes128_cbc(plain, &key, &iv)
        })
        .collect();

    let mut expected_plain = init_mp4.clone();
    for seg in &plain_segments {
        expected_plain.extend_from_slice(seg);
    }

    // Also build a BYTERANGE + explicit IV single-file encrypted fixture.
    let explicit_iv = [0x11_u8; 16];
    let chunk0_plain = b"BYTERANGE_CHUNK_ZERO_ALPHA";
    let chunk1_plain = b"BYTERANGE_CHUNK_ONE_BETA_GAMMA";
    let cipher0 = encrypt_aes128_cbc(chunk0_plain, &key, &explicit_iv);
    let cipher1 = encrypt_aes128_cbc(chunk1_plain, &key, &explicit_iv);
    let mut ranged_pack = cipher0.clone();
    ranged_pack.extend_from_slice(&cipher1);
    let mut expected_byterange_plain = chunk0_plain.to_vec();
    expected_byterange_plain.extend_from_slice(chunk1_plain);

    let byterange_m3u8 = format!(
        "#EXTM3U\n#EXT-X-VERSION:4\n#EXT-X-KEY:METHOD=AES-128,URI=\"keys/aes128.key\",IV=0x11111111111111111111111111111111\n#EXTINF:2.0,\n#EXT-X-BYTERANGE:{}@0\npack.ts\n#EXTINF:2.0,\n#EXT-X-BYTERANGE:{}\npack.ts\n#EXT-X-ENDLIST\n",
        cipher0.len(),
        cipher1.len()
    );

    let master_m3u8 = "\
#EXTM3U
#EXT-X-VERSION:7
#EXT-X-STREAM-INF:BANDWIDTH=1200000,RESOLUTION=854x480,FRAME-RATE=30.000,CODECS=\"avc1.4d401f,mp4a.40.2\"
variants/480p.m3u8
#EXT-X-STREAM-INF:BANDWIDTH=5400000,RESOLUTION=1920x1080,FRAME-RATE=60.000,CODECS=\"avc1.64002a,mp4a.40.2\"
variants/1080p.m3u8
"
    .to_owned();

    let media_1080_m3u8 = format!(
        "#EXTM3U\n#EXT-X-VERSION:7\n#EXT-X-TARGETDURATION:4\n#EXT-X-MEDIA-SEQUENCE:{media_seq}\n#EXT-X-MAP:URI=\"../init.mp4\"\n#EXT-X-KEY:METHOD=AES-128,URI=\"../keys/aes128.key\"\n#EXTINF:4.000,\n../seg/0.m4s\n#EXTINF:4.000,\n../seg/1.m4s\n#EXTINF:4.000,\n../seg/2.m4s\n#EXTINF:4.000,\n../seg/3.m4s\n#EXT-X-ENDLIST\n"
    );

    let key_fetches = Arc::new(AtomicUsize::new(0));
    let segment_fetches = Arc::new(AtomicUsize::new(0));
    let state = HlsServerState {
        master_m3u8,
        media_1080_m3u8,
        byterange_m3u8,
        key_bytes: key.to_vec(),
        bad_key_bytes: b"SHORT_KEY".to_vec(),
        init_mp4,
        enc_segments,
        ranged_pack,
        key_fetches: Arc::clone(&key_fetches),
        segment_fetches: Arc::clone(&segment_fetches),
    };

    let app = build_hls_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    HlsFixture {
        addr,
        key,
        expected_plain,
        expected_byterange_plain,
        key_fetches,
        segment_fetches,
    }
}

fn build_hls_router(state: HlsServerState) -> Router {
    Router::new()
        .route(
            "/hls/master.m3u8",
            get(|State(st): State<HlsServerState>| async move {
                (
                    [(header::CONTENT_TYPE, "application/vnd.apple.mpegurl")],
                    st.master_m3u8,
                )
            }),
        )
        .route(
            "/hls/variants/1080p.m3u8",
            get(|State(st): State<HlsServerState>| async move {
                (
                    [(header::CONTENT_TYPE, "application/vnd.apple.mpegurl")],
                    st.media_1080_m3u8,
                )
            }),
        )
        .route(
            "/hls/byterange.m3u8",
            get(|State(st): State<HlsServerState>| async move {
                (
                    [(header::CONTENT_TYPE, "application/vnd.apple.mpegurl")],
                    st.byterange_m3u8,
                )
            }),
        )
        .route(
            "/hls/pack.ts",
            get(
                |State(st): State<HlsServerState>, headers: HeaderMap| async move {
                    serve_byte_range_response(&st.ranged_pack, &headers)
                },
            ),
        )
        .route(
            "/hls/init.mp4",
            get(|State(st): State<HlsServerState>| async move { st.init_mp4 }),
        )
        .route(
            "/hls/keys/aes128.key",
            get(|State(st): State<HlsServerState>| async move {
                st.key_fetches.fetch_add(1, Ordering::SeqCst);
                st.key_bytes
            }),
        )
        .route(
            "/hls/keys/bad.key",
            get(|State(st): State<HlsServerState>| async move { st.bad_key_bytes }),
        )
        .route(
            "/hls/seg/{idx}",
            get(
                |State(st): State<HlsServerState>, AxumPath(name): AxumPath<String>| async move {
                    let Ok(idx) = name.trim_end_matches(".m4s").parse::<usize>() else {
                        return StatusCode::BAD_REQUEST.into_response();
                    };
                    let Some(seg) = st.enc_segments.get(idx) else {
                        return StatusCode::NOT_FOUND.into_response();
                    };
                    st.segment_fetches.fetch_add(1, Ordering::SeqCst);
                    seg.clone().into_response()
                },
            ),
        )
        .route(
            "/hls/bad_key.m3u8",
            get(|| async move {
                "#EXTM3U\n#EXT-X-KEY:METHOD=AES-128,URI=\"keys/bad.key\"\n#EXTINF:2.0,\nseg/0.m4s\n#EXT-X-ENDLIST\n"
            }),
        )
        .with_state(state)
}

#[tokio::test]
async fn hls_master_aes128_e2e_parallel_decrypt_and_atomic_mux() {
    let fx = spawn_hls_fixture().await;
    let harness = setup_orchestrator_with_signed_ffmpeg(local_http_source(true)).await;
    let cancel = CancellationToken::new();
    let auth = MediaAuthContext {
        allow_private_redirect: true,
        ..MediaAuthContext::default()
    };

    let inspected = harness
        .orchestrator
        .inspect_stream_manifest(
            &format!("http://{}/hls/master.m3u8", fx.addr),
            &auth,
            &cancel,
            TraceId::new(),
        )
        .await
        .unwrap();
    assert_eq!(inspected.format, StreamManifestFormat::Hls);
    assert_eq!(inspected.profiles.len(), 2);
    assert_eq!(inspected.profiles[0].height, Some(1080));
    assert_eq!(inspected.profiles[0].label, "1080p60");
    assert_eq!(inspected.profiles[1].height, Some(480));

    let mut req = StreamDownloadRequest::new(
        "encrypted_hls_movie",
        inspected.profiles[0].clone(),
        harness.save_dir.clone(),
    );
    req.auth = auth.clone();
    req.max_segment_concurrency = 4;

    let result = harness
        .orchestrator
        .download_stream_profile(&harness.toolchains, req, &cancel, TraceId::new())
        .await
        .unwrap();
    assert!(result.muxed_with_ffmpeg);
    assert_eq!(fx.key_fetches.load(Ordering::SeqCst), 1);
    assert_eq!(fx.segment_fetches.load(Ordering::SeqCst), 4);

    let actual_bytes = std::fs::read(&result.final_path).unwrap();
    assert_eq!(actual_bytes, fx.expected_plain);
    assert_eq!(sha256_hex(&actual_bytes), sha256_hex(&fx.expected_plain));

    let dir_entries: Vec<String> = std::fs::read_dir(&harness.save_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(dir_entries, vec!["encrypted_hls_movie.mp4".to_owned()]);

    // Also verify #EXT-X-BYTERANGE + explicit IV E2E download & decrypt!
    let br_inspected = harness
        .orchestrator
        .inspect_stream_manifest(
            &format!("http://{}/hls/byterange.m3u8", fx.addr),
            &auth,
            &cancel,
            TraceId::new(),
        )
        .await
        .unwrap();
    let mut byterange_job = StreamDownloadRequest::new(
        "byterange_hls",
        br_inspected.profiles[0].clone(),
        harness.save_dir.clone(),
    );
    byterange_job.auth = auth.clone();
    let byterange_out = harness
        .orchestrator
        .download_stream_profile(&harness.toolchains, byterange_job, &cancel, TraceId::new())
        .await
        .unwrap();
    assert_eq!(
        std::fs::read(&byterange_out.final_path).unwrap(),
        fx.expected_byterange_plain
    );

    // Reject key response != 16 bytes with VTX-NET-005 and wrong key decrypt with VTX-INTG-001.
    let bad_manifest = harness
        .orchestrator
        .inspect_stream_manifest(
            &format!("http://{}/hls/bad_key.m3u8", fx.addr),
            &auth,
            &cancel,
            TraceId::new(),
        )
        .await
        .unwrap();
    let mut bad_req = StreamDownloadRequest::new(
        "bad_key_out",
        bad_manifest.profiles[0].clone(),
        harness.save_dir.clone(),
    );
    bad_req.auth = auth;
    let err = harness
        .orchestrator
        .download_stream_profile(&harness.toolchains, bad_req, &cancel, TraceId::new())
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::NetMalformedResponse);

    let ct = encrypt_aes128_cbc(b"hello vortex aes-128", &fx.key, &[0xAB_u8; 16]);
    assert_eq!(
        decrypt_aes128_cbc(&ct, &[0x00_u8; 16], &[0xAB_u8; 16], TraceId::new())
            .unwrap_err()
            .code(),
        ErrorCode::IntgHashMismatch
    );
}

#[derive(Clone)]
struct DashServerState {
    mpd_xml: String,
    list_mpd_xml: String,
    files: BTreeMap<String, Vec<u8>>,
}

struct DashFixture {
    addr: SocketAddr,
    expected_muxed: Vec<u8>,
    expected_list_plain: Vec<u8>,
}

async fn spawn_dash_fixture() -> DashFixture {
    let v_init = b"DASH_V1080_INIT_HEADER".to_vec();
    let v_segs: Vec<Vec<u8>> = (1..=4)
        .map(|n| format!("DASH_V1080_SEG_{n:03}_PAYLOAD_DATA").into_bytes())
        .collect();
    let a_init = b"DASH_A128_INIT_HEADER".to_vec();
    let a_times = [0_u64, 2000, 4000, 6000];
    let a_segs: Vec<Vec<u8>> = a_times
        .iter()
        .map(|t| format!("DASH_AUDIO_TIME_{t}_BW_128000").into_bytes())
        .collect();

    let mut files = BTreeMap::new();
    files.insert("v_v1080_init.mp4".to_owned(), v_init.clone());
    for (idx, seg) in v_segs.iter().enumerate() {
        files.insert(format!("v_v1080_{:03}.m4s", idx + 1), seg.clone());
    }
    files.insert("a_a128_init.m4a".to_owned(), a_init.clone());
    for (t, seg) in a_times.iter().zip(&a_segs) {
        files.insert(format!("a_a128_t{t}_128000.m4s"), seg.clone());
    }
    let ranged_blob: Vec<u8> = (0_u8..128).collect();
    files.insert("combined_list.mp4".to_owned(), ranged_blob.clone());

    let mpd_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<MPD xmlns="urn:mpeg:dash:schema:mpd:2011" type="static" mediaPresentationDuration="PT8S">
  <BaseURL>media/</BaseURL>
  <Period id="p0">
    <AdaptationSet id="0" contentType="video" mimeType="video/mp4">
      <SegmentTemplate timescale="1000" duration="2000" startNumber="1"
                       initialization="v_$RepresentationID$_init.mp4"
                       media="v_$RepresentationID$_$Number%03d$.m4s"/>
      <Representation id="v720" bandwidth="1800000" width="1280" height="720" frameRate="30/1" codecs="avc1.4d401f"/>
      <Representation id="v1080" bandwidth="4500000" width="1920" height="1080" frameRate="60000/1000" codecs="avc1.64002a"/>
    </AdaptationSet>
    <AdaptationSet id="1" contentType="audio" mimeType="audio/mp4" lang="en">
      <SegmentTemplate timescale="1000" initialization="a_$RepresentationID$_init.m4a"
                       media="a_$RepresentationID$_t$Time$_$Bandwidth$.m4s">
        <SegmentTimeline>
          <S t="0" d="2000" r="2"/>
          <S d="2000"/>
        </SegmentTimeline>
      </SegmentTemplate>
      <Representation id="a128" bandwidth="128000" codecs="mp4a.40.2"/>
    </AdaptationSet>
  </Period>
</MPD>"#
        .to_owned();

    let list_mpd_xml = r#"<MPD type="static"><BaseURL>media/</BaseURL><Period>
      <AdaptationSet contentType="video" mimeType="video/mp4">
        <Representation id="list1" bandwidth="500000">
          <SegmentList>
            <Initialization sourceURL="combined_list.mp4" range="0-31"/>
            <SegmentURL media="combined_list.mp4" mediaRange="32-63"/>
            <SegmentURL media="combined_list.mp4" mediaRange="64-127"/>
          </SegmentList>
        </Representation>
      </AdaptationSet></Period></MPD>"#
        .to_owned();

    let state = DashServerState {
        mpd_xml,
        list_mpd_xml,
        files,
    };
    let app = build_dash_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let mut expected_video = v_init;
    for s in &v_segs {
        expected_video.extend_from_slice(s);
    }
    let mut expected_audio = a_init;
    for s in &a_segs {
        expected_audio.extend_from_slice(s);
    }
    let mut expected_muxed = b"VTXMUX2:".to_vec();
    expected_muxed.extend_from_slice(&u32::try_from(expected_video.len()).unwrap().to_be_bytes());
    expected_muxed.extend_from_slice(&expected_video);
    expected_muxed.extend_from_slice(&u32::try_from(expected_audio.len()).unwrap().to_be_bytes());
    expected_muxed.extend_from_slice(&expected_audio);

    DashFixture {
        addr,
        expected_muxed,
        expected_list_plain: ranged_blob,
    }
}

fn build_dash_router(state: DashServerState) -> Router {
    Router::new()
        .route(
            "/dash/video.mpd",
            get(|State(st): State<DashServerState>| async move {
                ([(header::CONTENT_TYPE, "application/dash+xml")], st.mpd_xml)
            }),
        )
        .route(
            "/dash/list.mpd",
            get(|State(st): State<DashServerState>| async move {
                (
                    [(header::CONTENT_TYPE, "application/dash+xml")],
                    st.list_mpd_xml,
                )
            }),
        )
        .route(
            "/dash/media/{file}",
            get(
                |State(st): State<DashServerState>,
                 AxumPath(file): AxumPath<String>,
                 headers: HeaderMap| async move {
                    let Some(data) = st.files.get(&file) else {
                        return StatusCode::NOT_FOUND.into_response();
                    };
                    serve_byte_range_response(data, &headers)
                },
            ),
        )
        .with_state(state)
}

#[tokio::test]
async fn dash_static_segment_template_and_timeline_video_audio_e2e() {
    let fx = spawn_dash_fixture().await;
    let harness = setup_orchestrator_with_signed_ffmpeg(local_http_source(true)).await;
    let cancel = CancellationToken::new();
    let auth = MediaAuthContext {
        allow_private_redirect: true,
        ..MediaAuthContext::default()
    };

    let inspected = harness
        .orchestrator
        .inspect_stream_manifest(
            &format!("http://{}/dash/video.mpd", fx.addr),
            &auth,
            &cancel,
            TraceId::new(),
        )
        .await
        .unwrap();
    assert_eq!(inspected.format, StreamManifestFormat::Dash);
    assert_eq!(inspected.profiles.len(), 3);
    assert_eq!(inspected.profiles[0].id, "dash-v1080+a128");
    assert_eq!(inspected.profiles[0].label, "1080p60");
    assert_eq!(inspected.profiles[1].id, "dash-v720+a128");
    assert_eq!(inspected.profiles[2].id, "dash-audio-a128");

    let mut req = StreamDownloadRequest::new(
        "dash_multitrack",
        inspected.profiles[0].clone(),
        harness.save_dir.clone(),
    );
    req.auth = auth.clone();
    req.max_segment_concurrency = 4;

    let res = harness
        .orchestrator
        .download_stream_profile(&harness.toolchains, req, &cancel, TraceId::new())
        .await
        .unwrap();
    assert!(res.muxed_with_ffmpeg);
    let actual = std::fs::read(&res.final_path).unwrap();
    assert_eq!(actual, fx.expected_muxed);
    assert_eq!(sha256_hex(&actual), sha256_hex(&fx.expected_muxed));

    // Also prove SegmentList with ranged Initialization + SegmentURL E2E assembly!
    let list_inspected = harness
        .orchestrator
        .inspect_stream_manifest(
            &format!("http://{}/dash/list.mpd", fx.addr),
            &auth,
            &cancel,
            TraceId::new(),
        )
        .await
        .unwrap();
    let mut seglist_job = StreamDownloadRequest::new(
        "dash_seglist",
        list_inspected.profiles[0].clone(),
        harness.save_dir.clone(),
    );
    seglist_job.auth = auth;
    let seglist_out = harness
        .orchestrator
        .download_stream_profile(&harness.toolchains, seglist_job, &cancel, TraceId::new())
        .await
        .unwrap();
    assert_eq!(
        std::fs::read(&seglist_out.final_path).unwrap(),
        fx.expected_list_plain
    );
}

#[tokio::test]
async fn hls_and_dash_drm_rejection_blocks_before_segment_fetch() {
    let seg_hits = Arc::new(AtomicUsize::new(0));
    let seg_hits_srv = Arc::clone(&seg_hits);
    let app = Router::new()
        .route(
            "/drm/hls_sample_aes.m3u8",
            get(|| async move {
                "#EXTM3U\n#EXT-X-KEY:METHOD=SAMPLE-AES,URI=\"https://license.example/key\"\n#EXTINF:4.0,\nseg0.ts\n#EXT-X-ENDLIST\n"
            }),
        )
        .route(
            "/drm/hls_widevine_master.m3u8",
            get(|| async move {
                "#EXTM3U\n#EXT-X-SESSION-KEY:METHOD=SAMPLE-AES-CTR,KEYFORMAT=\"urn:uuid:edef8ba9-79d6-4ace-a3c8-27dcd51d21ed\",URI=\"data:text/plain;base64,AAA\"\n#EXT-X-STREAM-INF:BANDWIDTH=2000000\nvideo.m3u8\n"
            }),
        )
        .route(
            "/drm/dash_widevine.mpd",
            get(|| async move {
                r#"<MPD type="static" mediaPresentationDuration="PT4S"><Period>
                <AdaptationSet contentType="video" mimeType="video/mp4">
                  <ContentProtection schemeIdUri="urn:uuid:edef8ba9-79d6-4ace-a3c8-27dcd51d21ed"/>
                  <SegmentTemplate timescale="1000" duration="2000" media="seg$Number$.m4s"/>
                  <Representation id="v1" bandwidth="2000000"/>
                </AdaptationSet></Period></MPD>"#
            }),
        )
        .route(
            "/drm/{*rest}",
            get(move || {
                let hits = Arc::clone(&seg_hits_srv);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    b"SHOULD_NEVER_BE_FETCHED".to_vec()
                }
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let harness = setup_orchestrator_with_signed_ffmpeg(local_http_source(true)).await;
    let cancel = CancellationToken::new();
    let auth = MediaAuthContext {
        allow_private_redirect: true,
        ..MediaAuthContext::default()
    };

    for path in [
        "/drm/hls_sample_aes.m3u8",
        "/drm/hls_widevine_master.m3u8",
        "/drm/dash_widevine.mpd",
    ] {
        let err = harness
            .orchestrator
            .inspect_stream_manifest(
                &format!("http://{addr}{path}"),
                &auth,
                &cancel,
                TraceId::new(),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::SecDrmUnsupported);
    }
    assert_eq!(seg_hits.load(Ordering::SeqCst), 0);
    assert_offline_drm_matrix();
}

fn assert_offline_drm_matrix() {
    let fairplay = b"#EXTM3U\n#EXT-X-KEY:METHOD=AES-128,KEYFORMAT=\"com.apple.streamingkeydelivery\",URI=\"skd://asset1\"\n#EXTINF:2,\na.ts\n#EXT-X-ENDLIST\n";
    assert_eq!(
        parse_hls_playlist(fairplay, "https://cdn.example/fp.m3u8", TraceId::new())
            .unwrap_err()
            .code(),
        ErrorCode::SecDrmUnsupported
    );

    let dash_cenc = br#"<MPD type="static" mediaPresentationDuration="PT4S"><Period>
      <AdaptationSet contentType="video" mimeType="video/mp4">
        <ContentProtection schemeIdUri="urn:mpeg:dash:mp4protection:2011" value="cenc" cenc:default_KID="00112233-4455-6677-8899-aabbccddeeff"/>
        <SegmentTemplate timescale="1000" duration="2000" media="v$Number$.m4s"/>
        <Representation id="v1" bandwidth="1000000"/>
      </AdaptationSet></Period></MPD>"#;
    assert_eq!(
        parse_dash_mpd(dash_cenc, "https://cdn.example/cenc.mpd", TraceId::new())
            .unwrap_err()
            .code(),
        ErrorCode::SecDrmUnsupported
    );

    let dash_mixed = br#"<MPD type="static" mediaPresentationDuration="PT4S"><Period>
      <AdaptationSet id="drm_v" contentType="video" mimeType="video/mp4">
        <ContentProtection schemeIdUri="urn:uuid:9a04f079-9840-4286-ab92-e65be0885f95"/>
        <SegmentTemplate timescale="1000" duration="2000" media="drm_$Number$.m4s"/>
        <Representation id="v_drm" bandwidth="3000000"/>
      </AdaptationSet>
      <AdaptationSet id="clear_v" contentType="video" mimeType="video/mp4">
        <SegmentTemplate timescale="1000" duration="2000" media="clear_$Number$.m4s"/>
        <Representation id="v_clear" bandwidth="1500000"/>
      </AdaptationSet></Period></MPD>"#;
    let parsed_mixed =
        parse_dash_mpd(dash_mixed, "https://cdn.example/mixed.mpd", TraceId::new()).unwrap();
    assert_eq!(parsed_mixed.periods[0].adaptation_sets.len(), 1);
    assert_eq!(
        parsed_mixed.periods[0].adaptation_sets[0].representations[0].id,
        "v_clear"
    );
}

#[tokio::test]
async fn hls_and_dash_security_and_bounds_guards() {
    assert_non_http_and_size_bounds();
    assert_segment_caps_and_live_rejection();

    // Verify TH-26 SSRF defense rejects loopback manifest fetch when private networks are disabled.
    let strict_source = local_http_source(false);
    let temp = tempfile::tempdir().unwrap();
    let tc_mgr = Arc::new(MediaToolchainManager::new(
        MediaToolchainConfig::new(temp.path().join("tc"), [0_u8; 32], 1),
        Arc::clone(&strict_source),
        None,
    ));
    let sink_factory: Arc<dyn FileSinkFactory> = Arc::new(SparseFileSinkFactory::new(
        Arc::new(VolumeSpaceManager::new()),
        Arc::new(AlignedSlabPool::new(64 * 1024, 4)),
    ));
    let orch = MediaDownloadOrchestrator::new(
        tc_mgr,
        strict_source,
        sink_factory,
        MediaOrchestratorConfig::default(),
    );
    let ssrf_err = orch
        .inspect_stream_manifest(
            "http://127.0.0.1:9/secret.m3u8",
            &MediaAuthContext::default(),
            &CancellationToken::new(),
            TraceId::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(ssrf_err.code(), ErrorCode::SecPolicyViolation);
}

fn assert_non_http_and_size_bounds() {
    let hls_file_seg = b"#EXTM3U\n#EXTINF:2.0,\nfile:///etc/passwd\n#EXT-X-ENDLIST\n";
    assert_eq!(
        parse_hls_playlist(hls_file_seg, "https://cdn.example/a.m3u8", TraceId::new())
            .unwrap_err()
            .code(),
        ErrorCode::SecPolicyViolation
    );

    let hls_file_key =
        b"#EXTM3U\n#EXT-X-KEY:METHOD=AES-128,URI=\"file:///C:/Windows/win.ini\"\n#EXTINF:2.0,\ns0.ts\n#EXT-X-ENDLIST\n";
    assert_eq!(
        parse_hls_playlist(hls_file_key, "https://cdn.example/a.m3u8", TraceId::new())
            .unwrap_err()
            .code(),
        ErrorCode::SecPolicyViolation
    );

    let dash_file_url =
        br#"<MPD type="static"><Period><AdaptationSet contentType="video" mimeType="video/mp4">
      <Representation id="v1" bandwidth="500000">
        <SegmentList><SegmentURL media="file:///etc/shadow"/></SegmentList>
      </Representation></AdaptationSet></Period></MPD>"#;
    assert_eq!(
        parse_dash_mpd(dash_file_url, "https://cdn.example/a.mpd", TraceId::new())
            .unwrap_err()
            .code(),
        ErrorCode::SecPolicyViolation
    );

    let oversized = vec![b' '; MAX_STREAM_MANIFEST_BYTES + 1];
    assert_eq!(
        parse_hls_playlist(&oversized, "https://cdn.example/big.m3u8", TraceId::new())
            .unwrap_err()
            .code(),
        ErrorCode::SecPolicyViolation
    );
    assert_eq!(
        parse_dash_mpd(&oversized, "https://cdn.example/big.mpd", TraceId::new())
            .unwrap_err()
            .code(),
        ErrorCode::SecPolicyViolation
    );
}

fn assert_segment_caps_and_live_rejection() {
    let mut huge_hls = String::from("#EXTM3U\n");
    for i in 0..=MAX_STREAM_SEGMENTS {
        let _ = writeln!(huge_hls, "#EXTINF:1,\ns{i}.ts");
    }
    huge_hls.push_str("#EXT-X-ENDLIST\n");
    assert_eq!(
        parse_hls_playlist(
            huge_hls.as_bytes(),
            "https://cdn.example/huge.m3u8",
            TraceId::new()
        )
        .unwrap_err()
        .code(),
        ErrorCode::SecPolicyViolation
    );

    let huge_dash_timeline =
        br#"<MPD type="static"><Period><AdaptationSet contentType="video" mimeType="video/mp4">
      <SegmentTemplate timescale="1000" media="s$Number$.m4s">
        <SegmentTimeline><S t="0" d="1000" r="25000"/></SegmentTimeline>
      </SegmentTemplate>
      <Representation id="v1" bandwidth="1000000"/>
    </AdaptationSet></Period></MPD>"#;
    assert_eq!(
        parse_dash_mpd(
            huge_dash_timeline,
            "https://cdn.example/huge.mpd",
            TraceId::new()
        )
        .unwrap_err()
        .code(),
        ErrorCode::SecPolicyViolation
    );

    let live_hls =
        b"#EXTM3U\n#EXT-X-TARGETDURATION:4\n#EXTINF:4.0,\nlive_1.ts\n#EXTINF:4.0,\nlive_2.ts\n";
    let live_hls_err =
        parse_hls_playlist(live_hls, "https://cdn.example/live.m3u8", TraceId::new()).unwrap_err();
    assert_eq!(live_hls_err.code(), ErrorCode::SecPolicyViolation);
    assert_eq!(
        live_hls_err.code().default_recoverability(),
        Recoverability::Permanent
    );

    let dynamic_dash = br#"<MPD type="dynamic" minimumUpdatePeriod="PT2S"><Period><AdaptationSet contentType="video">
      <Representation id="v1" bandwidth="1000000"><BaseURL>live.mp4</BaseURL></Representation>
    </AdaptationSet></Period></MPD>"#;
    let dyn_err =
        parse_dash_mpd(dynamic_dash, "https://cdn.example/live.mpd", TraceId::new()).unwrap_err();
    assert_eq!(dyn_err.code(), ErrorCode::SecPolicyViolation);
    assert_eq!(
        dyn_err.code().default_recoverability(),
        Recoverability::Permanent
    );
}

#[tokio::test]
async fn hls_split_audio_subtitles_and_cancellation_cleanup() {
    let master = "\
#EXTM3U
#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID=\"aud\",NAME=\"English\",LANGUAGE=\"en\",DEFAULT=YES,URI=\"audio.m3u8\"
#EXT-X-MEDIA:TYPE=SUBTITLES,GROUP-ID=\"sub\",NAME=\"Arabic\",LANGUAGE=\"ar\",URI=\"sub_ar.m3u8\"
#EXT-X-STREAM-INF:BANDWIDTH=3000000,RESOLUTION=1280x720,AUDIO=\"aud\",SUBTITLES=\"sub\"
video.m3u8
";
    let app = Router::new()
        .route("/s/master.m3u8", get(move || async move { master }))
        .route(
            "/s/video.m3u8",
            get(|| async { "#EXTM3U\n#EXTINF:2,\nv0.ts\n#EXT-X-ENDLIST\n" }),
        )
        .route(
            "/s/audio.m3u8",
            get(|| async { "#EXTM3U\n#EXTINF:2,\na0.aac\n#EXT-X-ENDLIST\n" }),
        )
        .route(
            "/s/sub_ar.m3u8",
            get(|| async { "#EXTM3U\n#EXTINF:2,\nar.vtt\n#EXT-X-ENDLIST\n" }),
        )
        .route("/s/v0.ts", get(|| async { b"HLS_VIDEO_PAYLOAD".to_vec() }))
        .route("/s/a0.aac", get(|| async { b"HLS_AUDIO_PAYLOAD".to_vec() }))
        .route(
            "/s/ar.vtt",
            get(|| async { b"WEBVTT\n\n00:00.000 --> 00:02.000\nSalam\n".to_vec() }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let harness = setup_orchestrator_with_signed_ffmpeg(local_http_source(true)).await;
    let auth = MediaAuthContext {
        allow_private_redirect: true,
        ..MediaAuthContext::default()
    };
    let inspected = harness
        .orchestrator
        .inspect_stream_manifest(
            &format!("http://{addr}/s/master.m3u8"),
            &auth,
            &CancellationToken::new(),
            TraceId::new(),
        )
        .await
        .unwrap();
    assert!(inspected.profiles[0].audio.is_some());
    assert_eq!(inspected.subtitles.len(), 1);
    assert_eq!(inspected.subtitles[0].language.as_deref(), Some("ar"));

    // 1. Pre-cancelled token aborts cleanly and leaves save_dir empty.
    let pre_cancel = CancellationToken::new();
    pre_cancel.cancel();
    let mut cancelled_req = StreamDownloadRequest::new(
        "cancelled_hls",
        inspected.profiles[0].clone(),
        harness.save_dir.clone(),
    );
    cancelled_req.auth = auth.clone();
    let cancel_err = harness
        .orchestrator
        .download_stream_profile(
            &harness.toolchains,
            cancelled_req,
            &pre_cancel,
            TraceId::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(cancel_err.code(), ErrorCode::NetConnectionLost);
    assert_eq!(std::fs::read_dir(&harness.save_dir).unwrap().count(), 0);

    // 2. Full split Video + Audio + Arabic Subtitle HLS mux succeeds and cleans all temp staging files.
    let mut req = StreamDownloadRequest::new(
        "split_hls_with_ar_sub",
        inspected.profiles[0].clone(),
        harness.save_dir.clone(),
    );
    req.auth = auth;
    req.selected_subtitles = inspected.subtitles;
    let res = harness
        .orchestrator
        .download_stream_profile(
            &harness.toolchains,
            req,
            &CancellationToken::new(),
            TraceId::new(),
        )
        .await
        .unwrap();
    assert!(res.muxed_with_ffmpeg);
    assert_eq!(res.embedded_subtitles, 1);
    let entries: Vec<String> = std::fs::read_dir(&harness.save_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(entries, vec!["split_hls_with_ar_sub.mp4".to_owned()]);
}
