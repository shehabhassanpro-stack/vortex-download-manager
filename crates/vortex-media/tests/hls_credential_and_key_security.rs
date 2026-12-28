//! `C3-043` (`BP01 §2.3`, `§4.3`): HLS/DASH origin-pinned credentials, `https -> http`
//! anti-downgrade guard, direct `Zeroizing<[u8; 16]>` key reads, and bounded LRU `AesKeyCache`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

use std::collections::BTreeMap;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use aes::Aes128;
use bytes::Bytes;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockModeEncrypt, KeyIvInit};
use tokio_util::sync::CancellationToken;
use vortex_application::{
    AppResult, ByteSource, ByteStream, FileSinkFactory, ProbeOutcome, ResourceInfo,
    ResourceRequest, TransportMetrics,
};
use vortex_domain::{ByteRange, ResumeValidators};
use vortex_error::{ErrorCode, TraceId, VortexError};
use vortex_io::{AlignedSlabPool, SparseFileSinkFactory, VolumeSpaceManager};
use vortex_media::{
    AesKeyCache, HlsPlaylist, MediaAuthContext, SegmentTrackJob, TrackSegmentPlan,
    download_segmented_track, parse_hls_playlist, resolve_hls_iv,
};
use vortex_observability::SecretString;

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

struct VecByteStream(Option<Bytes>);

impl ByteStream for VecByteStream {
    fn poll_next_chunk(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<AppResult<Option<Bytes>>> {
        Poll::Ready(Ok(self.0.take()))
    }

    fn transport_metrics(&self) -> TransportMetrics {
        TransportMetrics::default()
    }

    fn set_stop_offset(&self, _stop_offset: u64) {}
}

#[derive(Debug, Clone)]
struct RecordedRequest {
    url: String,
    has_cookies: bool,
    has_authorization: bool,
    has_referrer: bool,
    headers: BTreeMap<String, String>,
}

struct RecordingByteSource {
    responses: Mutex<BTreeMap<String, Vec<u8>>>,
    fail_once_urls: Mutex<BTreeMap<String, AtomicUsize>>,
    redirect_targets: Mutex<BTreeMap<String, String>>,
    recorded: Mutex<Vec<RecordedRequest>>,
}

impl RecordingByteSource {
    fn new() -> Self {
        Self {
            responses: Mutex::new(BTreeMap::new()),
            fail_once_urls: Mutex::new(BTreeMap::new()),
            redirect_targets: Mutex::new(BTreeMap::new()),
            recorded: Mutex::new(Vec::new()),
        }
    }

    fn insert(&self, url: impl Into<String>, body: Vec<u8>) {
        self.responses.lock().unwrap().insert(url.into(), body);
    }

    fn fail_first_n(&self, url: impl Into<String>, count: usize) {
        self.fail_once_urls
            .lock()
            .unwrap()
            .insert(url.into(), AtomicUsize::new(count));
    }

    fn set_redirect(&self, from: impl Into<String>, to: impl Into<String>) {
        self.redirect_targets
            .lock()
            .unwrap()
            .insert(from.into(), to.into());
    }

    fn requests(&self) -> Vec<RecordedRequest> {
        self.recorded.lock().unwrap().clone()
    }
}

#[async_trait::async_trait]
impl ByteSource for RecordingByteSource {
    async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
        let has_auth_hdr = req.authorization.is_some()
            || req
                .headers
                .keys()
                .any(|k| k.eq_ignore_ascii_case("authorization"));
        self.recorded.lock().unwrap().push(RecordedRequest {
            url: req.url.clone(),
            has_cookies: req.cookies.is_some(),
            has_authorization: has_auth_hdr,
            has_referrer: req.referrer.is_some(),
            headers: req.headers.clone(),
        });

        if let Some(rem) = self.fail_once_urls.lock().unwrap().get(&req.url)
            && rem.load(Ordering::SeqCst) > 0
        {
            rem.fetch_sub(1, Ordering::SeqCst);
            return Err(VortexError::coded(
                ErrorCode::NetConnectionLost,
                req.trace_id,
                "injected transient key error",
            ));
        }

        let final_url = self
            .redirect_targets
            .lock()
            .unwrap()
            .get(&req.url)
            .cloned()
            .unwrap_or_else(|| req.url.clone());

        let data = self
            .responses
            .lock()
            .unwrap()
            .get(&req.url)
            .cloned()
            .ok_or_else(|| {
                VortexError::coded(ErrorCode::ResNotFound, req.trace_id, "missing mock url")
            })?;

        let info = ResourceInfo {
            final_url,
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
            initial_stream: Box::new(VecByteStream(Some(Bytes::from(data)))),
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
            "unused in key security test",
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

#[tokio::test]
async fn hls_strips_credentials_on_cross_origin_segments_blocks_http_key_downgrade_and_bounds_key_cache()
 {
    let trace_id = TraceId::new();

    // (1) https -> http key downgrade is blocked with SecPolicyViolation (VTX-SEC-001).
    let downgrade_key_m3u8 = b"#EXTM3U\n#EXT-X-KEY:METHOD=AES-128,URI=\"http://origin-a.test/key.bin\"\n#EXTINF:4.0,\nseg0.ts\n#EXT-X-ENDLIST\n";
    let err = parse_hls_playlist(
        downgrade_key_m3u8,
        "https://origin-a.test/media.m3u8",
        trace_id,
    )
    .expect_err("https -> http key URI downgrade must be blocked");
    assert_eq!(err.code(), ErrorCode::SecPolicyViolation);

    // Also block https -> http downgrade on variant playlist, init map, and segment URI.
    let downgrade_variant =
        b"#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=1000000\nhttp://origin-a.test/v.m3u8\n";
    assert_eq!(
        parse_hls_playlist(
            downgrade_variant,
            "https://origin-a.test/master.m3u8",
            trace_id
        )
        .expect_err("https -> http variant downgrade must be blocked")
        .code(),
        ErrorCode::SecPolicyViolation
    );
    let downgrade_seg = b"#EXTM3U\n#EXTINF:4.0,\nhttp://origin-a.test/seg0.ts\n#EXT-X-ENDLIST\n";
    assert_eq!(
        parse_hls_playlist(downgrade_seg, "https://origin-a.test/media.m3u8", trace_id)
            .expect_err("https -> http segment downgrade must be blocked")
            .code(),
        ErrorCode::SecPolicyViolation
    );

    // (2) Cross-origin fetch to key-b.other.test & cdn-b.other.test sends ZERO Cookie/Authorization/Referer headers,
    // while same-origin origin-a.test receives them cleanly.
    let key = *b"0123456789ABCDEF";
    let iv0 = resolve_hls_iv(None, 0);
    let iv1 = resolve_hls_iv(None, 1);
    let plain0 = b"SAME_ORIGIN_SEG_0_PAYLOAD";
    let plain1 = b"CROSS_ORIGIN_SEG_1_PAYLOAD";
    let ct0 = encrypt_aes128(plain0, &key, &iv0);
    let ct1 = encrypt_aes128(plain1, &key, &iv1);

    let cross_origin_m3u8 = "\
#EXTM3U
#EXT-X-KEY:METHOD=AES-128,URI=\"https://key-b.other.test/key.bin\"
#EXTINF:4.0,
https://origin-a.test/seg0.ts
#EXTINF:4.0,
https://cdn-b.other.test/seg1.ts
#EXT-X-ENDLIST
";
    let HlsPlaylist::Media(media) = parse_hls_playlist(
        cross_origin_m3u8.as_bytes(),
        "https://origin-a.test/master.m3u8",
        trace_id,
    )
    .unwrap() else {
        panic!("expected media playlist");
    };
    let plan = TrackSegmentPlan::from_hls_media(&media, None);

    let source = Arc::new(RecordingByteSource::new());
    source.insert("https://key-b.other.test/key.bin", key.to_vec());
    source.insert("https://origin-a.test/seg0.ts", ct0);
    source.insert("https://cdn-b.other.test/seg1.ts", ct1);

    let mut auth_headers = BTreeMap::new();
    auth_headers.insert("Authorization".to_owned(), "Bearer TOK_A".to_owned());
    auth_headers.insert("X-Private-Token".to_owned(), "PRIV_A".to_owned());
    let auth = MediaAuthContext {
        user_agent: Some("VortexTest/1.0".to_owned()),
        referrer: Some("https://origin-a.test/watch".to_owned()),
        cookies: Some(SecretString::from("sid=SEC_A")),
        headers: auth_headers,
        ..MediaAuthContext::default()
    };

    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("track.ts");
    let sink_factory: Arc<dyn FileSinkFactory> = Arc::new(SparseFileSinkFactory::new(
        Arc::new(VolumeSpaceManager::new()),
        Arc::new(AlignedSlabPool::new(64 * 1024, 8)),
    ));
    let key_cache = Arc::new(AesKeyCache::new());
    let byte_source: Arc<dyn ByteSource> = source.clone();

    download_segmented_track(SegmentTrackJob {
        byte_source: Arc::clone(&byte_source),
        sink_factory,
        key_cache: Arc::clone(&key_cache),
        plan,
        dest_path: dest.clone(),
        auth: auth.clone(),
        concurrency: 2,
        cancel: CancellationToken::new(),
        trace_id,
    })
    .await
    .unwrap();

    let mut expected = plain0.to_vec();
    expected.extend_from_slice(plain1);
    assert_eq!(std::fs::read(&dest).unwrap(), expected);

    let recorded = source.requests();
    let key_req = recorded
        .iter()
        .find(|r| r.url == "https://key-b.other.test/key.bin")
        .expect("key fetch recorded");
    assert!(!key_req.has_cookies, "cross-origin key leaked Cookie!");
    assert!(
        !key_req.has_authorization,
        "cross-origin key leaked Authorization!"
    );
    assert!(!key_req.has_referrer, "cross-origin key leaked Referer!");
    assert!(
        !key_req.headers.contains_key("X-Private-Token"),
        "cross-origin key leaked custom header!"
    );

    let seg1_req = recorded
        .iter()
        .find(|r| r.url == "https://cdn-b.other.test/seg1.ts")
        .expect("cross-origin seg1 fetch recorded");
    assert!(!seg1_req.has_cookies, "cross-origin segment leaked Cookie!");
    assert!(
        !seg1_req.has_authorization,
        "cross-origin segment leaked Authorization!"
    );

    let seg0_req = recorded
        .iter()
        .find(|r| r.url == "https://origin-a.test/seg0.ts")
        .expect("same-origin seg0 fetch recorded");
    assert!(
        seg0_req.has_cookies,
        "same-origin segment must receive Cookie"
    );
    assert!(
        seg0_req.has_authorization,
        "same-origin segment must receive Authorization"
    );

    // (3) AesKeyCache evicts failed cells (retry succeeds!), maps >= 17-byte keys to VTX-NET-005,
    // and bounds live entries across 300 distinct URIs (verifying LRU eviction via refetch check).
    let flaky_url = "https://origin-a.test/flaky.key";
    source.insert(flaky_url, key.to_vec());
    source.fail_first_n(flaky_url, 1);
    let cache = AesKeyCache::new();
    let first_err = cache
        .get_or_fetch(
            flaky_url,
            &byte_source,
            &auth,
            &CancellationToken::new(),
            trace_id,
        )
        .await
        .expect_err("first attempt must fail");
    assert_eq!(first_err.code(), ErrorCode::NetConnectionLost);
    let recovered = cache
        .get_or_fetch(
            flaky_url,
            &byte_source,
            &auth,
            &CancellationToken::new(),
            trace_id,
        )
        .await
        .expect("failed OnceCell must have been evicted so second fetch succeeds");
    assert_eq!(&**recovered, &key);

    // >= 17-byte key body (including 64-byte oversized key) MUST map to VTX-NET-005, NOT VTX-SEC-001.
    let oversized_key_url = "https://origin-a.test/oversized.key";
    source.insert(oversized_key_url, vec![0xAA_u8; 64]);
    let oversized_err = cache
        .get_or_fetch(
            oversized_key_url,
            &byte_source,
            &auth,
            &CancellationToken::new(),
            trace_id,
        )
        .await
        .expect_err("64-byte key must fail");
    assert_eq!(
        oversized_err.code(),
        ErrorCode::NetMalformedResponse,
        "oversized key must return VTX-NET-005"
    );

    // Post-redirect https -> http downgrade on key response must fail closed with VTX-SEC-001.
    let downgrade_redirect_url = "https://origin-a.test/redirect_downgrade.key";
    source.insert(downgrade_redirect_url, key.to_vec());
    source.set_redirect(downgrade_redirect_url, "http://insecure.other.test/key.bin");
    let redir_err = cache
        .get_or_fetch(
            downgrade_redirect_url,
            &byte_source,
            &auth,
            &CancellationToken::new(),
            trace_id,
        )
        .await
        .expect_err("post-redirect https -> http downgrade must be blocked");
    assert_eq!(redir_err.code(), ErrorCode::SecPolicyViolation);

    // 300 distinct key URIs: entry 0 must have been evicted by bounded LRU (cap <= 256 -> re-fetched!).
    let lru_cache = AesKeyCache::new();
    for i in 0..300_usize {
        let u = format!("https://origin-a.test/k/{i}.key");
        let mut k = [0_u8; 16];
        k[0..8].copy_from_slice(&(i as u64).to_be_bytes());
        source.insert(u.clone(), k.to_vec());
        let fetched = lru_cache
            .get_or_fetch(&u, &byte_source, &auth, &CancellationToken::new(), trace_id)
            .await
            .unwrap();
        assert_eq!(&**fetched, &k);
    }
    assert!(
        lru_cache.len().await <= 64,
        "AesKeyCache must bound live entries to <= 64 (default LRU cap)"
    );
    let before_refetch = source
        .requests()
        .iter()
        .filter(|r| r.url == "https://origin-a.test/k/0.key")
        .count();
    assert_eq!(before_refetch, 1);
    let _ = lru_cache
        .get_or_fetch(
            "https://origin-a.test/k/0.key",
            &byte_source,
            &auth,
            &CancellationToken::new(),
            trace_id,
        )
        .await
        .unwrap();
    let after_refetch = source
        .requests()
        .iter()
        .filter(|r| r.url == "https://origin-a.test/k/0.key")
        .count();
    assert_eq!(
        after_refetch, 2,
        "entry 0 must have been evicted by bounded LRU after 300 inserts"
    );
}
