//! Adversarial `TH-28` track transfer credential isolation, `https -> http` anti-downgrade,
//! unknown-total `206`, short-probe `206`, over-delivery & root-error preservation suite
//! (`C3-050` / `BP01 §4.3`).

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
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use contract_shims::{VALID_MP4_MAGIC, install_signed_contract_toolchains};
use tempfile::TempDir;
use tokio::sync::Barrier;
use tokio_util::sync::CancellationToken;
use vortex_application::{
    AppResult, ByteSource, ByteStream, ProbeOutcome, ResourceInfo, ResourceRequest,
    TransportMetrics,
};
use vortex_domain::{ByteRange, ResumeValidators};
use vortex_error::{ErrorCode, TraceId, VortexError};
use vortex_io::SparseFileSinkFactory;
use vortex_media::{
    AudioTranscodeTarget, MediaAuthContext, MediaDownloadOrchestrator, MediaDownloadRequest,
    MediaOrchestratorConfig, QualityProfile, QualityProfileKind, StreamSource,
    YOUTUBE_RANGE_LEASE_CAP_BYTES,
};
use vortex_observability::SecretString;

struct VecChunkStream {
    chunks: Vec<Bytes>,
    pos: usize,
    active_counter: Option<Arc<AtomicUsize>>,
}

impl VecChunkStream {
    fn from_bytes(data: &Bytes, chunk_size: usize) -> Self {
        let mut chunks = Vec::new();
        let mut off = 0;
        while off < data.len() {
            let end = (off + chunk_size).min(data.len());
            chunks.push(data.slice(off..end));
            off = end;
        }
        Self {
            chunks,
            pos: 0,
            active_counter: None,
        }
    }

    fn with_counter(mut self, counter: Arc<AtomicUsize>, peak: &AtomicUsize) -> Self {
        let cur = counter.fetch_add(1, Ordering::SeqCst) + 1;
        let _ = peak.fetch_max(cur, Ordering::SeqCst);
        self.active_counter = Some(counter);
        self
    }
}

impl Drop for VecChunkStream {
    fn drop(&mut self) {
        if let Some(c) = &self.active_counter {
            c.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

impl ByteStream for VecChunkStream {
    fn poll_next_chunk(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<AppResult<Option<Bytes>>> {
        if self.pos >= self.chunks.len() {
            return Poll::Ready(Ok(None));
        }
        let chunk = self.chunks[self.pos].clone();
        self.pos += 1;
        Poll::Ready(Ok(Some(chunk)))
    }

    fn transport_metrics(&self) -> TransportMetrics {
        TransportMetrics::default()
    }

    fn set_stop_offset(&self, _stop_offset: u64) {}
}

struct RecordedRangeReq {
    url: String,
    cookie_present: u8,
    auth_present: u8,
    referrer_present: u8,
    top_site_present: u8,
    header_keys: Vec<String>,
}

struct RedirectAndUnknownTotalSource {
    redirect_payload: Bytes,
    unknown_total_payload: Bytes,
    recorded_range_reqs: Mutex<Vec<RecordedRangeReq>>,
    root_error_barrier: Option<Arc<Barrier>>,
}

#[async_trait]
impl ByteSource for RedirectAndUnknownTotalSource {
    async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
        if req.url == "https://origin-a.test/v.mp4" {
            let cap = usize::try_from(YOUTUBE_RANGE_LEASE_CAP_BYTES).unwrap();
            let first = self
                .redirect_payload
                .slice(..cap.min(self.redirect_payload.len()));
            let info = ResourceInfo {
                final_url: "https://cdn-b.test/v.mp4".to_owned(),
                total_size: Some(u64::try_from(self.redirect_payload.len()).unwrap()),
                supports_range: true,
                mime_type: Some("video/mp4".to_owned()),
                suggested_filename: None,
                raw_suggested_filename: None,
                validators: ResumeValidators::default(),
                server_checksum: None,
                transport_metrics: TransportMetrics::default(),
            };
            return Ok(ProbeOutcome::Transferable {
                info: Box::new(info),
                initial_stream: Box::new(VecChunkStream::from_bytes(&first, 512 * 1024)),
            });
        }

        if req.url == "https://origin-a.test/unknown_total.mp4" {
            let cap = usize::try_from(YOUTUBE_RANGE_LEASE_CAP_BYTES).unwrap();
            let first = self
                .unknown_total_payload
                .slice(..cap.min(self.unknown_total_payload.len()));
            let info = ResourceInfo {
                final_url: req.url.clone(),
                total_size: None, // Content-Range: bytes 0-9437183/*
                supports_range: true,
                mime_type: Some("video/mp4".to_owned()),
                suggested_filename: None,
                raw_suggested_filename: None,
                validators: ResumeValidators::default(),
                server_checksum: None,
                transport_metrics: TransportMetrics::default(),
            };
            return Ok(ProbeOutcome::Transferable {
                info: Box::new(info),
                initial_stream: Box::new(VecChunkStream::from_bytes(&first, 512 * 1024)),
            });
        }

        if req.url == "https://origin-a.test/slow_video.mp4" {
            if let Some(b) = &self.root_error_barrier {
                b.wait().await;
            }
            // Stay in-flight so sibling cancellation hits this video track immediately.
            tokio::time::sleep(Duration::from_secs(10)).await;
            return Err(VortexError::coded(
                ErrorCode::NetConnectionLost,
                req.trace_id,
                "video stalled",
            ));
        }

        if req.url == "https://origin-a.test/fail_audio.m4a" {
            if let Some(b) = &self.root_error_barrier {
                b.wait().await;
            }
            // Return 206 so range worker fails mid-transfer and triggers track cleanup race.
            let info = ResourceInfo {
                final_url: req.url.clone(),
                total_size: Some(YOUTUBE_RANGE_LEASE_CAP_BYTES + 4096),
                supports_range: true,
                mime_type: Some("audio/mp4".to_owned()),
                suggested_filename: None,
                raw_suggested_filename: None,
                validators: ResumeValidators::default(),
                server_checksum: None,
                transport_metrics: TransportMetrics::default(),
            };
            let first = Bytes::from(vec![
                0x11_u8;
                usize::try_from(YOUTUBE_RANGE_LEASE_CAP_BYTES).unwrap()
            ]);
            return Ok(ProbeOutcome::Transferable {
                info: Box::new(info),
                initial_stream: Box::new(VecChunkStream::from_bytes(&first, 1024 * 1024)),
            });
        }

        Err(VortexError::coded(
            ErrorCode::ResNotFound,
            req.trace_id,
            "unknown mock url",
        ))
    }

    async fn open_range(
        &self,
        req: &ResourceRequest,
        range: ByteRange,
    ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
        self.recorded_range_reqs
            .lock()
            .unwrap()
            .push(RecordedRangeReq {
                url: req.url.clone(),
                cookie_present: u8::from(req.cookies.is_some()),
                auth_present: u8::from(req.authorization.is_some()),
                referrer_present: u8::from(req.referrer.is_some()),
                top_site_present: u8::from(req.top_level_site.is_some()),
                header_keys: req.headers.keys().cloned().collect(),
            });

        if req.url == "https://cdn-b.test/v.mp4" {
            let s = usize::try_from(range.start()).unwrap();
            let e = usize::try_from(range.end())
                .unwrap()
                .min(self.redirect_payload.len());
            if s >= self.redirect_payload.len() {
                return Err(VortexError::coded(
                    ErrorCode::ResRangeUnsupported,
                    req.trace_id,
                    "416 EOF",
                ));
            }
            let slice = self.redirect_payload.slice(s..e);
            return Ok((
                Box::new(VecChunkStream::from_bytes(&slice, 512 * 1024)),
                TransportMetrics::default(),
            ));
        }

        if req.url == "https://origin-a.test/unknown_total.mp4" {
            let s = usize::try_from(range.start()).unwrap();
            if s >= self.unknown_total_payload.len() {
                return Err(VortexError::coded(
                    ErrorCode::ResRangeUnsupported,
                    req.trace_id,
                    "HTTP 416 Range Not Satisfiable",
                ));
            }
            let e = usize::try_from(range.end())
                .unwrap()
                .min(self.unknown_total_payload.len());
            let slice = self.unknown_total_payload.slice(s..e);
            return Ok((
                Box::new(VecChunkStream::from_bytes(&slice, 512 * 1024)),
                TransportMetrics::default(),
            ));
        }

        if req.url == "https://origin-a.test/fail_audio.m4a" {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                req.trace_id,
                "injected audio track security policy failure",
            ));
        }

        Err(VortexError::coded(
            ErrorCode::ResNotFound,
            req.trace_id,
            "unknown range url",
        ))
    }

    fn report_slow_peer(&self, _ip: std::net::IpAddr) {}

    fn quarantine_slow_peer(&self, _scheme: &str, _ip: std::net::IpAddr, _ttl: Duration) {}
}

fn make_deterministic_mp4(size: usize) -> Bytes {
    let mut data = vec![0_u8; size];
    let head = VALID_MP4_MAGIC.len().min(size);
    data[..head].copy_from_slice(&VALID_MP4_MAGIC[..head]);
    for (idx, b) in data.iter_mut().enumerate().skip(head) {
        *b = u8::try_from((idx * 31 + 7) & 0xFF).unwrap();
    }
    Bytes::from(data)
}

fn stream_source(id: &str, url: &str, ext: &str, size: Option<u64>) -> StreamSource {
    StreamSource {
        format_id: id.to_owned(),
        url: url.to_owned(),
        ext: ext.to_owned(),
        vcodec: Some("avc1".to_owned()),
        acodec: Some("mp4a".to_owned()),
        width: Some(1280),
        height: Some(720),
        fps: Some(30.0),
        tbr_kbps: Some(2000.0),
        filesize_bytes: size,
        is_estimated_size: false,
        http_headers: BTreeMap::new(),
    }
}

/// `BP01 §4.3` (`C3-050`):
/// 1. Cross-origin `302` (`origin-a.test -> cdn-b.test`) strips cookies, Authorization, Referer,
///    and custom auth headers from all subsequent `open_range` requests.
/// 2. Unknown-total `206` (`Content-Range: bytes 0-9437183/*`) continues sequential capped ranges
///    until full `15 MiB` EOF instead of truncating at `9 MiB`.
/// 3. Failing audio track with `ErrorCode::SecPolicyViolation` while video track is mid-flight
///    preserves root-cause `ErrorCode::SecPolicyViolation` rather than sibling `NetConnectionLost`.
#[tokio::test]
async fn track_range_workers_strip_redirected_credentials_handle_unknown_total_206_and_preserve_root_error()
 {
    let tmp = TempDir::new().unwrap();
    let tc_root = tmp.path().join("toolchains");
    let save_dir = tmp.path().join("downloads");
    fs::create_dir_all(&save_dir).unwrap();

    let (tc_mgr, installed, _) = install_signed_contract_toolchains(&tc_root).await;
    let payload_12m = make_deterministic_mp4(12 * 1024 * 1024);
    let payload_15m = make_deterministic_mp4(15 * 1024 * 1024);
    let source = Arc::new(RedirectAndUnknownTotalSource {
        redirect_payload: payload_12m.clone(),
        unknown_total_payload: payload_15m.clone(),
        recorded_range_reqs: Mutex::new(Vec::new()),
        root_error_barrier: Some(Arc::new(Barrier::new(2))),
    });

    let orch = MediaDownloadOrchestrator::new(
        tc_mgr,
        source.clone(),
        Arc::new(SparseFileSinkFactory::default()),
        MediaOrchestratorConfig::default(),
    );

    let mut auth_headers = BTreeMap::new();
    auth_headers.insert(
        "Authorization".to_owned(),
        "Bearer SECRET_BEARER_A".to_owned(),
    );
    auth_headers.insert("X-Origin-Token".to_owned(), "SECRET_CUSTOM_A".to_owned());
    let auth = MediaAuthContext {
        user_agent: Some("VortexTest/1.0".to_owned()),
        referrer: Some("https://origin-a.test/watch".to_owned()),
        top_level_site: Some("https://origin-a.test".to_owned()),
        cookies: Some(SecretString::from("sid=SEC_A".to_owned())),
        netscape_cookies: None,
        headers: auth_headers,
        allow_private_redirect: false,
    };

    // (1) Cross-origin redirect credential stripping on subsequent open_range requests
    let redirect_profile = QualityProfile {
        id: "prog-redir".to_owned(),
        label: "720p".to_owned(),
        container_ext: "mp4".to_owned(),
        kind: QualityProfileKind::Progressive,
        height: Some(720),
        fps: Some(30.0),
        video: Some(stream_source(
            "redir",
            "https://origin-a.test/v.mp4",
            "mp4",
            Some(12 * 1024 * 1024),
        )),
        audio: None,
        audio_transcode: AudioTranscodeTarget::Copy,
        total_size_bytes: Some(12 * 1024 * 1024),
        is_estimated_size: false,
    };
    let res1 = orch
        .download_profile(
            &installed,
            MediaDownloadRequest {
                video_title: "Redirect Strip Test".to_owned(),
                profile: redirect_profile,
                selected_subtitles: Vec::new(),
                chapters: Vec::new(),
                save_dir: save_dir.clone(),
                output_filename: Some("redirect_ok.mp4".to_owned()),
                auth: auth.clone(),
            },
            &CancellationToken::new(),
            TraceId::new(),
        )
        .await
        .expect("redirected download must complete");
    assert_eq!(res1.final_size_bytes, 12 * 1024 * 1024);

    let cdn_reqs: Vec<_> = source
        .recorded_range_reqs
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.url == "https://cdn-b.test/v.mp4")
        .map(|r| {
            (
                r.cookie_present != 0,
                r.auth_present != 0,
                r.referrer_present != 0,
                r.top_site_present != 0,
                r.header_keys.clone(),
            )
        })
        .collect();
    assert!(
        !cdn_reqs.is_empty(),
        "must have issued open_range to cdn-b.test"
    );
    for (has_c, has_a, has_r, has_t, hdrs) in cdn_reqs {
        assert!(
            !has_c,
            "C3-050: cookies MUST be stripped after cross-origin redirect"
        );
        assert!(
            !has_a,
            "C3-050: Authorization MUST be stripped after cross-origin redirect"
        );
        assert!(
            !has_r,
            "C3-050: Referer MUST be stripped after cross-origin redirect"
        );
        assert!(
            !has_t,
            "C3-050: top_level_site MUST be stripped after cross-origin redirect"
        );
        assert!(
            hdrs.is_empty(),
            "C3-050: custom headers MUST be stripped after cross-origin redirect: {hdrs:?}"
        );
    }

    // (2) Unknown-total 206 (`Content-Range: bytes 0-9437183/*`) streams all 15 MiB to EOF
    let unknown_profile = QualityProfile {
        id: "prog-unknown".to_owned(),
        label: "720p".to_owned(),
        container_ext: "mp4".to_owned(),
        kind: QualityProfileKind::Progressive,
        height: Some(720),
        fps: Some(30.0),
        video: Some(stream_source(
            "unk",
            "https://origin-a.test/unknown_total.mp4",
            "mp4",
            None,
        )),
        audio: None,
        audio_transcode: AudioTranscodeTarget::Copy,
        total_size_bytes: None,
        is_estimated_size: true,
    };
    let res2 = orch
        .download_profile(
            &installed,
            MediaDownloadRequest {
                video_title: "Unknown Total 206".to_owned(),
                profile: unknown_profile,
                selected_subtitles: Vec::new(),
                chapters: Vec::new(),
                save_dir: save_dir.clone(),
                output_filename: Some("unknown_15m.mp4".to_owned()),
                auth: auth.clone(),
            },
            &CancellationToken::new(),
            TraceId::new(),
        )
        .await
        .expect("unknown-total 206 download must complete");
    assert_eq!(
        res2.final_size_bytes,
        15 * 1024 * 1024,
        "C3-050: unknown-total 206 MUST stream full 15 MiB instead of truncating at 9 MiB!"
    );
    assert_eq!(fs::read(&res2.final_path).unwrap(), payload_15m.as_ref());

    // (3) Root-cause error preservation across concurrent video + audio tracks
    let split_fail = QualityProfile {
        id: "split-err".to_owned(),
        label: "1080p".to_owned(),
        container_ext: "mp4".to_owned(),
        kind: QualityProfileKind::SplitVideoAudio,
        height: Some(1080),
        fps: Some(30.0),
        video: Some(stream_source(
            "v",
            "https://origin-a.test/slow_video.mp4",
            "mp4",
            Some(4096),
        )),
        audio: Some(stream_source(
            "a",
            "https://origin-a.test/fail_audio.m4a",
            "m4a",
            Some(YOUTUBE_RANGE_LEASE_CAP_BYTES + 4096),
        )),
        audio_transcode: AudioTranscodeTarget::Copy,
        total_size_bytes: Some(YOUTUBE_RANGE_LEASE_CAP_BYTES + 8192),
        is_estimated_size: false,
    };
    let root_err = orch
        .download_profile(
            &installed,
            MediaDownloadRequest {
                video_title: "Root Cause Race".to_owned(),
                profile: split_fail,
                selected_subtitles: Vec::new(),
                chapters: Vec::new(),
                save_dir,
                output_filename: Some("race.mp4".to_owned()),
                auth,
            },
            &CancellationToken::new(),
            TraceId::new(),
        )
        .await
        .expect_err("split track failure must fail");
    assert_eq!(
        root_err.code(),
        ErrorCode::SecPolicyViolation,
        "C3-050: orchestrator MUST preserve root-cause SecPolicyViolation instead of sibling NetConnectionLost (got {root_err:?})"
    );
}

struct EdgeCaseTrackSource {
    short_probe_payload: Bytes,
    active_streams: Arc<AtomicUsize>,
    peak_streams: Arc<AtomicUsize>,
}

#[async_trait]
impl ByteSource for EdgeCaseTrackSource {
    async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
        match req.url.as_str() {
            "https://secure.test/downgrade.mp4" => {
                let info = ResourceInfo {
                    final_url: "http://secure.test/downgrade.mp4".to_owned(),
                    total_size: Some(1024),
                    supports_range: false,
                    mime_type: None,
                    suggested_filename: None,
                    raw_suggested_filename: None,
                    validators: ResumeValidators::default(),
                    server_checksum: None,
                    transport_metrics: TransportMetrics::default(),
                };
                let payload = Bytes::from(vec![0_u8; 1024]);
                Ok(ProbeOutcome::Transferable {
                    info: Box::new(info),
                    initial_stream: Box::new(VecChunkStream::from_bytes(&payload, 1024)),
                })
            }
            "https://cdn.test/short_probe.mp4" => {
                // Server declares 10 MiB total, supports range, but returns only 2 MiB on probe!
                let first_2m = self.short_probe_payload.slice(..2 * 1024 * 1024);
                let info = ResourceInfo {
                    final_url: req.url.clone(),
                    total_size: Some(u64::try_from(self.short_probe_payload.len()).unwrap()),
                    supports_range: true,
                    mime_type: None,
                    suggested_filename: None,
                    raw_suggested_filename: None,
                    validators: ResumeValidators::default(),
                    server_checksum: None,
                    transport_metrics: TransportMetrics::default(),
                };
                let st = VecChunkStream::from_bytes(&first_2m, 256 * 1024)
                    .with_counter(Arc::clone(&self.active_streams), &self.peak_streams);
                Ok(ProbeOutcome::Transferable {
                    info: Box::new(info),
                    initial_stream: Box::new(st),
                })
            }
            "https://cdn.test/overdeliver.mp4" => {
                let info = ResourceInfo {
                    final_url: req.url.clone(),
                    total_size: Some(1024),
                    supports_range: false,
                    mime_type: None,
                    suggested_filename: None,
                    raw_suggested_filename: None,
                    validators: ResumeValidators::default(),
                    server_checksum: None,
                    transport_metrics: TransportMetrics::default(),
                };
                let payload = Bytes::from(vec![0xAA_u8; 2048]);
                Ok(ProbeOutcome::Transferable {
                    info: Box::new(info),
                    initial_stream: Box::new(VecChunkStream::from_bytes(&payload, 1024)),
                })
            }
            _ => Err(VortexError::coded(
                ErrorCode::ResNotFound,
                req.trace_id,
                "unknown",
            )),
        }
    }

    async fn open_range(
        &self,
        _req: &ResourceRequest,
        range: ByteRange,
    ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
        let s = usize::try_from(range.start()).unwrap();
        let e = usize::try_from(range.end())
            .unwrap()
            .min(self.short_probe_payload.len());
        let slice = self.short_probe_payload.slice(s..e);
        let st = VecChunkStream::from_bytes(&slice, 256 * 1024)
            .with_counter(Arc::clone(&self.active_streams), &self.peak_streams);
        Ok((Box::new(st), TransportMetrics::default()))
    }

    fn report_slow_peer(&self, _ip: std::net::IpAddr) {}

    fn quarantine_slow_peer(&self, _scheme: &str, _ip: std::net::IpAddr, _ttl: Duration) {}
}

/// Proves: (1) `https -> http` post-redirect downgrade rejected (`VTX-SEC-001`);
/// (2) CDN short `< 9 MiB` `206` probe resumes from exact `probe_bytes_written` without false
/// Premature EOF while respecting `max_workers == 1`;
/// (3) Over-delivery fails closed (`ErrorCode::NetMalformedResponse`).
#[tokio::test]
async fn track_transfer_blocks_https_downgrade_handles_short_probe_and_rejects_overdelivery() {
    let tmp = TempDir::new().unwrap();
    let tc_root = tmp.path().join("toolchains");
    let save_dir = tmp.path().join("downloads");
    fs::create_dir_all(&save_dir).unwrap();

    let (tc_mgr, installed, _) = install_signed_contract_toolchains(&tc_root).await;
    let payload_10m = make_deterministic_mp4(10 * 1024 * 1024);
    let source = Arc::new(EdgeCaseTrackSource {
        short_probe_payload: payload_10m.clone(),
        active_streams: Arc::new(AtomicUsize::new(0)),
        peak_streams: Arc::new(AtomicUsize::new(0)),
    });

    let orch = MediaDownloadOrchestrator::new(
        tc_mgr,
        source.clone(),
        Arc::new(SparseFileSinkFactory::default()),
        MediaOrchestratorConfig {
            max_workers_per_track: 1,
            ..MediaOrchestratorConfig::default()
        },
    );

    // (1) https -> http downgrade blocked
    let downgrade_prof = QualityProfile {
        id: "dg".to_owned(),
        label: "720p".to_owned(),
        container_ext: "mp4".to_owned(),
        kind: QualityProfileKind::Progressive,
        height: Some(720),
        fps: None,
        video: Some(stream_source(
            "dg",
            "https://secure.test/downgrade.mp4",
            "mp4",
            Some(1024),
        )),
        audio: None,
        audio_transcode: AudioTranscodeTarget::Copy,
        total_size_bytes: Some(1024),
        is_estimated_size: false,
    };
    let dg_err = orch
        .download_profile(
            &installed,
            MediaDownloadRequest {
                video_title: "Downgrade".to_owned(),
                profile: downgrade_prof,
                selected_subtitles: Vec::new(),
                chapters: Vec::new(),
                save_dir: save_dir.clone(),
                output_filename: Some("downgrade.mp4".to_owned()),
                auth: MediaAuthContext::default(),
            },
            &CancellationToken::new(),
            TraceId::new(),
        )
        .await
        .expect_err("https -> http downgrade must be rejected");
    assert_eq!(dg_err.code(), ErrorCode::SecPolicyViolation);

    // (2) Short 2 MiB probe on 10 MiB file succeeds with max_workers == 1
    let short_prof = QualityProfile {
        id: "sp".to_owned(),
        label: "720p".to_owned(),
        container_ext: "mp4".to_owned(),
        kind: QualityProfileKind::Progressive,
        height: Some(720),
        fps: None,
        video: Some(stream_source(
            "sp",
            "https://cdn.test/short_probe.mp4",
            "mp4",
            Some(10 * 1024 * 1024),
        )),
        audio: None,
        audio_transcode: AudioTranscodeTarget::Copy,
        total_size_bytes: Some(10 * 1024 * 1024),
        is_estimated_size: false,
    };
    let sp_res = orch
        .download_profile(
            &installed,
            MediaDownloadRequest {
                video_title: "Short Probe".to_owned(),
                profile: short_prof,
                selected_subtitles: Vec::new(),
                chapters: Vec::new(),
                save_dir: save_dir.clone(),
                output_filename: Some("short_probe.mp4".to_owned()),
                auth: MediaAuthContext::default(),
            },
            &CancellationToken::new(),
            TraceId::new(),
        )
        .await
        .expect("C3-050: short 2 MiB probe on 10 MiB file must resume cleanly");
    assert_eq!(sp_res.final_size_bytes, 10 * 1024 * 1024);
    assert_eq!(fs::read(&sp_res.final_path).unwrap(), payload_10m.as_ref());
    assert_eq!(
        source.peak_streams.load(Ordering::SeqCst),
        1,
        "C3-052: max_workers_per_track == 1 MUST NOT spawn 2 concurrent connections"
    );

    // (3) Over-delivery rejected fail-closed
    let over_prof = QualityProfile {
        id: "ov".to_owned(),
        label: "720p".to_owned(),
        container_ext: "mp4".to_owned(),
        kind: QualityProfileKind::Progressive,
        height: Some(720),
        fps: None,
        video: Some(stream_source(
            "ov",
            "https://cdn.test/overdeliver.mp4",
            "mp4",
            Some(1024),
        )),
        audio: None,
        audio_transcode: AudioTranscodeTarget::Copy,
        total_size_bytes: Some(1024),
        is_estimated_size: false,
    };
    let ov_err = orch
        .download_profile(
            &installed,
            MediaDownloadRequest {
                video_title: "Overdeliver".to_owned(),
                profile: over_prof,
                selected_subtitles: Vec::new(),
                chapters: Vec::new(),
                save_dir,
                output_filename: Some("overdeliver.mp4".to_owned()),
                auth: MediaAuthContext::default(),
            },
            &CancellationToken::new(),
            TraceId::new(),
        )
        .await
        .expect_err("C3-052: over-delivery must fail closed");
    assert_eq!(ov_err.code(), ErrorCode::NetMalformedResponse);
}
