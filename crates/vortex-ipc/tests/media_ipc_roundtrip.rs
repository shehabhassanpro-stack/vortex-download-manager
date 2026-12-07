//! End-to-end `media.*` IPC wire codec + `serve_ipc_stream` <-> `MediaEnginePort` integration tests (`P2-T09`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use vortex_error::TraceId;
use vortex_ipc::{
    MAX_PIPE_FRAME_BYTES, PROTOCOL_VERSION, decode_frame, encode_frame,
    json_bytes_to_proto_envelope, proto, proto_envelope_to_json_bytes,
};

#[test]
fn channel_a_json_and_proto_media_envelopes_round_trip_cleanly() {
    let tid = TraceId::new().to_string();
    let samples = vec![
        proto::envelope::Body::MediaDetected(proto::MediaDetected {
            page_url: "https://example.com/watch".to_owned(),
            media_url: "https://cdn.example.com/master.m3u8".to_owned(),
            title: "Sample Stream".to_owned(),
            mime_type: "application/vnd.apple.mpegurl".to_owned(),
            options: vec![],
            media_kind: Some("hls".to_owned()),
            size_bytes: None,
            tab_id: Some(9),
        }),
        proto::envelope::Body::MediaInspect(proto::MediaInspectRequest {
            page_url: "https://www.youtube.com/watch?v=dQw4w9WgXcQ".to_owned(),
            media_url: "https://www.youtube.com/watch?v=dQw4w9WgXcQ".to_owned(),
            referrer: "https://www.youtube.com/".to_owned(),
            user_agent: "Mozilla/5.0".to_owned(),
            cookies: "SID=tok1; __Host-CHIPS=tok2".to_owned(),
            top_level_site: "https://youtube.com".to_owned(),
            is_playlist: false,
            media_kind: Some("youtube".to_owned()),
        }),
        proto::envelope::Body::MediaInspectResp(proto::MediaInspectResp {
            page_url: "https://www.youtube.com/watch?v=dQw4w9WgXcQ".to_owned(),
            media_url: "https://www.youtube.com/watch?v=dQw4w9WgXcQ".to_owned(),
            title: "Vortex Demo".to_owned(),
            duration_secs: Some(180),
            uploader: Some("Vortex".to_owned()),
            thumbnail_url: Some("https://i.ytimg.com/vi/abc/default.jpg".to_owned()),
            is_playlist: false,
            playlist_count: 0,
            options: vec![proto::MediaStreamOption {
                format_id: "split-315+140".to_owned(),
                label: "2160p60 4K".to_owned(),
                container: "mp4".to_owned(),
                approx_size_bytes: Some(500_000_000),
                audio_only: false,
                height: Some(2160),
                fps: Some(60),
            }],
            subtitles: vec![proto::MediaSubtitleOption {
                language: "ar".to_owned(),
                label: "Arabic".to_owned(),
                is_auto_generated: false,
            }],
            resolved_kind: "youtube".to_owned(),
        }),
        proto::envelope::Body::MediaDownload(proto::MediaDownloadRequest {
            page_url: "https://www.youtube.com/watch?v=dQw4w9WgXcQ".to_owned(),
            media_url: "https://www.youtube.com/watch?v=dQw4w9WgXcQ".to_owned(),
            format_id: "split-315+140".to_owned(),
            subtitle_langs: vec!["en".to_owned(), "ar".to_owned()],
            user_agent: "Mozilla/5.0".to_owned(),
            cookies: "SID=tok1".to_owned(),
            top_level_site: "https://youtube.com".to_owned(),
            is_playlist: false,
            referrer: Some("https://www.youtube.com/".to_owned()),
            title: Some("Vortex Demo".to_owned()),
            media_kind: Some("youtube".to_owned()),
        }),
        proto::envelope::Body::MediaDownloadAck(proto::MediaDownloadAck {
            job_id: TraceId::new().to_string(),
            accepted: true,
            format_id: "split-315+140".to_owned(),
            title: "Vortex Demo".to_owned(),
            target_path: Some("C:\\Downloads\\Vortex Demo.mp4".to_owned()),
        }),
    ];

    for body in samples {
        let env = proto::Envelope {
            protocol_version: PROTOCOL_VERSION,
            message_id: TraceId::new().to_string(),
            reply_to: String::new(),
            trace_id: tid.clone(),
            timestamp_ms: 1_764_094_000_000,
            body: Some(body),
        };
        let json_bytes = proto_envelope_to_json_bytes(&env).unwrap();
        let from_json = json_bytes_to_proto_envelope(&json_bytes).unwrap();
        let framed = encode_frame(&from_json, MAX_PIPE_FRAME_BYTES).unwrap();
        let decoded = decode_frame(&framed, MAX_PIPE_FRAME_BYTES).unwrap();
        assert_eq!(decoded, env);
    }
}

#[cfg(feature = "server")]
mod server_media_e2e {
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};

    use async_trait::async_trait;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::{broadcast, watch};
    use tokio_util::sync::CancellationToken;
    use vortex_application::{
        AppConfig, AppEvent, AppResult, ApplicationService, BrowserIntegrationStatusDto,
        ByteSource, ByteStream, CategoryRecord, CategoryRepository, ConfigPort,
        DiagnosticBundleReportDto, DiagnosticsPort, DownloadRepository, EngineControlPort,
        EventBus, EventLogRepository, HealthStatusDto, LogEntryDto, MediaDownloadDispatchAckDto,
        MediaDownloadDispatchCommand, MediaEnginePort, MediaInspectCommand, MediaInspectResultDto,
        MediaSourceKind, MediaStreamOptionDto, MediaSubtitleOptionDto, PlatformIntegration,
        ProbeOutcome, ProgressSnapshotDto, ResourceInfo, ResourceRequest, SecretCredentials,
        SecretStore, SleepInhibitorGuard, TransportMetrics,
    };
    use vortex_domain::{
        ByteRange, CategoryId, DomainEventEnvelope, Download, DownloadId, DownloadState, RangeSet,
        SystemClock,
    };
    use vortex_error::{ErrorCode, TraceId, VortexError};
    use vortex_ipc::{
        MAX_PIPE_FRAME_BYTES, PROTOCOL_VERSION, decode_frame, encode_frame, proto, serve_ipc_stream,
    };
    use vortex_observability::ExposeSecret;

    #[derive(Default)]
    struct RecordedMediaCalls {
        inspected_cookies: Vec<String>,
        inspected_referrers: Vec<String>,
        dispatched_formats: Vec<(String, Vec<String>, String)>,
    }

    struct StubMediaEngine {
        calls: Arc<Mutex<RecordedMediaCalls>>,
    }

    #[async_trait]
    impl MediaEnginePort for StubMediaEngine {
        async fn inspect_media(
            &self,
            cmd: MediaInspectCommand,
            _trace_id: TraceId,
        ) -> AppResult<MediaInspectResultDto> {
            {
                let mut g = self.calls.lock().unwrap();
                g.inspected_cookies.push(
                    cmd.cookies
                        .as_ref()
                        .map_or_default(|c| c.expose_secret().to_owned()),
                );
                g.inspected_referrers
                    .push(cmd.referrer.clone().unwrap_or_default());
            }
            Ok(MediaInspectResultDto {
                page_url: cmd.page_url.unwrap_or_else(|| cmd.media_url.clone()),
                media_url: cmd.media_url,
                title: "Vortex 4K Demo".to_owned(),
                duration_secs: Some(312),
                uploader: Some("Vortex Channel".to_owned()),
                thumbnail_url: Some("https://i.ytimg.com/vi/dQw4w9WgXcQ/hqdefault.jpg".to_owned()),
                is_playlist: false,
                playlist_count: 0,
                options: vec![
                    MediaStreamOptionDto {
                        format_id: "split-315+140".to_owned(),
                        label: "2160p60 4K".to_owned(),
                        container: "mp4".to_owned(),
                        approx_size_bytes: Some(420_000_000),
                        audio_only: false,
                        height: Some(2160),
                        fps: Some(60),
                    },
                    MediaStreamOptionDto {
                        format_id: "split-299+140".to_owned(),
                        label: "1080p60".to_owned(),
                        container: "mp4".to_owned(),
                        approx_size_bytes: Some(120_000_000),
                        audio_only: false,
                        height: Some(1080),
                        fps: Some(60),
                    },
                    MediaStreamOptionDto {
                        format_id: "audio-mp3-251".to_owned(),
                        label: "Audio MP3".to_owned(),
                        container: "mp3".to_owned(),
                        approx_size_bytes: Some(8_000_000),
                        audio_only: true,
                        height: None,
                        fps: None,
                    },
                ],
                subtitles: vec![
                    MediaSubtitleOptionDto {
                        language: "en".to_owned(),
                        label: "English".to_owned(),
                        is_auto_generated: false,
                    },
                    MediaSubtitleOptionDto {
                        language: "ar".to_owned(),
                        label: "Arabic".to_owned(),
                        is_auto_generated: false,
                    },
                ],
                resolved_kind: MediaSourceKind::Youtube,
            })
        }

        async fn dispatch_media_download(
            &self,
            cmd: MediaDownloadDispatchCommand,
            _trace_id: TraceId,
        ) -> AppResult<MediaDownloadDispatchAckDto> {
            {
                let mut g = self.calls.lock().unwrap();
                g.dispatched_formats.push((
                    cmd.format_id.clone(),
                    cmd.subtitle_langs.clone(),
                    cmd.cookies
                        .as_ref()
                        .map_or_default(|c| c.expose_secret().to_owned()),
                ));
            }
            Ok(MediaDownloadDispatchAckDto {
                job_id: DownloadId::new().to_string(),
                accepted: true,
                format_id: cmd.format_id,
                title: cmd.title.unwrap_or_else(|| "Vortex 4K Demo".to_owned()),
                target_path: Some(
                    cmd.save_dir
                        .join("Vortex 4K Demo.mp4")
                        .display()
                        .to_string(),
                ),
            })
        }
    }

    struct NoopByteSource;
    #[async_trait]
    impl ByteSource for NoopByteSource {
        async fn probe_and_stream(&self, _req: &ResourceRequest) -> AppResult<ProbeOutcome> {
            Err(VortexError::coded(
                ErrorCode::BugInternalIsolated,
                TraceId::new(),
                "unused",
            ))
        }
        async fn open_range(
            &self,
            _req: &ResourceRequest,
            _range: ByteRange,
        ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
            Err(VortexError::coded(
                ErrorCode::BugInternalIsolated,
                TraceId::new(),
                "unused",
            ))
        }
    }

    struct NoopEngine;
    #[async_trait]
    impl EngineControlPort for NoopEngine {
        async fn start_download(
            &self,
            _d: Download,
            _p: Option<(Box<ResourceInfo>, Box<dyn ByteStream>)>,
            _t: TraceId,
        ) -> AppResult<()> {
            Ok(())
        }
        async fn pause_download(&self, _id: DownloadId, _t: TraceId) -> AppResult<()> {
            Ok(())
        }
        async fn pause_all(&self, _t: TraceId) -> AppResult<()> {
            Ok(())
        }
        async fn resume_download(&self, _id: DownloadId, _t: TraceId) -> AppResult<()> {
            Ok(())
        }
        async fn cancel_download(&self, _id: DownloadId, _del: bool, _t: TraceId) -> AppResult<()> {
            Ok(())
        }
        async fn active_snapshots(&self) -> Vec<ProgressSnapshotDto> {
            Vec::new()
        }
        async fn shutdown_gracefully(&self, _t: TraceId) -> AppResult<()> {
            Ok(())
        }
    }

    struct NoopDownloadRepo;
    #[async_trait]
    impl DownloadRepository for NoopDownloadRepo {
        async fn save(&self, _d: &Download, _t: TraceId) -> AppResult<()> {
            Ok(())
        }
        async fn checkpoint(
            &self,
            _id: DownloadId,
            _c: &RangeSet,
            _s: &DownloadState,
            _u: i64,
            _t: TraceId,
        ) -> AppResult<()> {
            Ok(())
        }
        async fn find(&self, _id: DownloadId, _t: TraceId) -> AppResult<Option<Download>> {
            Ok(None)
        }
        async fn list_all(&self, _t: TraceId) -> AppResult<Vec<Download>> {
            Ok(Vec::new())
        }
        async fn delete(&self, _id: DownloadId, _t: TraceId) -> AppResult<bool> {
            Ok(false)
        }
        fn quarantined_count(&self) -> u64 {
            0
        }
    }

    struct NoopCategoryRepo;
    #[async_trait]
    impl CategoryRepository for NoopCategoryRepo {
        async fn list_all(&self, _t: TraceId) -> AppResult<Vec<CategoryRecord>> {
            Ok(Vec::new())
        }
        async fn upsert(&self, _r: &CategoryRecord, _t: TraceId) -> AppResult<()> {
            Ok(())
        }
        async fn find(&self, _id: &CategoryId, _t: TraceId) -> AppResult<Option<CategoryRecord>> {
            Ok(None)
        }
    }

    struct NoopEventRepo;
    #[async_trait]
    impl EventLogRepository for NoopEventRepo {
        async fn append(&self, _e: &[DomainEventEnvelope], _t: TraceId) -> AppResult<()> {
            Ok(())
        }
        async fn list_for_download(
            &self,
            _id: DownloadId,
            _l: usize,
            _t: TraceId,
        ) -> AppResult<Vec<DomainEventEnvelope>> {
            Ok(Vec::new())
        }
        async fn prune_before(&self, _c: i64, _t: TraceId) -> AppResult<u64> {
            Ok(0)
        }
    }

    struct NoopSecretStore;
    #[async_trait]
    impl SecretStore for NoopSecretStore {
        async fn store(
            &self,
            _id: DownloadId,
            _c: &SecretCredentials,
            _t: TraceId,
        ) -> AppResult<()> {
            Ok(())
        }
        async fn load(&self, _id: DownloadId, _t: TraceId) -> AppResult<Option<SecretCredentials>> {
            Ok(None)
        }
        async fn delete(&self, _id: DownloadId, _t: TraceId) -> AppResult<()> {
            Ok(())
        }
    }

    struct MemConfigPort {
        tx: watch::Sender<Arc<AppConfig>>,
    }
    impl MemConfigPort {
        fn new(default_dir: PathBuf) -> Self {
            let cfg = AppConfig {
                default_download_dir: default_dir,
                ..AppConfig::default()
            };
            let (tx, _rx) = watch::channel(Arc::new(cfg));
            Self { tx }
        }
    }
    #[async_trait]
    impl ConfigPort for MemConfigPort {
        fn current(&self) -> Arc<AppConfig> {
            Arc::clone(&self.tx.borrow())
        }
        fn subscribe(&self) -> watch::Receiver<Arc<AppConfig>> {
            self.tx.subscribe()
        }
        async fn update(&self, new_config: AppConfig, _t: TraceId) -> AppResult<Arc<AppConfig>> {
            let arc = Arc::new(new_config);
            let _ = self.tx.send(Arc::clone(&arc));
            Ok(arc)
        }
    }

    struct NoopSleepGuard;
    impl SleepInhibitorGuard for NoopSleepGuard {}

    struct NoopPlatform;
    #[async_trait]
    impl PlatformIntegration for NoopPlatform {
        fn current_user_sid(&self, _t: TraceId) -> AppResult<String> {
            Ok("S-1-5-21-TEST".to_owned())
        }
        fn acquire_sleep_inhibitor(&self, _t: TraceId) -> AppResult<Box<dyn SleepInhibitorGuard>> {
            Ok(Box::new(NoopSleepGuard))
        }
        async fn apply_motw_and_av_scan(
            &self,
            _p: &Path,
            _u: &str,
            _r: Option<&str>,
            _t: TraceId,
        ) -> AppResult<()> {
            Ok(())
        }
        fn register_native_hosts(
            &self,
            _b: &Path,
            _ids: &[String],
            _t: TraceId,
        ) -> AppResult<Vec<BrowserIntegrationStatusDto>> {
            Ok(Vec::new())
        }
        fn check_native_hosts(&self) -> Vec<BrowserIntegrationStatusDto> {
            Vec::new()
        }
        fn is_internet_available(&self) -> bool {
            true
        }
    }

    struct NoopDiagnostics;
    #[async_trait]
    impl DiagnosticsPort for NoopDiagnostics {
        async fn check_health(&self, _t: TraceId) -> AppResult<HealthStatusDto> {
            Ok(HealthStatusDto {
                core_ok: true,
                db_ok: true,
                pipe_ok: true,
                browsers: Vec::new(),
                free_disk_bytes: 1_000_000_000,
                quarantined_records: 0,
                debug_mode_active: false,
            })
        }
        async fn preview_bundle(&self, _t: TraceId) -> AppResult<DiagnosticBundleReportDto> {
            unreachable!()
        }
        async fn export_bundle(
            &self,
            _d: &Path,
            _t: TraceId,
        ) -> AppResult<DiagnosticBundleReportDto> {
            unreachable!()
        }
        fn recent_logs(&self, _l: usize) -> Vec<LogEntryDto> {
            Vec::new()
        }
        fn set_debug_mode(&self, enabled: bool, _t: TraceId) -> AppResult<bool> {
            Ok(enabled)
        }
        fn is_debug_mode_active(&self) -> bool {
            false
        }
    }

    struct TestEventBus {
        tx: broadcast::Sender<AppEvent>,
    }
    impl TestEventBus {
        fn new() -> Self {
            let (tx, _) = broadcast::channel(64);
            Self { tx }
        }
    }
    impl EventBus for TestEventBus {
        fn publish(&self, event: AppEvent) {
            let _ = self.tx.send(event);
        }
        fn subscribe(&self) -> broadcast::Receiver<AppEvent> {
            self.tx.subscribe()
        }
    }

    async fn send_and_recv(
        io: &mut tokio::io::DuplexStream,
        body: proto::envelope::Body,
    ) -> proto::Envelope {
        let env = proto::Envelope {
            protocol_version: PROTOCOL_VERSION,
            message_id: TraceId::new().to_string(),
            reply_to: String::new(),
            trace_id: TraceId::new().to_string(),
            timestamp_ms: 1_764_094_000_000,
            body: Some(body),
        };
        let raw = encode_frame(&env, MAX_PIPE_FRAME_BYTES).unwrap();
        io.write_all(&raw).await.unwrap();
        io.flush().await.unwrap();
        read_one(io).await
    }

    async fn read_one(io: &mut tokio::io::DuplexStream) -> proto::Envelope {
        let mut hdr = [0_u8; 4];
        io.read_exact(&mut hdr).await.unwrap();
        let len = u32::from_le_bytes(hdr) as usize;
        let mut buf = vec![0_u8; len];
        io.read_exact(&mut buf).await.unwrap();
        decode_frame(&[&hdr[..], &buf[..]].concat(), MAX_PIPE_FRAME_BYTES).unwrap()
    }

    #[tokio::test]
    async fn ipc_server_wires_media_inspect_download_detected_and_language_sync() {
        let temp_dir = std::env::temp_dir().join(format!("vortex-media-ipc-{}", TraceId::new()));
        std::fs::create_dir_all(&temp_dir).unwrap();

        let recorded = Arc::new(Mutex::new(RecordedMediaCalls::default()));
        let media_port: Arc<dyn MediaEnginePort> = Arc::new(StubMediaEngine {
            calls: Arc::clone(&recorded),
        });
        let bus = Arc::new(TestEventBus::new());
        let mut bus_rx = bus.subscribe();
        let cfg_port = Arc::new(MemConfigPort::new(temp_dir.clone()));

        let app = Arc::new(
            ApplicationService::new(
                Arc::new(NoopByteSource),
                Arc::new(NoopEngine),
                Arc::new(NoopDownloadRepo),
                Arc::new(NoopCategoryRepo),
                Arc::new(NoopEventRepo),
                Arc::new(NoopSecretStore),
                cfg_port,
                Arc::new(NoopPlatform),
                Arc::new(NoopDiagnostics),
                bus.clone(),
                Arc::new(SystemClock::new()),
            )
            .with_media_engine(media_port),
        );

        let (mut client_io, server_io) = tokio::io::duplex(256 * 1024);
        let cancel = CancellationToken::new();
        let bus_dyn: Arc<dyn EventBus> = bus.clone();
        let srv = tokio::spawn(serve_ipc_stream(
            server_io,
            Arc::clone(&app),
            bus_dyn,
            cancel.clone(),
        ));

        // 1. Handshake negotiates `"media"` capability and default `"en"` language
        let hello_ack = send_and_recv(
            &mut client_io,
            proto::envelope::Body::Hello(proto::HelloRequest {
                client_kind: "extension-brave".to_owned(),
                client_version: "0.1.1".to_owned(),
                min_supported_v: PROTOCOL_VERSION,
                max_supported_v: PROTOCOL_VERSION,
                capabilities: vec!["handoff".to_owned(), "media".to_owned()],
            }),
        )
        .await;
        match hello_ack.body {
            Some(proto::envelope::Body::HelloAck(ack)) => {
                assert!(ack.capabilities.iter().any(|c| c == "media"));
                assert_eq!(ack.language.as_deref(), Some("en"));
            }
            other => panic!("expected HelloAck, got {other:?}"),
        }

        // 2. Passive `media.detected` publishes `AppEvent::MediaDetected`
        let det_ack = send_and_recv(
            &mut client_io,
            proto::envelope::Body::MediaDetected(proto::MediaDetected {
                page_url: "https://example.com/live".to_owned(),
                media_url: "https://cdn.example.com/playlist.m3u8".to_owned(),
                title: "HLS Stream".to_owned(),
                mime_type: "application/vnd.apple.mpegurl".to_owned(),
                options: vec![],
                media_kind: Some("hls".to_owned()),
                size_bytes: None,
                tab_id: Some(4),
            }),
        )
        .await;
        assert!(matches!(det_ack.body, Some(proto::envelope::Body::Pong(_))));
        let bus_ev = bus_rx.recv().await.unwrap();
        assert!(matches!(bus_ev, AppEvent::MediaDetected(n) if n.tab_id == Some(4)));

        // 3. `media.inspect` forwards cookies via `SecretString` and returns 4K/1080p/MP3 + subtitles
        let inspect_reply = send_and_recv(
            &mut client_io,
            proto::envelope::Body::MediaInspect(proto::MediaInspectRequest {
                page_url: "https://www.youtube.com/watch?v=dQw4w9WgXcQ".to_owned(),
                media_url: "https://www.youtube.com/watch?v=dQw4w9WgXcQ".to_owned(),
                referrer: "https://www.youtube.com/".to_owned(),
                user_agent: "Mozilla/5.0".to_owned(),
                cookies: "SID=s1; CHIPS_TOKEN=c2".to_owned(),
                top_level_site: "https://youtube.com".to_owned(),
                is_playlist: false,
                media_kind: Some("youtube".to_owned()),
            }),
        )
        .await;
        match inspect_reply.body {
            Some(proto::envelope::Body::MediaInspectResp(resp)) => {
                assert_eq!(resp.title, "Vortex 4K Demo");
                assert_eq!(resp.duration_secs, Some(312));
                assert_eq!(resp.options.len(), 3);
                assert_eq!(
                    resp.options.first().map(|o| o.label.as_str()),
                    Some("2160p60 4K")
                );
                assert_eq!(resp.subtitles.len(), 2);
            }
            other => panic!("expected MediaInspectResp, got {other:?}"),
        }

        // 4. `media.download` dispatches selected profile & subtitles
        let dl_reply = send_and_recv(
            &mut client_io,
            proto::envelope::Body::MediaDownload(proto::MediaDownloadRequest {
                page_url: "https://www.youtube.com/watch?v=dQw4w9WgXcQ".to_owned(),
                media_url: "https://www.youtube.com/watch?v=dQw4w9WgXcQ".to_owned(),
                format_id: "split-299+140".to_owned(),
                subtitle_langs: vec!["ar".to_owned(), "en".to_owned()],
                user_agent: "Mozilla/5.0".to_owned(),
                cookies: "SID=s1; CHIPS_TOKEN=c2".to_owned(),
                top_level_site: "https://youtube.com".to_owned(),
                is_playlist: false,
                referrer: Some("https://www.youtube.com/".to_owned()),
                title: Some("Vortex 4K Demo".to_owned()),
                media_kind: Some("youtube".to_owned()),
            }),
        )
        .await;
        match dl_reply.body {
            Some(proto::envelope::Body::MediaDownloadAck(ack)) => {
                assert!(ack.accepted);
                assert_eq!(ack.format_id, "split-299+140");
            }
            other => panic!("expected MediaDownloadAck, got {other:?}"),
        }

        // 5. Malicious `--exec` format_id rejected at IPC validation boundary with `VTX-SEC-001`
        let bad_reply = send_and_recv(
            &mut client_io,
            proto::envelope::Body::MediaDownload(proto::MediaDownloadRequest {
                page_url: "https://www.youtube.com/watch?v=dQw4w9WgXcQ".to_owned(),
                media_url: "https://www.youtube.com/watch?v=dQw4w9WgXcQ".to_owned(),
                format_id: "--exec=evil".to_owned(),
                subtitle_langs: vec![],
                user_agent: "Mozilla/5.0".to_owned(),
                cookies: String::new(),
                top_level_site: String::new(),
                is_playlist: false,
                referrer: None,
                title: None,
                media_kind: None,
            }),
        )
        .await;
        match bad_reply.body {
            Some(proto::envelope::Body::Error(err)) => assert_eq!(err.code, "VTX-SEC-001"),
            other => panic!("expected VTX-SEC-001 ApiError, got {other:?}"),
        }

        // 6. Live `ConfigChanged` pushes `SettingsChanged` carrying updated `"ar"` language!
        let ar_cfg = AppConfig {
            language: "ar".to_owned(),
            ..AppConfig::default()
        };
        bus.publish(AppEvent::ConfigChanged(Arc::new(ar_cfg)));
        let push_env = read_one(&mut client_io).await;
        match push_env.body {
            Some(proto::envelope::Body::SettingsChanged(sc)) => {
                assert_eq!(sc.language.as_deref(), Some("ar"));
            }
            other => panic!("expected SettingsChanged push, got {other:?}"),
        }

        {
            let g = recorded.lock().unwrap();
            assert_eq!(g.inspected_cookies, vec!["SID=s1; CHIPS_TOKEN=c2"]);
            assert_eq!(g.inspected_referrers, vec!["https://www.youtube.com/"]);
            assert_eq!(g.dispatched_formats.len(), 1);
            let first = g.dispatched_formats.first().unwrap();
            assert_eq!(first.0, "split-299+140");
            assert_eq!(first.1, vec!["ar", "en"]);
        }

        cancel.cancel();
        let _ = srv.await;
        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}
