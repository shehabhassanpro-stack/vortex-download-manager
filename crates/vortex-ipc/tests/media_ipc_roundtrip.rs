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

#[cfg(all(feature = "server", feature = "test-utils"))]
mod common;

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

#[cfg(all(feature = "server", feature = "test-utils"))]
mod server_media_e2e {
    use std::sync::{Arc, Mutex};

    use async_trait::async_trait;
    use tokio_util::sync::CancellationToken;
    use vortex_application::{
        AppConfig, AppEvent, AppResult, EventBus, MediaDownloadDispatchAckDto,
        MediaDownloadDispatchCommand, MediaEnginePort, MediaInspectCommand, MediaInspectResultDto,
        MediaSourceKind, MediaStreamOptionDto, MediaSubtitleOptionDto,
    };
    use vortex_domain::DownloadId;
    use vortex_error::TraceId;
    use vortex_ipc::{PROTOCOL_VERSION, proto, serve_ipc_stream};
    use vortex_observability::ExposeSecret;

    use super::common::{
        RecordingByteSource, build_test_app_and_bus, make_env, read_env, write_env,
    };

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
                duration_secs: Some(vortex_error::SafeJsUint::from(312_u32)),
                uploader: Some("Vortex Channel".to_owned()),
                thumbnail_url: Some("https://i.ytimg.com/vi/dQw4w9WgXcQ/hqdefault.jpg".to_owned()),
                is_playlist: false,
                playlist_count: 0,
                playlist_title: None,
                playlist_entries: Vec::new(),
                options: vec![
                    MediaStreamOptionDto {
                        format_id: "split-315+140".to_owned(),
                        label: "2160p60 4K".to_owned(),
                        container: "mp4".to_owned(),
                        approx_size_bytes: Some(vortex_error::SafeJsUint::from(420_000_000_u32)),
                        audio_only: false,
                        height: Some(2160),
                        fps: Some(60),
                    },
                    MediaStreamOptionDto {
                        format_id: "split-299+140".to_owned(),
                        label: "1080p60".to_owned(),
                        container: "mp4".to_owned(),
                        approx_size_bytes: Some(vortex_error::SafeJsUint::from(120_000_000_u32)),
                        audio_only: false,
                        height: Some(1080),
                        fps: Some(60),
                    },
                    MediaStreamOptionDto {
                        format_id: "audio-mp3-251".to_owned(),
                        label: "Audio MP3".to_owned(),
                        container: "mp3".to_owned(),
                        approx_size_bytes: Some(vortex_error::SafeJsUint::from(8_000_000_u32)),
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

    async fn send_and_recv(
        io: &mut tokio::io::DuplexStream,
        body: proto::envelope::Body,
    ) -> proto::Envelope {
        let env = make_env(&TraceId::new().to_string(), body);
        write_env(io, &env).await.unwrap();
        read_env(io).await.unwrap()
    }

    #[tokio::test]
    async fn ipc_server_wires_media_inspect_download_detected_and_language_sync() {
        let temp_dir_guard = tempfile::tempdir().unwrap();
        let recorded = Arc::new(Mutex::new(RecordedMediaCalls::default()));
        let media_port: Arc<dyn MediaEnginePort> = Arc::new(StubMediaEngine {
            calls: Arc::clone(&recorded),
        });
        let (app, bus) = build_test_app_and_bus(
            temp_dir_guard.path(),
            Arc::new(RecordingByteSource::new()),
            media_port,
            Vec::new(),
            64,
        );
        let mut bus_rx = bus.subscribe();

        let (mut client_io, server_io) = tokio::io::duplex(256 * 1024);
        let cancel = CancellationToken::new();
        let bus_dyn: Arc<dyn EventBus> = bus.clone();
        let srv = tokio::spawn(serve_ipc_stream(
            server_io,
            Arc::clone(&app),
            bus_dyn,
            cancel.clone(),
        ));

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

        let ar_cfg = AppConfig {
            language: "ar".to_owned(),
            ..AppConfig::default()
        };
        bus.publish(AppEvent::ConfigChanged(Arc::new(ar_cfg)));
        let push_env = read_env(&mut client_io).await.unwrap();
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
    }
}
