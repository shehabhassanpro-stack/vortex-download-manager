//! Unit tests for the modular `worker` subsystem (`P1.7-T07`, `P1.8-T06`..`T08`, `R2-T05`).

#[cfg(test)]
mod worker_unit_tests {
    use std::collections::{BTreeMap, VecDeque};
    use std::net::{IpAddr, Ipv4Addr};
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex as SyncMutex};
    use std::task::{Context, Poll};
    use std::time::Duration;

    use bytes::{Bytes, BytesMut};
    use tokio::sync::{Mutex as AsyncMutex, Notify, Semaphore, mpsc};
    use tokio_util::sync::CancellationToken;
    use vortex_application::{
        AppResult, ByteSource, ByteStream, ByteStreamExt, FileSink, ProbeOutcome, ResourceRequest,
        TransportMetrics,
    };
    use vortex_domain::{
        ByteRange, RttEwma, SegmentMap, SegmentationPolicy, WindowedMinFilter, WorkerId,
    };
    use vortex_error::{ErrorCode, TraceId, VortexError};

    use super::super::checkpoint::resolve_checkpoint_join;
    use super::super::endgame::{EndGameHedgeState, run_hedged_race_worker};
    use super::super::env::{SharedWorkerEnv, WorkerReport};
    use super::super::io_pipeline::{drain_inflight_writes, enqueue_coalesced_slab};
    use super::super::prefetch::{PrefetchedStreamHandle, fail_worker_cleanly};
    use super::super::range_loop::run_worker_loop;
    use super::super::scaling::try_claim_retirement_slot;
    use super::super::space_guard::compute_jittered_backoff;
    use super::super::tracker::{
        LIVE_BYTES_BATCH_THRESHOLD, WorkerLiveTracker, compute_median_speed, update_rtt_bounds,
    };
    use super::super::unbounded::SinglePrefixStream;
    use super::super::{TOTAL_WRITE_PERMITS, WORKER_COALESCE_BYTES};

    struct DummyStopStream {
        stop_seen: Arc<AtomicU64>,
        tail: Option<Bytes>,
    }

    impl ByteStream for DummyStopStream {
        fn poll_next_chunk(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<AppResult<Option<Bytes>>> {
            Poll::Ready(Ok(self.tail.take()))
        }

        fn transport_metrics(&self) -> TransportMetrics {
            TransportMetrics {
                rtt_us: Some(15_000),
                min_rtt_us: Some(12_000),
                is_proxied: false,
                reused_connection: true,
                is_http2: true,
                remote_ip: None,
            }
        }

        fn set_stop_offset(&self, stop_offset: u64) {
            self.stop_seen.store(stop_offset, Ordering::Release);
        }
    }

    #[tokio::test]
    async fn helper_telemetry_prefix_stream_and_backoff_cover_all_edge_branches() {
        // 1. WorkerLiveTracker lifecycle (monotonic seqlock + 64B alignment)
        assert!(std::mem::align_of::<WorkerLiveTracker>() >= 64);
        let tracker = WorkerLiveTracker::default();
        assert!(tracker.snapshot_at_mono_ns(1_000_000_000).is_none());
        tracker.reset_lease(0, 2_097_152, 1_000_000_000);
        tracker.record_bytes(1_048_576, 1_048_576, 2_000_000_000);
        let snap = tracker.snapshot_at_mono_ns(2_000_000_000).unwrap();
        assert_eq!(snap.cursor, 1_048_576);
        assert_eq!(snap.lease_end, 2_097_152);
        assert!(snap.speed_bps > 500_000.0);
        tracker.clear_lease();
        assert!(tracker.snapshot_at_mono_ns(3_000_000_000).is_none());

        // 2. Median speed & RTT bounds (`WindowedMinFilter` + `RttEwma`)
        let mut speeds = BTreeMap::new();
        assert!(compute_median_speed(&speeds).abs() < f64::EPSILON);
        speeds.insert(WorkerId::new(1), 4_000_000.0);
        speeds.insert(WorkerId::new(2), 1_000_000.0);
        speeds.insert(WorkerId::new(3), 8_000_000.0);
        assert!((compute_median_speed(&speeds) - 4_000_000.0).abs() < 1.0);

        let mut latest = None;
        let mut min_filter = WindowedMinFilter::default();
        let mut rtt_ewma = RttEwma::default();
        update_rtt_bounds(
            &mut latest,
            &mut min_filter,
            &mut rtt_ewma,
            Some(30_000),
            Some(20_000),
            1_000_000_000,
        );
        assert_eq!(latest, Some(30_000));
        assert_eq!(min_filter.current_min(), Some(20_000));
        update_rtt_bounds(
            &mut latest,
            &mut min_filter,
            &mut rtt_ewma,
            Some(15_000),
            None,
            2_000_000_000,
        );
        assert_eq!(latest, Some(26_250));
        assert_eq!(min_filter.current_min(), Some(15_000));

        // 3. SinglePrefixStream forwards prefix, tail, metrics, and `set_stop_offset`
        let stop_seen = Arc::new(AtomicU64::new(u64::MAX));
        let mut wrapped = SinglePrefixStream {
            prefix: Some(Bytes::from_static(b"head-")),
            inner: Box::new(DummyStopStream {
                stop_seen: Arc::clone(&stop_seen),
                tail: Some(Bytes::from_static(b"tail")),
            }),
        };
        wrapped.set_stop_offset(65_536);
        assert_eq!(stop_seen.load(Ordering::Acquire), 65_536);
        assert!(wrapped.transport_metrics().is_http2);
        assert_eq!(
            wrapped.next_chunk().await.unwrap(),
            Some(Bytes::from_static(b"head-"))
        );
        assert_eq!(
            wrapped.next_chunk().await.unwrap(),
            Some(Bytes::from_static(b"tail"))
        );
        assert_eq!(wrapped.next_chunk().await.unwrap(), None);

        // 4. Backoff respects explicit `Retry-After` and draws uniformly across `[50, cap]` (`C3-017`)
        assert_eq!(compute_jittered_backoff(1, Some(4_200), 99), 4_200);
        assert_eq!(compute_jittered_backoff(1, Some(10), 99), 50);
        let j = compute_jittered_backoff(3, None, 12345);
        assert!((50..=4_000).contains(&j));
        let mut floor_hits = 0_usize;
        for seed in 0_u64..10_000 {
            let draw = compute_jittered_backoff(0, None, seed);
            assert!((50..=500).contains(&draw));
            if draw == 50 {
                floor_hits += 1;
            }
        }
        // Uniform over 451 outcomes expects ~22 hits (old `.max(50)` bug spiked to ~1,018 hits!).
        assert!(
            floor_hits < 80,
            "backoff jitter must be uniform over [50, 500] without floor spike (got {floor_hits})"
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn build_test_worker_env(
        url: &str,
        fail_open: bool,
        fail_write: bool,
        seg_map: SegmentMap,
        preopened: Option<Box<dyn ByteStream>>,
        supports_range: bool,
        known_total: Option<u64>,
        cancel: CancellationToken,
        trace: TraceId,
    ) -> (SharedWorkerEnv, mpsc::Receiver<WorkerReport>) {
        let (report_tx, report_rx) = mpsc::channel(16);
        let env = SharedWorkerEnv {
            req: ResourceRequest::new(vortex_domain::DownloadId::new(), url, trace),
            byte_source: Arc::new(FailingOrShortSource { fail_open }),
            sink: Arc::new(NoopSink { fail_write }),
            slab_port: None,
            write_permits: Arc::new(Semaphore::new(TOTAL_WRITE_PERMITS)),
            shared_map: Arc::new(AsyncMutex::new(seg_map)),
            work_notify: Arc::new(Notify::new()),
            report_tx,
            cancel,
            preopened_holder: Arc::new(AsyncMutex::new(preopened)),
            first_stream_taken: Arc::new(AtomicBool::new(false)),
            probe_stop_offset: Arc::new(AtomicU64::new(u64::MAX)),
            session_live_bytes: Arc::new(AtomicU64::new(0)),
            worker_one_live_bytes: Arc::new(AtomicU64::new(0)),
            target_workers_atomic: Arc::new(AtomicU16::new(2)),
            active_worker_count: Arc::new(AtomicU16::new(2)),
            active_prefetch_count: Arc::new(AtomicU16::new(0)),
            effective_hard_cap: Arc::new(AtomicU16::new(2)),
            hard_cap_single_stream: Arc::new(AtomicBool::new(false)),
            active_hedges: Arc::new(SyncMutex::new(BTreeMap::new())),
            rate_limiter: Arc::new(crate::rate_limiter::HierarchicalRateLimiter::new(
                None,
                Arc::new(vortex_domain::FakeClock::new(1_000)),
            )),
            queue_id: Arc::new(std::sync::RwLock::new(vortex_domain::QueueId::main_queue())),
            download_id: vortex_domain::DownloadId::new(),
            clock: Arc::new(vortex_domain::FakeClock::new(1_000)),
            supports_range,
            known_total,
            trace_id: trace,
        };
        (env, report_rx)
    }

    #[tokio::test]
    async fn phase_1_8_checkpoint_join_and_tracker_rtt_edges() {
        let tracker = WorkerLiveTracker::default();
        tracker.record_rtt(Some(28_000), Some(20_000));
        tracker.record_rtt(Some(24_000), Some(18_000));
        assert_eq!(tracker.rtt_snapshot(), (Some(24_000), Some(18_000)));

        let trace = TraceId::new();
        assert!(resolve_checkpoint_join(Ok(Ok(0_u64)), trace).is_ok());
        assert!(
            resolve_checkpoint_join(
                Ok(Err(VortexError::coded(
                    ErrorCode::DiskInsufficientSpace,
                    trace,
                    "enospc",
                ))),
                trace,
            )
            .is_err()
        );
        let aborted_handle: tokio::task::JoinHandle<AppResult<u64>> = tokio::spawn(async {
            tokio::time::sleep(Duration::from_secs(10)).await;
            Ok(0_u64)
        });
        aborted_handle.abort();
        assert!(resolve_checkpoint_join(aborted_handle.await, trace).is_err());
    }

    #[tokio::test]
    async fn phase_1_8_prefetch_rollback_and_closed_semaphore_edges() {
        let trace = TraceId::new();
        let tracker = WorkerLiveTracker::default();
        let mut seg_map = SegmentMap::new(Some(16 * 1024 * 1024));
        let wid = WorkerId::new(2);
        let _ = SegmentationPolicy::acquire_next_lease_with_span(
            &mut seg_map,
            wid,
            4 * 1024 * 1024,
            2_000_000.0,
            0.02,
            true,
        );
        let pf_range = SegmentationPolicy::advance_active_lease(
            &mut seg_map,
            wid,
            4 * 1024 * 1024,
            2_000_000.0,
        )
        .unwrap();
        let (test_env, mut rrx) = build_test_worker_env(
            "http://127.0.0.1/x",
            true,
            false,
            seg_map,
            None,
            true,
            Some(16 * 1024 * 1024),
            CancellationToken::new(),
            trace,
        );
        let pf_handle = PrefetchedStreamHandle::new(
            tokio::spawn(async {
                tokio::time::sleep(Duration::from_secs(10)).await;
                Err(VortexError::coded(
                    ErrorCode::NetConnectionLost,
                    TraceId::new(),
                    "never",
                ))
            }),
            None,
        );
        let mut pf_opt = Some((pf_range, pf_handle));
        let mut inflight = VecDeque::new();
        let mut slab = BytesMut::from(&b"hello-world"[..]);
        enqueue_coalesced_slab(
            wid,
            0,
            &mut slab,
            1_000_000.0,
            true,
            &mut inflight,
            &test_env,
        )
        .await
        .unwrap();
        fail_worker_cleanly(
            wid,
            VortexError::coded(ErrorCode::NetConnectionLost, trace, "simulated fail"),
            &mut pf_opt,
            &mut inflight,
            &tracker,
            &test_env,
        )
        .await;
        assert!(pf_opt.is_none());
        assert!(inflight.is_empty());
        assert_eq!(
            test_env
                .shared_map
                .lock()
                .await
                .active_segments()
                .first()
                .unwrap()
                .active_lease_end(),
            4 * 1024 * 1024
        );
        assert!(matches!(
            rrx.try_recv(),
            Ok(WorkerReport::ChunkWritten {
                worker_id,
                range,
                ..
            }) if worker_id == wid && range.start() == 0 && range.end() == 11
        ));
        assert!(matches!(
            rrx.try_recv(),
            Ok(WorkerReport::WorkerError {
                worker_id,
                ref error,
            }) if worker_id == wid && error.code() == ErrorCode::NetConnectionLost
        ));
    }

    #[tokio::test]
    async fn enqueue_coalesced_slab_handles_empty_buf_and_closed_semaphore() {
        let trace = TraceId::new();
        let wid = WorkerId::new(2);
        let (test_env, _rrx) = build_test_worker_env(
            "http://127.0.0.1/sem",
            true,
            false,
            SegmentMap::new(Some(16 * 1024 * 1024)),
            None,
            true,
            Some(16 * 1024 * 1024),
            CancellationToken::new(),
            trace,
        );
        let mut inflight = VecDeque::new();
        let mut empty_slab = BytesMut::new();
        enqueue_coalesced_slab(
            wid,
            0,
            &mut empty_slab,
            1_000_000.0,
            false,
            &mut inflight,
            &test_env,
        )
        .await
        .unwrap();
        test_env.write_permits.close();
        let mut blocked_slab = BytesMut::from(&b"fail-sem"[..]);
        assert!(
            enqueue_coalesced_slab(
                wid,
                0,
                &mut blocked_slab,
                1_000_000.0,
                false,
                &mut inflight,
                &test_env
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn async_write_pipeline_and_unknown_size_worker_propagate_disk_and_cancel_paths() {
        let trace = TraceId::new();
        let wid = WorkerId::new(1);
        let preopened: Box<dyn ByteStream> = Box::new(DummyStopStream {
            stop_seen: Arc::new(AtomicU64::new(u64::MAX)),
            tail: Some(Bytes::from(vec![9_u8; WORKER_COALESCE_BYTES])),
        });
        let (failing_env, mut rrx) = build_test_worker_env(
            "http://127.0.0.1/diskfail",
            true,
            true,
            SegmentMap::new(None),
            Some(preopened),
            false,
            None,
            CancellationToken::new(),
            trace,
        );
        failing_env
            .target_workers_atomic
            .store(1, Ordering::Release);
        failing_env.active_worker_count.store(1, Ordering::Release);

        let mut inflight = VecDeque::new();
        let mut s1 = BytesMut::from(&b"aaaa"[..]);
        let mut s2 = BytesMut::from(&b"bbbb"[..]);
        enqueue_coalesced_slab(wid, 0, &mut s1, 0.0, false, &mut inflight, &failing_env)
            .await
            .unwrap();
        enqueue_coalesced_slab(wid, 4, &mut s2, 0.0, false, &mut inflight, &failing_env)
            .await
            .unwrap();
        assert!(
            drain_inflight_writes(wid, &mut inflight, &failing_env)
                .await
                .is_err()
        );

        let tracker = Arc::new(WorkerLiveTracker::default());
        run_worker_loop(
            wid,
            failing_env.cancel.child_token(),
            Arc::clone(&tracker),
            failing_env.clone(),
        )
        .await;
        let mut saw_disk_err = false;
        while let Ok(rep) = rrx.try_recv() {
            if matches!(rep, WorkerReport::WorkerError { .. }) {
                saw_disk_err = true;
            }
        }
        assert!(saw_disk_err);

        run_worker_loop(
            WorkerId::new(2),
            failing_env.cancel.child_token(),
            Arc::clone(&tracker),
            failing_env.clone(),
        )
        .await;
        run_worker_loop(
            wid,
            failing_env.cancel.child_token(),
            Arc::clone(&tracker),
            failing_env.clone(),
        )
        .await;
        assert!(matches!(
            rrx.try_recv(),
            Ok(WorkerReport::WorkerExited {
                worker_id,
                retired_via_cas: false,
            }) if worker_id == WorkerId::new(2)
        ));
        assert!(matches!(
            rrx.try_recv(),
            Ok(WorkerReport::WorkerExited {
                worker_id,
                retired_via_cas: false,
            }) if worker_id == wid
        ));

        let mut retire_env = failing_env;
        retire_env.supports_range = true;
        retire_env.known_total = Some(16 * 1024 * 1024);
        retire_env.shared_map = Arc::new(AsyncMutex::new(SegmentMap::new(Some(16 * 1024 * 1024))));
        retire_env.target_workers_atomic = Arc::new(AtomicU16::new(2));
        retire_env.active_worker_count = Arc::new(AtomicU16::new(3));
        run_worker_loop(
            WorkerId::new(3),
            retire_env.cancel.child_token(),
            Arc::clone(&tracker),
            retire_env,
        )
        .await;
        assert!(matches!(
            rrx.try_recv(),
            Ok(WorkerReport::WorkerExited {
                retired_via_cas: true,
                ..
            })
        ));
    }

    struct FailingOrShortSource {
        fail_open: bool,
    }

    #[async_trait::async_trait]
    impl ByteSource for FailingOrShortSource {
        async fn probe_and_stream(&self, req: &ResourceRequest) -> AppResult<ProbeOutcome> {
            Err(VortexError::coded(
                ErrorCode::NetConnectionLost,
                req.trace_id,
                "unused",
            ))
        }

        async fn open_range(
            &self,
            req: &ResourceRequest,
            _range: ByteRange,
        ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
            if self.fail_open {
                return Err(VortexError::coded(
                    ErrorCode::NetConnectionLost,
                    req.trace_id,
                    "simulated hedge open error",
                ));
            }
            Ok((
                Box::new(DummyStopStream {
                    stop_seen: Arc::new(AtomicU64::new(u64::MAX)),
                    tail: Some(Bytes::from(vec![7_u8; 64])),
                }),
                TransportMetrics::default(),
            ))
        }

        fn report_slow_peer(&self, _ip: std::net::IpAddr) {}

        fn quarantine_slow_peer(&self, _scheme: &str, _ip: std::net::IpAddr, _ttl: Duration) {}
    }

    struct NoopSink {
        fail_write: bool,
    }

    #[async_trait::async_trait]
    impl FileSink for NoopSink {
        async fn prepare(&self, _total_size: Option<u64>, _trace_id: TraceId) -> AppResult<bool> {
            Ok(true)
        }
        async fn truncate_to_zero(&self, _trace_id: TraceId) -> AppResult<()> {
            Ok(())
        }
        async fn write_at(&self, _offset: u64, _data: Bytes, trace_id: TraceId) -> AppResult<()> {
            if self.fail_write {
                return Err(VortexError::coded(
                    ErrorCode::DiskInsufficientSpace,
                    trace_id,
                    "simulated async write ENOSPC",
                ));
            }
            Ok(())
        }
        async fn read_at(&self, _offset: u64, _len: usize, _trace_id: TraceId) -> AppResult<Bytes> {
            Ok(Bytes::new())
        }
        async fn flush_durable(
            &self,
            _sidecar: &vortex_application::SidecarMetadata,
            _trace_id: TraceId,
        ) -> AppResult<()> {
            Ok(())
        }
        async fn flush_durable_concurrent(
            &self,
            _sidecar: &vortex_application::SidecarMetadata,
            _trace_id: TraceId,
        ) -> AppResult<()> {
            Ok(())
        }
        async fn verify_hash(
            &self,
            _algorithm: vortex_domain::HashAlgorithm,
            _trace_id: TraceId,
        ) -> AppResult<String> {
            Ok(String::new())
        }
        async fn finalize(
            &self,
            _final_path: &std::path::Path,
            _trace_id: TraceId,
        ) -> AppResult<u64> {
            Ok(0)
        }
    }

    #[tokio::test]
    async fn hedged_race_worker_handles_open_failure_cancel_and_short_eof_cleanly() {
        let trace = TraceId::new();
        let make_env = |fail_open: bool, cancel: CancellationToken| {
            build_test_worker_env(
                "http://127.0.0.1/test",
                fail_open,
                false,
                SegmentMap::new(Some(1024)),
                None,
                true,
                Some(1024),
                cancel,
                trace,
            )
        };

        let range = ByteRange::new(0, 512, trace).unwrap();

        // 1. Pre-cancelled token exits immediately with `succeeded: false`
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        let (env1, mut rx1) = make_env(false, cancelled.clone());
        let hedge1 = EndGameHedgeState::new(
            WorkerId::new(2),
            WorkerId::new(9),
            CancellationToken::new(),
            cancelled,
            range,
        );
        run_hedged_race_worker(hedge1, env1).await;
        assert!(matches!(
            rx1.recv().await,
            Some(WorkerReport::HedgeFinished {
                succeeded: false,
                ..
            })
        ));

        // 2. `open_range` failure emits `HedgeFinished { succeeded: false }`
        let (env2, mut rx2) = make_env(true, CancellationToken::new());
        let hedge2 = EndGameHedgeState::new(
            WorkerId::new(2),
            WorkerId::new(10),
            CancellationToken::new(),
            CancellationToken::new(),
            range,
        );
        run_hedged_race_worker(hedge2, env2).await;
        assert!(matches!(
            rx2.recv().await,
            Some(WorkerReport::HedgeFinished {
                succeeded: false,
                ..
            })
        ));

        // 3. Premature short EOF (`64 < 512`) flushes partial coalesced slab and emits `succeeded: false`
        let (env3, mut rx3) = make_env(false, CancellationToken::new());
        let victim_cancel3 = CancellationToken::new();
        let hedge3 = EndGameHedgeState::new(
            WorkerId::new(2),
            WorkerId::new(11),
            victim_cancel3.clone(),
            CancellationToken::new(),
            range,
        );
        run_hedged_race_worker(hedge3, env3).await;
        assert!(victim_cancel3.is_cancelled());
        let mut saw_finished = false;
        while let Some(ev) = rx3.recv().await {
            if matches!(
                ev,
                WorkerReport::HedgeFinished {
                    succeeded: false,
                    ..
                }
            ) {
                saw_finished = true;
            }
        }
        assert!(saw_finished);
    }

    #[test]
    fn r2_t05_seqlock_tracker_cas_retirement_and_endgame_single_write_invariants() {
        // 1. C2-022 / W2-T11 / C2-026: 64B cache-line alignment, exact +100ms monotonic EWMA,
        //    lock-free `fetch_min` RTT (`[12_000, 4_500, 18_000]` -> `4_500`), peer-IP EWMA reset,
        //    and `>= 64 KiB` local byte batching into `session_live_bytes`.
        assert!(std::mem::align_of::<WorkerLiveTracker>() >= 64);
        let tracker = WorkerLiveTracker::default();
        assert_eq!(tracker.rtt_snapshot(), (None, None));
        for rtt in [12_000_u64, 4_500, 18_000] {
            tracker.record_rtt(Some(rtt), None);
        }
        assert_eq!(tracker.rtt_snapshot(), (Some(18_000), Some(4_500)));

        tracker.reset_lease(0, 4 * 1024 * 1024, 1_000_000_000);
        tracker.record_bytes(100_000, 100_000, 1_100_000_000);
        let snap = tracker.snapshot_at_mono_ns(1_100_000_000).unwrap();
        assert_eq!(snap.cursor, 100_000);
        assert!((snap.speed_bps - 1_000_000.0).abs() < 1_000.0);

        // Peer IP switch resets EWMA cleanly (`C2-025`)
        tracker.record_peer_ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), 1_200_000_000);
        tracker.record_peer_ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 11)), 1_300_000_000);
        let after_switch = tracker.snapshot_at_mono_ns(1_300_000_000).unwrap();
        assert!(after_switch.speed_bps.abs() < f64::EPSILON);

        // Local byte batching only flushes shared atomic at >= 64 KiB (`C2-026`)
        let shared_bytes = AtomicU64::new(0);
        tracker.add_live_bytes(16_384, &shared_bytes);
        assert_eq!(shared_bytes.load(Ordering::Relaxed), 0);
        tracker.add_live_bytes(LIVE_BYTES_BATCH_THRESHOLD, &shared_bytes);
        assert_eq!(
            shared_bytes.load(Ordering::Relaxed),
            16_384 + LIVE_BYTES_BATCH_THRESHOLD
        );

        // 2. C2-021 / W2-R3-08: 16 simultaneous CAS retirements on `16 -> 15` retire strictly 1!
        let active = Arc::new(AtomicU16::new(16));
        let target = Arc::new(AtomicU16::new(15));
        let retired: usize = std::thread::scope(|s| {
            let handles: Vec<_> = (0..16)
                .map(|_| {
                    let a = Arc::clone(&active);
                    let t = Arc::clone(&target);
                    s.spawn(move || usize::from(try_claim_retirement_slot(&a, &t)))
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).sum()
        });
        assert_eq!(retired, 1);
        assert_eq!(active.load(Ordering::Acquire), 15);

        // 3. C2-016 / W2-R3-05: EndGameHedgeState single-write disjoint partition + victim cancel
        let trace = TraceId::new();
        let tail = ByteRange::new(15 * 1024 * 1024, 16 * 1024 * 1024, trace).unwrap();
        let victim_cancel = CancellationToken::new();
        let hedge_cancel = CancellationToken::new();
        let hedge = EndGameHedgeState::new(
            WorkerId::new(2),
            WorkerId::new(9),
            victim_cancel.clone(),
            hedge_cancel.clone(),
            tail,
        );
        // Victim writes first 256 KiB before hedge connects
        let v_end = 15 * 1024 * 1024 + 256 * 1024;
        assert_eq!(hedge.victim_claim_write(tail.start(), v_end), Some(v_end));
        assert!(!hedge_cancel.is_cancelled());
        // Hedge receives first byte -> takes over at exact `v_end` and cancels victim immediately!
        assert_eq!(hedge.hedge_try_takeover(), Some(v_end));
        assert!(victim_cancel.is_cancelled());
        // Any subsequent write attempt by victim past `v_end` is rejected (`None`) -> 0 overlap!
        assert_eq!(hedge.victim_claim_write(v_end, tail.end()), None);
    }

    #[test]
    fn w2_t11_c2_022_seqlock_multithreaded_tear_free_stress() {
        let tracker = Arc::new(WorkerLiveTracker::default());
        let done = Arc::new(AtomicBool::new(false));
        let lease_end: u64 = 16 * 1024 * 1024;
        tracker.reset_lease(0, lease_end, 1_000_000_000);

        std::thread::scope(|s| {
            let mut readers = Vec::new();
            for _ in 0..4 {
                let t = Arc::clone(&tracker);
                let d = Arc::clone(&done);
                readers.push(s.spawn(move || {
                    let mut observed = 0_u64;
                    while !d.load(Ordering::Acquire) {
                        if let Some(snap) = t.snapshot_at_mono_ns(50_000_000_000) {
                            assert!(
                                snap.cursor < snap.lease_end,
                                "torn seqlock cursor {} >= lease_end {}",
                                snap.cursor,
                                snap.lease_end
                            );
                            assert_eq!(snap.lease_end, lease_end);
                            assert!(snap.speed_bps.is_finite() && snap.speed_bps >= 0.0);
                            observed += 1;
                        }
                    }
                    observed
                }));
            }

            for i in 1_u64..=20_000 {
                let cur = (i * 512) % (lease_end - 1024);
                let now_ns = 1_000_000_000 + i * 2_000_000;
                if cur < 512 {
                    tracker.reset_lease(0, lease_end, now_ns);
                } else {
                    tracker.record_bytes(512, cur, now_ns);
                }
            }
            done.store(true, Ordering::Release);

            let total_snaps: u64 = readers.into_iter().map(|h| h.join().unwrap()).sum();
            assert!(total_snaps > 0, "readers must observe tear-free snapshots");
        });
    }
}
