//! Dedicated unit test suite for `worker::io_pipeline` (`C2-032`, `C2-037`, `C2-038`, `C2-043`).

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]
mod io_pipeline_unit_tests {
    use std::collections::{BTreeMap, VecDeque};
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex as SyncMutex, RwLock};
    use std::task::{Context, Poll};
    use std::time::Duration;

    use async_trait::async_trait;
    use bytes::{Bytes, BytesMut};
    use tokio::sync::{Mutex as AsyncMutex, Notify, Semaphore, mpsc};
    use tokio_util::sync::CancellationToken;
    use vortex_application::{
        AppResult, ByteSource, ByteStream, FileSink, ProbeOutcome, ResourceRequest,
        SidecarMetadata, TransportMetrics, WriteSlabMut, WriteSlabPort,
    };
    use vortex_domain::{
        ByteRange, DownloadId, FakeClock, HashAlgorithm, QueueId, SegmentMap, SegmentationPolicy,
        WorkerId,
    };
    use vortex_error::{ErrorCode, TraceId, VortexError};

    use super::super::{
        WorkerWriteQueue, read_chunk_paced_draining_writes, read_chunk_paced_with_cancel,
    };
    use crate::rate_limiter::HierarchicalRateLimiter;
    use crate::worker::env::{SharedWorkerEnv, WorkerReport};
    use crate::worker::{
        SLOW_LINK_FLUSH_MAX_NS, SLOW_LINK_FLUSH_MIN_BYTES, TOTAL_WRITE_PERMITS,
        WORKER_COALESCE_BYTES,
    };

    struct DummySource;
    #[async_trait]
    impl ByteSource for DummySource {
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
            _: ByteRange,
        ) -> AppResult<(Box<dyn ByteStream>, TransportMetrics)> {
            Err(VortexError::coded(
                ErrorCode::NetConnectionLost,
                req.trace_id,
                "unused",
            ))
        }
        fn report_slow_peer(&self, _: std::net::IpAddr) {}
        fn quarantine_slow_peer(&self, _: &str, _: std::net::IpAddr, _: Duration) {}
    }

    struct SelectiveFailSink {
        fail_offset: Option<u64>,
        delay_offset: Option<(u64, Duration)>,
        completed_offsets: SyncMutex<Vec<(u64, usize)>>,
    }

    impl SelectiveFailSink {
        fn new(fail_offset: Option<u64>, delay_offset: Option<(u64, Duration)>) -> Arc<Self> {
            Arc::new(Self {
                fail_offset,
                delay_offset,
                completed_offsets: SyncMutex::new(Vec::new()),
            })
        }
    }

    #[async_trait]
    impl FileSink for SelectiveFailSink {
        async fn prepare(&self, _: Option<u64>, _: TraceId) -> AppResult<bool> {
            Ok(true)
        }
        async fn truncate_to_zero(&self, _: TraceId) -> AppResult<()> {
            Ok(())
        }
        async fn write_at(&self, offset: u64, data: Bytes, trace_id: TraceId) -> AppResult<()> {
            if let Some((target, delay)) = self.delay_offset
                && offset == target
            {
                tokio::time::sleep(delay).await;
            }
            if self.fail_offset == Some(offset) {
                return Err(VortexError::coded(
                    ErrorCode::DiskInsufficientSpace,
                    trace_id,
                    format!("selective ENOSPC at offset {offset}"),
                ));
            }
            self.completed_offsets
                .lock()
                .unwrap()
                .push((offset, data.len()));
            Ok(())
        }
        async fn read_at(&self, _: u64, _: usize, _: TraceId) -> AppResult<Bytes> {
            Ok(Bytes::new())
        }
        async fn flush_durable(&self, _: &SidecarMetadata, _: TraceId) -> AppResult<()> {
            Ok(())
        }
        async fn flush_durable_concurrent(&self, _: &SidecarMetadata, _: TraceId) -> AppResult<()> {
            Ok(())
        }
        async fn verify_hash(&self, _: HashAlgorithm, _: TraceId) -> AppResult<String> {
            Ok(String::new())
        }
        async fn finalize(&self, _: &std::path::Path, _: TraceId) -> AppResult<u64> {
            Ok(0)
        }
        fn write_syscall_count(&self) -> u64 {
            0
        }
        fn total_bytes_written(&self) -> u64 {
            0
        }
    }

    struct MockSlab {
        buf: BytesMut,
        cap: usize,
    }
    impl WriteSlabMut for MockSlab {
        fn capacity(&self) -> usize {
            self.cap
        }
        fn len(&self) -> usize {
            self.buf.len()
        }
        fn try_append(&mut self, src: &[u8]) -> bool {
            if self.buf.len().saturating_add(src.len()) > self.cap {
                return false;
            }
            self.buf.extend_from_slice(src);
            true
        }
        fn truncate(&mut self, new_len: usize) {
            self.buf.truncate(new_len);
        }
        fn clear(&mut self) {
            self.buf.clear();
        }
        fn freeze(self: Box<Self>) -> Bytes {
            self.buf.freeze()
        }
    }

    struct MockSlabPort {
        cap: usize,
        acquires: AtomicU64,
    }
    #[async_trait]
    impl WriteSlabPort for MockSlabPort {
        fn slab_bytes(&self) -> usize {
            self.cap
        }
        fn total_budget_bytes(&self) -> usize {
            self.cap * 4
        }
        fn available_slabs(&self) -> usize {
            4
        }
        async fn acquire_slab(
            &self,
            _: &CancellationToken,
            _: TraceId,
        ) -> AppResult<Box<dyn WriteSlabMut>> {
            self.acquires.fetch_add(1, Ordering::SeqCst);
            Ok(Box::new(MockSlab {
                buf: BytesMut::with_capacity(self.cap),
                cap: self.cap,
            }))
        }
    }

    struct GatedChunkStream {
        chunks: VecDeque<AppResult<Bytes>>,
        gate: Option<Arc<Notify>>,
        wait: Option<Pin<Box<dyn std::future::Future<Output = ()> + Send>>>,
    }

    impl ByteStream for GatedChunkStream {
        fn poll_next_chunk(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<AppResult<Option<Bytes>>> {
            let this = self.as_mut().get_mut();
            if let Some(gate) = this.gate.clone() {
                let fut = this.wait.get_or_insert_with(|| {
                    Box::pin(async move {
                        gate.notified().await;
                    })
                });
                if fut.as_mut().poll(cx).is_pending() {
                    return Poll::Pending;
                }
                this.gate = None;
                this.wait = None;
            }
            Poll::Ready(match this.chunks.pop_front() {
                Some(Ok(b)) => Ok(Some(b)),
                Some(Err(e)) => Err(e),
                None => Ok(None),
            })
        }
        fn transport_metrics(&self) -> TransportMetrics {
            TransportMetrics::default()
        }
        fn set_stop_offset(&self, _: u64) {}
    }

    fn build_env(
        sink: Arc<dyn FileSink>,
        slab_port: Option<Arc<dyn WriteSlabPort>>,
        rate_limit_bps: Option<u64>,
        seg_map: SegmentMap,
        trace: TraceId,
    ) -> (
        SharedWorkerEnv,
        mpsc::Receiver<WorkerReport>,
        Arc<FakeClock>,
    ) {
        let clock = Arc::new(FakeClock::new(5_000));
        let (report_tx, report_rx) = mpsc::channel(32);
        let dl_id = DownloadId::new();
        let env = SharedWorkerEnv {
            req: ResourceRequest::new(dl_id, "https://pipe.example/file.bin", trace),
            byte_source: Arc::new(DummySource),
            sink,
            slab_port,
            write_permits: Arc::new(Semaphore::new(TOTAL_WRITE_PERMITS)),
            shared_map: Arc::new(AsyncMutex::new(seg_map)),
            work_notify: Arc::new(Notify::new()),
            report_tx,
            cancel: CancellationToken::new(),
            preopened_holder: Arc::new(AsyncMutex::new(None)),
            first_stream_taken: Arc::new(AtomicBool::new(false)),
            probe_stop_offset: Arc::new(AtomicU64::new(u64::MAX)),
            session_live_bytes: Arc::new(AtomicU64::new(0)),
            worker_one_live_bytes: Arc::new(AtomicU64::new(0)),
            target_workers_atomic: Arc::new(AtomicU16::new(1)),
            active_worker_count: Arc::new(AtomicU16::new(1)),
            active_prefetch_count: Arc::new(AtomicU16::new(0)),
            effective_hard_cap: Arc::new(AtomicU16::new(4)),
            hard_cap_single_stream: Arc::new(AtomicBool::new(false)),
            active_hedges: Arc::new(SyncMutex::new(BTreeMap::new())),
            rate_limiter: Arc::new(HierarchicalRateLimiter::new(rate_limit_bps, clock.clone())),
            queue_id: Arc::new(RwLock::new(QueueId::main_queue())),
            download_id: dl_id,
            clock: clock.clone(),
            supports_range: true,
            known_total: Some(8 * 1024 * 1024),
            trace_id: trace,
        };
        (env, report_rx, clock)
    }

    #[tokio::test]
    async fn worker_write_queue_aborts_inflight_1_on_inflight_0_failure_with_zero_hole() {
        let trace = TraceId::new();
        let wid = WorkerId::new(1);
        let mut map = SegmentMap::new(Some(8 * 1024 * 1024));
        let _ = SegmentationPolicy::acquire_next_lease_with_span(
            &mut map,
            wid,
            4 * 1024 * 1024,
            2_000_000.0,
            0.02,
            true,
        );
        // Offset 0 fails after 30ms; offset 2 MiB would succeed cleanly!
        let sink = SelectiveFailSink::new(Some(0), Some((0, Duration::from_millis(30))));
        let (env, mut rx, _) = build_env(sink, None, None, map, trace);

        let mut q = WorkerWriteQueue::new();
        let cancel = CancellationToken::new();
        q.append_staged(&vec![0x11_u8; 64 * 1024], &cancel, &env)
            .await
            .unwrap();
        q.enqueue(wid, 0, 1_000_000.0, true, &env).await.unwrap();
        q.append_staged(&vec![0x22_u8; 64 * 1024], &cancel, &env)
            .await
            .unwrap();
        q.enqueue(wid, 2 * 1024 * 1024, 1_000_000.0, true, &env)
            .await
            .unwrap();
        assert_eq!(q.inflight.len(), 2);

        let err = q.drain(wid, &env).await.unwrap_err();
        assert_eq!(err.code(), ErrorCode::DiskInsufficientSpace);

        // C2-032 / W2-T14: `SegmentMap.completed` MUST contain 0 bytes (ZERO [2 MiB..] hole!)
        assert_eq!(env.shared_map.lock().await.completed().total_bytes(), 0);
        assert!(
            rx.try_recv().is_err(),
            "no ChunkWritten may fire after inflight[0] failure"
        );

        // Subsequent enqueue on poisoned queue MUST fail closed cleanly
        let poison_err = q
            .enqueue(wid, 4 * 1024 * 1024, 1_000_000.0, true, &env)
            .await
            .unwrap_err();
        assert_eq!(poison_err.code(), ErrorCode::BugInternalIsolated);
    }

    #[tokio::test]
    async fn worker_write_queue_pooled_slab_pacing_truncation_and_capacity_overflow() {
        let trace = TraceId::new();
        let wid = WorkerId::new(1);
        let sink = SelectiveFailSink::new(None, None);
        let slab_port = Arc::new(MockSlabPort {
            cap: 512 * 1024,
            acquires: AtomicU64::new(0),
        });
        let (env, mut rx, _) = build_env(
            sink.clone(),
            Some(slab_port.clone()),
            None,
            SegmentMap::new(Some(4 * 1024 * 1024)),
            trace,
        );
        let cancel = CancellationToken::new();
        let mut q = WorkerWriteQueue::new();

        // Lazy acquisition: 0 acquires until first non-empty append
        q.append_staged(&[], &cancel, &env).await.unwrap();
        assert_eq!(slab_port.acquires.load(Ordering::SeqCst), 0);

        q.append_staged(&vec![0xAB_u8; SLOW_LINK_FLUSH_MIN_BYTES], &cancel, &env)
            .await
            .unwrap();
        assert_eq!(slab_port.acquires.load(Ordering::SeqCst), 1);
        assert_eq!(q.staged_len(), SLOW_LINK_FLUSH_MIN_BYTES);

        // Monotonic clock pacing: before SLOW_LINK_FLUSH_MAX_NS -> false; at/after -> true
        assert!(!q.should_flush(
            false,
            1_000_000_000,
            1_000_000_000 + SLOW_LINK_FLUSH_MAX_NS - 1
        ));
        assert!(q.should_flush(false, 1_000_000_000, 1_000_000_000 + SLOW_LINK_FLUSH_MAX_NS));
        assert!(q.should_flush(true, 1_000_000_000, 1_000_000_000));

        // Exceeding pooled slab capacity returns BugInternalIsolated
        let overflow_err = q
            .append_staged(&vec![0xCD_u8; 400 * 1024], &cancel, &env)
            .await
            .unwrap_err();
        assert_eq!(overflow_err.code(), ErrorCode::BugInternalIsolated);

        // Truncate and flush cleanly via pooled freeze()
        q.truncate_staged(65_536);
        assert_eq!(q.staged_len(), 65_536);
        q.enqueue(wid, 0, 1_500_000.0, false, &env).await.unwrap();
        q.drain(wid, &env).await.unwrap();
        assert_eq!(
            sink.completed_offsets.lock().unwrap().as_slice(),
            &[(0, 65_536)]
        );
        assert!(matches!(
            rx.try_recv(),
            Ok(WorkerReport::ChunkWritten {
                worker_id,
                range,
                ..
            }) if worker_id == wid && range.start() == 0 && range.end() == 65_536
        ));
        const {
            assert!(WORKER_COALESCE_BYTES >= SLOW_LINK_FLUSH_MIN_BYTES);
        }
    }

    #[tokio::test]
    async fn read_chunk_paced_draining_writes_commits_inflight_during_socket_wait_and_refunds_on_cancel()
     {
        let trace = TraceId::new();
        let wid = WorkerId::new(1);
        let sink = SelectiveFailSink::new(None, None);
        // 256 KiB/s global rate limit -> burst capacity = 64 KiB
        let (env, mut rx, _) = build_env(
            sink,
            None,
            Some(256 * 1024),
            SegmentMap::new(Some(4 * 1024 * 1024)),
            trace,
        );
        let cancel = CancellationToken::new();
        let mut q = WorkerWriteQueue::new();
        q.append_staged(&vec![0x55_u8; 32 * 1024], &cancel, &env)
            .await
            .unwrap();
        q.enqueue(wid, 0, 500_000.0, false, &env).await.unwrap();
        assert_eq!(q.inflight.len(), 1);

        // Socket blocks on `gate` while in-flight write completes -> `read_chunk_paced_draining_writes`
        // MUST drain `inflight[0]` BEFORE socket yields!
        let gate = Arc::new(Notify::new());
        let gate_trigger = Arc::clone(&gate);
        let mut stream = GatedChunkStream {
            chunks: VecDeque::from(vec![Ok(Bytes::from(vec![0x77_u8; 16 * 1024]))]),
            gate: Some(gate),
            wait: None,
        };
        let rx_wait = tokio::spawn(async move {
            let rep = rx.recv().await.unwrap();
            gate_trigger.notify_one();
            rep
        });

        let mut last_len = 16_384_u64;
        let chunk = read_chunk_paced_draining_writes(
            wid,
            &mut stream,
            &mut last_len,
            Some(64 * 1024),
            &mut q,
            &env,
            &cancel,
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap();
        assert_eq!(chunk.len(), 16 * 1024);
        assert!(
            q.inflight.is_empty(),
            "inflight write must have drained while waiting on socket"
        );
        assert!(matches!(
            rx_wait.await.unwrap(),
            WorkerReport::ChunkWritten { .. }
        ));

        // Cancel during read refunds 100% of acquired rate-limiter tokens via RAII RatePermitGuard!
        let mut blocked_stream = GatedChunkStream {
            chunks: VecDeque::new(),
            gate: Some(Arc::new(Notify::new())),
            wait: None,
        };
        let c2 = CancellationToken::new();
        let c2_trigger = c2.clone();
        tokio::spawn(async move {
            tokio::task::yield_now().await;
            c2_trigger.cancel();
        });
        let res = read_chunk_paced_with_cancel(
            &mut blocked_stream,
            &mut last_len,
            Some(48 * 1024),
            &env,
            &c2,
        )
        .await;
        assert!(res.is_none());
        // Remaining 48 KiB of the 64 KiB burst (after 16 KiB consumed) MUST STILL BE AVAILABLE!
        assert!(
            env.rate_limiter
                .try_acquire(&QueueId::main_queue(), env.download_id, 48 * 1024)
                .is_ok(),
            "C2-037: cancelled read must refund 100% of unused rate-limiter permit bytes"
        );
    }
}
