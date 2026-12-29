//! Criterion micro-benchmarks for `vortex-ipc` framing + Channel A JSON bridge and
//! `vortex-io` `4 KiB`-aligned `AlignedSlabPool` checkout/freeze/return cycles (`C5-021`, `W5-G07`).

#![forbid(unsafe_code)]
#![allow(missing_docs)]

use std::collections::BTreeMap;

use criterion::{Criterion, black_box, criterion_group, criterion_main};
use vortex_error::TraceId;
use vortex_io::AlignedSlabPool;
use vortex_ipc::{
    MAX_PIPE_FRAME_BYTES, PROTOCOL_VERSION, decode_frame, encode_frame,
    json_bytes_to_proto_envelope, proto, proto_envelope_to_json_bytes,
};

fn sample_handoff_envelope() -> proto::Envelope {
    let mut headers = BTreeMap::new();
    headers.insert("Accept-Language".to_owned(), "en-US,en;q=0.9".to_owned());
    proto::Envelope {
        protocol_version: PROTOCOL_VERSION,
        message_id: TraceId::new().to_string(),
        reply_to: String::new(),
        trace_id: TraceId::new().to_string(),
        timestamp_ms: 1_764_000_000_000,
        body: Some(proto::envelope::Body::DownloadHandoff(
            proto::DownloadHandoff {
                url: "https://cdn.example.com/releases/vortex-1.0.iso".to_owned(),
                final_url: "https://edge04.cdn.example.com/releases/vortex-1.0.iso".to_owned(),
                referrer: "https://vortex-dm.org/download".to_owned(),
                suggested_name: "vortex-1.0.iso".to_owned(),
                mime_type: "application/octet-stream".to_owned(),
                size_bytes: Some(2_147_483_648),
                user_agent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Brave/1.0".to_owned(),
                cookies: "session=opaque_token".to_owned(),
                headers,
                incognito: false,
                source: "determining-filename".to_owned(),
                auto_start: false,
                top_level_site: "https://vortex-dm.org".to_owned(),
            },
        )),
    }
}

fn bench_ipc_framing_and_json_bridge(c: &mut Criterion) {
    let env = sample_handoff_envelope();
    let json_wire = proto_envelope_to_json_bytes(&env).ok();

    let mut group = c.benchmark_group("ipc");
    group.bench_function("proto_length_delimited_frame_roundtrip", |b| {
        b.iter(|| {
            if let Ok(framed) = encode_frame(black_box(&env), MAX_PIPE_FRAME_BYTES) {
                let decoded = decode_frame(black_box(&framed), MAX_PIPE_FRAME_BYTES);
                black_box(decoded.is_ok());
            }
        });
    });
    if let Some(wire) = json_wire {
        group.bench_function("channel_a_json_bridge_roundtrip", |b| {
            b.iter(|| {
                if let Ok(proto_env) = json_bytes_to_proto_envelope(black_box(wire.as_slice())) {
                    let reencoded = proto_envelope_to_json_bytes(black_box(&proto_env));
                    black_box(reencoded.map_or(0, |z| z.len()));
                }
            });
        });
    }
    group.finish();
}

fn bench_aligned_slab_pool_cycle(c: &mut Criterion) {
    let pool = AlignedSlabPool::new(2 * 1024 * 1024, 16);
    let payload = vec![0xA5_u8; 64 * 1024];

    if let Some(mut warm) = pool.try_acquire_slab() {
        let _ = warm.try_append(&payload);
        drop(warm.freeze());
    }

    c.bench_function("io/aligned_slab_pool_4k_checkout_freeze_return", |b| {
        b.iter(|| {
            if let Some(mut slab) = pool.try_acquire_slab() {
                let appended = slab.try_append(black_box(&payload));
                debug_assert!(appended);
                let frozen = slab.freeze();
                black_box(frozen.len());
                drop(frozen);
            }
        });
    });
}

criterion_group!(
    benches,
    bench_ipc_framing_and_json_bridge,
    bench_aligned_slab_pool_cycle
);
criterion_main!(benches);
