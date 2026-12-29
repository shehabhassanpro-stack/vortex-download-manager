//! Criterion benchmark for hot-path URL, JSONL, fragment, and Windows-path redaction (`P0-T16`, `C5-021`).

#![forbid(unsafe_code)]
#![allow(missing_docs)]

use criterion::{Criterion, black_box, criterion_group, criterion_main};
use vortex_bench::{SAMPLE_SIGNED_URL, SAMPLE_WINDOWS_USER_PATH};
use vortex_observability::{
    RedactedUrl, might_contain_unredacted_secret, redact_sensitive_text, sanitize_path_for_export,
};

const CLEAN_JSONL_LINE: &str = r#"{"timestamp":"2026-11-25T22:00:00Z","level":"INFO","target":"vortex_engine::scheduler","fields":{"message":"Segment completed","bytes":262144}}"#;
const TAINTED_JSONL_LINE: &str = r#"{"timestamp":"2026-11-25T22:00:00Z","level":"WARN","target":"vortex_net","fields":{"message":"Redirect failed for https://cdn.example.com/file.bin?token=secret123#access_token=frag","authorization":"Bearer supersecret"}}"#;

fn bench_redaction_hot_paths(c: &mut Criterion) {
    let mut group = c.benchmark_group("observability");
    group.bench_function("redacted_url_display_with_fragment", |b| {
        b.iter(|| {
            let redacted = RedactedUrl::parse(black_box(SAMPLE_SIGNED_URL));
            black_box(redacted.to_string())
        });
    });
    group.bench_function("clean_jsonl_zero_alloc_fast_path_check", |b| {
        b.iter(|| {
            let dirty = might_contain_unredacted_secret(black_box(CLEAN_JSONL_LINE.as_bytes()));
            debug_assert!(!dirty);
            black_box(dirty)
        });
    });
    group.bench_function("redact_clean_jsonl_fast_path", |b| {
        b.iter(|| black_box(redact_sensitive_text(black_box(CLEAN_JSONL_LINE))));
    });
    group.bench_function("redact_tainted_jsonl_ast", |b| {
        b.iter(|| black_box(redact_sensitive_text(black_box(TAINTED_JSONL_LINE))));
    });
    group.bench_function("sanitize_windows_path_for_export", |b| {
        b.iter(|| {
            black_box(sanitize_path_for_export(
                black_box(SAMPLE_WINDOWS_USER_PATH),
                Some(r"C:\Users\alice"),
            ))
        });
    });
    group.finish();
}

criterion_group!(benches, bench_redaction_hot_paths);
criterion_main!(benches);
