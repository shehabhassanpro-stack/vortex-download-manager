//! Dedicated process-isolated integration test for the global panic hook (`C1-014`, `BP01 §4.1`).
//!
//! Verifies:
//! 1. `install_panic_hook` is idempotent (`Once`-guarded — installing twice writes 1 record/panic).
//! 2. Panic location, message, and backtrace scrub user paths (`<USERPROFILE>`) and secrets (`[REDACTED]`).
//! 3. Caught actor worker panics (`std::panic::catch_unwind` on worker threads) emit `0`
//!    `panic-flight-*.jsonl` files (preventing disk amplification under `panic = "unwind"`).
//! 4. Main/installer-thread panic writes a single bounded `panic-flight-latest.jsonl`.
//! 5. `panic-report.jsonl` rotates boundedly under `SizeRotatingFile` (`2 MiB x 2` archives).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(feature = "full")]

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::thread;

use vortex_observability::{FlightEvent, FlightRecorder, install_panic_hook};

fn list_panic_flight_files(log_dir: &Path) -> Vec<String> {
    fs::read_dir(log_dir)
        .unwrap()
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|name| name.starts_with("panic-flight-"))
        .collect()
}

fn assert_bounded_panic_report_rotation(log_dir: &Path) {
    let bulk_worker = thread::Builder::new()
        .name("vortex-actor-worker-rot".to_owned())
        .spawn(|| {
            let big_pad = "x".repeat(220 * 1024);
            for _ in 0..24 {
                let msg =
                    format!(r"bulk crash C:\Users\Alice\Downloads\a.zip?token=SECRET_99 {big_pad}");
                let _ = std::panic::catch_unwind(|| {
                    panic!("{msg}");
                });
            }
        })
        .unwrap();
    bulk_worker.join().unwrap();

    assert!(
        log_dir.join("panic-report.1.jsonl.gz").is_file(),
        "expected rotated panic-report.1.jsonl.gz once > 2 MiB written"
    );
    assert!(
        log_dir.join("panic-report.2.jsonl.gz").is_file(),
        "expected second rotated archive panic-report.2.jsonl.gz"
    );
    assert!(
        !log_dir.join("panic-report.3.jsonl.gz").exists(),
        "panic-report archives must stay bounded at 2 MiB x 2 archives"
    );
}

#[test]
fn panic_hook_redacts_paths_rotates_bounded_and_skips_worker_dump_amplification() {
    let tmp = tempfile::tempdir().unwrap();
    let log_dir = tmp.path().to_path_buf();

    let recorder = FlightRecorder::new(32, None);
    recorder.record(FlightEvent {
        timestamp: "2026-12-22T21:00:00Z".to_owned(),
        level: "ERROR".to_owned(),
        target: "vortex::actor".to_owned(),
        message: r"worker failed at C:\Users\Alice\Downloads\a.zip?token=FLIGHT_SECRET_77"
            .to_owned(),
        fields: BTreeMap::new(),
    });

    // Install twice to prove Once idempotency.
    install_panic_hook(recorder.clone(), log_dir.clone());
    install_panic_hook(recorder, log_dir.clone());

    // 1. Trigger a caught panic on a simulated actor worker thread.
    let worker_handle = thread::Builder::new()
        .name("vortex-actor-worker".to_owned())
        .spawn(|| {
            let caught = std::panic::catch_unwind(|| {
                panic!(
                    "{}",
                    r"failed at C:\Users\Alice\Downloads\a.zip?token=SECRET_99"
                );
            });
            assert!(caught.is_err());
        })
        .unwrap();
    worker_handle.join().unwrap();

    let report_path = log_dir.join("panic-report.jsonl");
    assert!(report_path.is_file(), "expected panic-report.jsonl");
    let worker_report = fs::read_to_string(&report_path).unwrap();
    assert_eq!(worker_report.lines().count(), 1);
    assert!(worker_report.contains(r"<USERPROFILE>\\Downloads\\a.zip"));
    assert!(worker_report.contains("[REDACTED]"));
    assert!(!worker_report.contains("Alice"));
    assert!(!worker_report.contains("SECRET_99"));
    assert!(
        list_panic_flight_files(&log_dir).is_empty(),
        "caught worker panic must emit 0 panic-flight-*.jsonl files"
    );

    // 2. Trigger a main/installer-thread panic hook invocation -> emits single bounded panic-flight-latest.jsonl.
    let main_caught = std::panic::catch_unwind(|| {
        panic!(
            "{}",
            r"fatal main crash at C:\Users\Alice\Downloads\a.zip?token=SECRET_99"
        );
    });
    assert!(main_caught.is_err());
    assert_eq!(
        list_panic_flight_files(&log_dir),
        vec!["panic-flight-latest.jsonl".to_owned()]
    );
    let flight_dump = fs::read_to_string(log_dir.join("panic-flight-latest.jsonl")).unwrap();
    assert!(!flight_dump.contains("Alice"));
    assert!(!flight_dump.contains("FLIGHT_SECRET_77"));

    // 3. Prove bounded SizeRotatingFile rotation (2 MiB x 2 archives = max_files 3) on panic-report.jsonl.
    assert_bounded_panic_report_rotation(&log_dir);
}
