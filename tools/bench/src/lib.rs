//! Shared benchmark utilities for Vortex (`tools/bench` — `P0-T16`, `C5-021`).

#![forbid(unsafe_code)]

/// Sample sensitive URL used by the redaction throughput benchmark.
pub const SAMPLE_SIGNED_URL: &str = "https://user:supersecret@cdn.example.com/archive.zip?X-Amz-Signature=deadbeef&token=secret123&page=1#access_token=fragsecret";

/// Sample Windows path containing a personal user profile prefix for export scrubbing benchmarks.
pub const SAMPLE_WINDOWS_USER_PATH: &str = r"C:\Users\alice\AppData\Local\Vortex\logs\vortex.jsonl";
