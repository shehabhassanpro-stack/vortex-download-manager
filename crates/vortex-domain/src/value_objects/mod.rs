//! Core domain value objects (`P1-T01` / `R1-T04`): `DownloadId`, `EventId`, `QueueId`,
//! `CategoryId`, `WorkerId`, invariant-checked `ByteRange`, `Checksum`, RFC 9110
//! `ResumeValidators` / `HttpDateValidator`, `Priority`, and `Timestamps`.

mod byte_range;
mod checksum;
mod ids;
mod manifest;
mod priority;
mod timestamps;
mod validators;

pub use byte_range::ByteRange;
pub use checksum::{Checksum, HashAlgorithm};
pub use ids::{CategoryId, DownloadId, EventId, QueueId, WorkerId};
pub use manifest::parse_checksum_manifest;
pub use priority::Priority;
pub use timestamps::Timestamps;
pub use validators::{
    EtagValidator, HttpDateValidator, IfRangeDirective, LastModifiedValidator,
    RFC9110_STRONG_LM_MIN_AGE_SECS, ResumeValidators,
};
