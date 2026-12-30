//! Native `MPEG-DASH` (`.mpd`) manifest parser with lazy `u128` addressing and fail-closed
//! `ADR-011` `DRM` guard (`P2-T08b`, `C3-046`..`C3-048`, `C3-054`, `C3-055`).

pub(crate) mod multiperiod;
mod parser;
mod resolve;
pub(crate) mod segments;
mod template;
mod timeline;
mod types;
mod xml;

pub use parser::parse_dash_mpd;
pub use segments::DashAddressingPlan;
#[cfg(any(test, feature = "test-utils"))]
pub use segments::DashLazyTemplateCursor;
#[cfg(not(any(test, feature = "test-utils")))]
pub(crate) use segments::DashLazyTemplateCursor;
pub use types::DashManifest;
pub(crate) use types::{DashMediaKind, DashPeriod, DashRepresentation, DashSegment};
