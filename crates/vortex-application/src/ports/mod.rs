//! Hexagonal Ports (Traits) isolating Core Domain & Application from Level 3 Adapters
//! (`P1-T06`, `C1-071`, `C1-073`, `C1-074`, `C1-075`, `C1-076`, `C1-078`).

mod diagnostics;
mod engine;
mod events;
mod io;
mod network;
mod platform;
mod storage;

pub use crate::origin_credentials::OriginPinnedCredentials;
pub use diagnostics::DiagnosticsPort;
pub use engine::{
    BandwidthControlPort, DiskInspectionPort, DownloadLifecyclePort, EngineControlPort,
    QueueSchedulingPort,
};
pub use events::{AppEvent, EventBus, LinkRefreshBeginPayload};
pub use io::{
    FileSink, FileSinkFactory, SidecarMetadata, SpaceReservationId, VolumeSpaceLedger,
    WriteSlabMut, WriteSlabPort,
};
pub use network::{
    ByteSource, ByteStream, ByteStreamExt, FallbackReason, NextChunkFuture, ProbeOutcome,
    ResourceInfo, ResourceRequest, TransportMetrics, next_stream_chunk,
};
pub use platform::{
    ChildJobGuard, ClipboardPollOutcome, DesktopShellPort, NativeHostRegistryPort, OsClipboardPort,
    OsIdentityPort, OsNetworkProbePort, OsPowerPort, OsSecurityPort, PlatformIntegration,
    SleepInhibitorGuard,
};
pub use storage::{
    CategoryRecord, CategoryRepository, ConfigPort, DatabaseHealthPort, DownloadListFilter,
    DownloadRepository, EventLogRepository, QueueRecord, QueueRepository, SecretStore,
};
