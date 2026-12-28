//! Hexagonal Ports (Traits) isolating Core Domain & Application from Level 3 Adapters
//! (`P1-T06`, `C1-071`, `C1-073`, `C1-074`, `C1-076`).

mod engine;
mod io;
mod network;
mod platform;
mod storage;

pub use crate::media_port::{
    MediaBatchDispatchRequestDto, MediaDetectedNoticeDto, MediaDownloadDispatchAckDto,
    MediaDownloadDispatchCommand, MediaEnginePort, MediaFormatChoice, MediaInspectCommand,
    MediaInspectResultDto, MediaPlaylistEntryDto, MediaSourceKind, MediaStreamOptionDto,
    MediaSubtitleOptionDto,
};
pub use crate::origin_credentials::OriginPinnedCredentials;
pub use engine::{DiagnosticsPort, EngineControlPort};
pub use io::{
    FileSink, FileSinkFactory, SidecarMetadata, SpaceReservationId, VolumeSpaceLedger,
    WriteSlabMut, WriteSlabPort,
};
pub use network::{
    ByteSource, ByteStream, ByteStreamExt, FallbackReason, NextChunkFuture, ProbeOutcome,
    ResourceInfo, ResourceRequest, TransportMetrics, next_stream_chunk,
};
pub use platform::{
    AppEvent, ChildJobGuard, ClipboardPollOutcome, EventBus, LinkRefreshBeginPayload,
    PlatformIntegration, SleepInhibitorGuard,
};
pub use storage::{
    CategoryRecord, CategoryRepository, ConfigPort, DatabaseHealthPort, DownloadListFilter,
    DownloadRepository, EventLogRepository, QueueRecord, QueueRepository, SecretStore,
};
