//! Green Specta & IEEE-754 safe-integer contract tests for `R1-T08` (`C1-073`, `W1-R4-05`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[cfg(feature = "specta")]
#[test]
#[allow(clippy::too_many_lines)]
fn specta_exports_zero_splits_and_non_null_safe_js_integers() {
    use specta::datatype::{DataType, Fields, Primitive};
    use vortex_application::{
        AddDownloadPreviewDto, AppConfig, CaptureRulesConfig, ClipboardDetectedKind,
        ClipboardUrlDetectedDto, DiagnosticBundleReportDto, DiagnosticFilePreviewDto,
        DownloadDetailsDto, DownloadSummaryDto, FeatureFlags, HealthStatusDto,
        LinkRefreshSessionDto, MediaBatchDispatchRequestDto, MediaDetectedNoticeDto,
        MediaDownloadDispatchAckDto, MediaFormatChoice, MediaInspectResultDto,
        MediaPlaylistEntryDto, MediaSourceKind, MediaStreamOptionDto, MediaSubtitleOptionDto,
        ProgressSnapshotDto, QueueDto, QueueRecord, StagedDownloadDto, UpsertQueueCommand,
    };
    use vortex_error::{SafeJsInt, SafeJsUint, TraceId};

    let mut types = specta::Types::default();
    let _ = <AppConfig as specta::Type>::definition(&mut types);
    let _ = <CaptureRulesConfig as specta::Type>::definition(&mut types);
    let _ = <FeatureFlags as specta::Type>::definition(&mut types);
    let _ = <DownloadSummaryDto as specta::Type>::definition(&mut types);
    let _ = <ProgressSnapshotDto as specta::Type>::definition(&mut types);
    let _ = <DownloadDetailsDto as specta::Type>::definition(&mut types);
    let _ = <AddDownloadPreviewDto as specta::Type>::definition(&mut types);
    let _ = <StagedDownloadDto as specta::Type>::definition(&mut types);
    let _ = <ClipboardUrlDetectedDto as specta::Type>::definition(&mut types);
    let _ = <QueueDto as specta::Type>::definition(&mut types);
    let _ = <QueueRecord as specta::Type>::definition(&mut types);
    let _ = <UpsertQueueCommand as specta::Type>::definition(&mut types);
    let _ = <HealthStatusDto as specta::Type>::definition(&mut types);
    let _ = <DiagnosticFilePreviewDto as specta::Type>::definition(&mut types);
    let _ = <DiagnosticBundleReportDto as specta::Type>::definition(&mut types);
    let _ = <LinkRefreshSessionDto as specta::Type>::definition(&mut types);
    let _ = <MediaSourceKind as specta::Type>::definition(&mut types);
    let _ = <MediaFormatChoice as specta::Type>::definition(&mut types);
    let _ = <MediaStreamOptionDto as specta::Type>::definition(&mut types);
    let _ = <MediaSubtitleOptionDto as specta::Type>::definition(&mut types);
    let _ = <MediaPlaylistEntryDto as specta::Type>::definition(&mut types);
    let _ = <MediaBatchDispatchRequestDto as specta::Type>::definition(&mut types);
    let _ = <MediaInspectResultDto as specta::Type>::definition(&mut types);
    let _ = <MediaDownloadDispatchAckDto as specta::Type>::definition(&mut types);
    let _ = <MediaDetectedNoticeDto as specta::Type>::definition(&mut types);

    // Every integer field must export as SafeJsUint/SafeJsInt (Primitive::u32 / i32), NEVER f64 or u64/i64!
    let float_speed_fields = ["speed_bps", "speed_fast_bps", "speed_slow_bps"];
    let mut checked_structs = 0_usize;

    for ndt in types.into_unsorted_iter() {
        let Some(DataType::Struct(s)) = &ndt.ty else {
            continue;
        };
        checked_structs += 1;
        let struct_name = ndt.name.as_ref();

        // Zero container #[serde(default)], alias, or asymmetric try_from splits
        let container_attrs_dbg = format!("{:?}", s.attributes);
        assert!(
            !container_attrs_dbg.contains("default"),
            "C1-073: `{struct_name}` carries #[serde(default)] causing Specta split: {container_attrs_dbg}"
        );
        assert!(
            !container_attrs_dbg.contains("try_from"),
            "C1-073: `{struct_name}` carries asymmetric #[serde(try_from)] causing Specta split: {container_attrs_dbg}"
        );

        if struct_name == "ClipboardUrlDetectedDto" {
            assert!(
                !container_attrs_dbg.contains("camelCase"),
                "W1-R4-05: ClipboardUrlDetectedDto must not use camelCase: {container_attrs_dbg}"
            );
        }

        if let Fields::Named(named) = &s.fields {
            for (field_name, field) in &named.fields {
                let fname = field_name.as_ref();
                let field_attrs_dbg = format!("{:?}", field.attributes);
                assert!(
                    !field_attrs_dbg.contains("default"),
                    "C1-073: `{struct_name}.{fname}` carries #[serde(default)] causing Specta split: {field_attrs_dbg}"
                );
                assert!(
                    !field_attrs_dbg.contains("alias"),
                    "C1-073: `{struct_name}.{fname}` carries #[serde(alias)] causing Specta split: {field_attrs_dbg}"
                );

                if let Some(ty) = &field.ty {
                    let inner = match ty {
                        DataType::Nullable(inner) => inner.as_ref(),
                        other => other,
                    };
                    if !float_speed_fields.contains(&fname) {
                        assert!(
                            !matches!(inner, DataType::Primitive(Primitive::f64)),
                            "C1-073: `{struct_name}.{fname}` uses forbidden specta(type = f64)"
                        );
                    }
                    assert!(
                        !matches!(inner, DataType::Primitive(Primitive::u64 | Primitive::i64)),
                        "C1-073: `{struct_name}.{fname}` exposes raw u64/i64 without SafeJsUint/SafeJsInt"
                    );
                }
            }
        }
    }
    assert!(
        checked_structs >= 20,
        "expected >= 20 registered DTO structs in Specta type graph, got {checked_structs}"
    );

    // W1-R4-05: ClipboardUrlDetectedDto serializes strictly in snake_case
    let clip = ClipboardUrlDetectedDto::try_new(
        "https://cdn.test/file.zip",
        ClipboardDetectedKind::DirectFile,
        Some("file.zip".to_owned()),
        Some("zip".to_owned()),
        None,
        SafeJsInt::try_new(1_700_000_000_000).unwrap(),
        TraceId::new(),
    )
    .unwrap();
    let clip_json = serde_json::to_string(&clip).unwrap();
    assert!(
        clip_json.contains("\"display_url\"")
            && clip_json.contains("\"auto_start\":false")
            && clip_json.contains("\"detected_at_ms\":1700000000000")
            && !clip_json.contains("\"displayUrl\"")
            && !clip_json.contains("\"autoStart\"")
            && !clip_json.contains("\"detectedAtMs\""),
        "W1-R4-05: ClipboardUrlDetectedDto must use snake_case: {clip_json}"
    );

    // W1-R4-05: SafeJsUint rejects u64 > 2^53 - 1 on both direct and nested DTO deserialize
    assert!(serde_json::from_str::<SafeJsUint>("9007199254740992").is_err());
    assert!(serde_json::from_str::<SafeJsInt>("9007199254740992").is_err());
    assert!(serde_json::from_str::<SafeJsInt>("-9007199254740992").is_err());

    let mut bad_cfg_val = serde_json::to_value(AppConfig::default()).unwrap();
    if let Some(obj) = bad_cfg_val.as_object_mut() {
        obj.insert(
            "min_free_disk_bytes".to_owned(),
            serde_json::json!(9_007_199_254_740_992_u64),
        );
    }
    assert!(serde_json::from_value::<AppConfig>(bad_cfg_val).is_err());
}
