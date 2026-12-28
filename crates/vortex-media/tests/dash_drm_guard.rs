//! `C3-048` (`BP01 §2.5`, `§4.3`): Fail-closed `ADR-011` DASH `<ContentProtection>` guard.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use vortex_error::{ErrorCode, TraceId};
use vortex_media::parse_dash_mpd;

fn mpd_with_adaptation_cp(cp_xml: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<MPD xmlns="urn:mpeg:dash:schema:mpd:2011" type="static" mediaPresentationDuration="PT4S">
  <Period id="p0">
    <AdaptationSet id="0" contentType="video" mimeType="video/mp4">
      {cp_xml}
      <SegmentTemplate timescale="1000" duration="2000" startNumber="1" media="v_$Number$.m4s"/>
      <Representation id="v1" bandwidth="2000000" width="1280" height="720"/>
    </AdaptationSet>
  </Period>
</MPD>"#
    )
}

#[test]
fn dash_rejects_clearkey_marlin_primetime_wiseplay_and_unknown_uuid_content_protection() {
    let drm_cases = [
        (
            "W3C ClearKey UUID",
            r#"<ContentProtection schemeIdUri="urn:uuid:e2719d58-a985-b3c9-781a-b030af78d30e"/>"#,
        ),
        (
            "Marlin UUID",
            r#"<ContentProtection schemeIdUri="urn:uuid:5e629af5-38da-4063-8977-97ffbd9902d4"/>"#,
        ),
        (
            "Adobe Primetime UUID",
            r#"<ContentProtection schemeIdUri="urn:uuid:f239e769-efa3-4850-9c16-a903c6932efb"/>"#,
        ),
        (
            "Huawei WisePlay UUID",
            r#"<ContentProtection schemeIdUri="urn:uuid:3d5e6d35-9b9a-41e8-b843-dd3c6e72c42c"/>"#,
        ),
        (
            "Unknown UUID without default_KID or pssh",
            r#"<ContentProtection schemeIdUri="urn:uuid:11111111-2222-3333-4444-555555555555"/>"#,
        ),
        (
            "Unknown custom DRM scheme",
            r#"<ContentProtection schemeIdUri="urn:vendor:proprietary:drm:2026" value="custom"/>"#,
        ),
        (
            "Clear marker poisoned with child element",
            r#"<ContentProtection schemeIdUri="urn:mpeg:dash:mp4protection:2011" value="clear"><CustomKeyData>abc</CustomKeyData></ContentProtection>"#,
        ),
        (
            "Audio channel scheme poisoned with default_KID",
            r#"<ContentProtection schemeIdUri="urn:mpeg:dash:23003:3:audio_channel_configuration:2011" cenc:default_KID="00112233-4455-6677-8899-aabbccddeeff"/>"#,
        ),
    ];

    for (label, cp_xml) in drm_cases {
        let mpd = mpd_with_adaptation_cp(cp_xml);
        let err = parse_dash_mpd(
            mpd.as_bytes(),
            "https://cdn.example.test/drm.mpd",
            TraceId::new(),
        )
        .expect_err(&format!("expected VTX-SEC-002 for {label}"));
        assert_eq!(
            err.code(),
            ErrorCode::SecDrmUnsupported,
            "wrong error code for {label}: {err:?}"
        );
    }

    // Cleartext control: non-DRM audio channel descriptor parses cleanly.
    let audio_channel_mpd = mpd_with_adaptation_cp(
        r#"<ContentProtection schemeIdUri="urn:mpeg:dash:23003:3:audio_channel_configuration:2011" value="2"/>"#,
    );
    let parsed_ctrl = parse_dash_mpd(
        audio_channel_mpd.as_bytes(),
        "https://cdn.example.test/clear_ctrl.mpd",
        TraceId::new(),
    )
    .expect("non-DRM audio channel descriptor must parse cleanly");
    assert_eq!(parsed_ctrl.periods.len(), 1);
    assert_eq!(parsed_ctrl.periods[0].adaptation_sets.len(), 1);

    // Cleartext control: explicit mp4protection:2011 value="none" and value="clear" parse cleanly.
    for val in ["none", "clear"] {
        let clear_mpd = mpd_with_adaptation_cp(&format!(
            r#"<ContentProtection schemeIdUri="urn:mpeg:dash:mp4protection:2011" value="{val}"/>"#
        ));
        let parsed = parse_dash_mpd(
            clear_mpd.as_bytes(),
            "https://cdn.example.test/clear_mp4.mpd",
            TraceId::new(),
        )
        .expect("explicit clear mp4protection:2011 must parse cleanly");
        assert_eq!(parsed.periods[0].adaptation_sets.len(), 1);
    }
}

#[test]
fn dash_rejects_period_level_and_mpd_level_content_protection() {
    let period_drm = br#"<MPD type="static" mediaPresentationDuration="PT4S">
      <Period id="p0">
        <ContentProtection schemeIdUri="urn:uuid:e2719d58-a985-b3c9-781a-b030af78d30e"/>
        <AdaptationSet contentType="video" mimeType="video/mp4">
          <SegmentTemplate timescale="1000" duration="2000" media="v$Number$.m4s"/>
          <Representation id="v1" bandwidth="1000000"/>
        </AdaptationSet>
      </Period>
    </MPD>"#;
    let err = parse_dash_mpd(
        period_drm,
        "https://cdn.example.test/period_drm.mpd",
        TraceId::new(),
    )
    .expect_err("Period-level ContentProtection must fail closed");
    assert_eq!(err.code(), ErrorCode::SecDrmUnsupported);

    let mpd_drm = br#"<MPD type="static" mediaPresentationDuration="PT4S">
      <ContentProtection schemeIdUri="urn:uuid:11111111-2222-3333-4444-555555555555"/>
      <Period id="p0">
        <AdaptationSet contentType="video" mimeType="video/mp4">
          <SegmentTemplate timescale="1000" duration="2000" media="v$Number$.m4s"/>
          <Representation id="v1" bandwidth="1000000"/>
        </AdaptationSet>
      </Period>
    </MPD>"#;
    let err = parse_dash_mpd(
        mpd_drm,
        "https://cdn.example.test/mpd_drm.mpd",
        TraceId::new(),
    )
    .expect_err("MPD-level ContentProtection must fail closed");
    assert_eq!(err.code(), ErrorCode::SecDrmUnsupported);
}
