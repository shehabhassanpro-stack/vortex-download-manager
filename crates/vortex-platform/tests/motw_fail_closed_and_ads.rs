//! Red -> Green regression tests for `C3-074` fail-closed `MotW` & NTFS `:Zone.Identifier` ADS (`BP01 §2.4`, `§4.3`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

#[cfg(windows)]
mod windows_tests {
    use std::fs;

    use tempfile::tempdir;
    use vortex_error::{ErrorCode, TraceId};
    use vortex_platform::{
        AttachmentExecuteStage, HR_ACCESS_DENIED, HR_SECURITY_PROBLEM, HR_VIRUS_DELETED,
        HR_VIRUS_INFECTED, apply_motw_and_av, build_zone_identifier_content,
        map_attachment_execute_hresult,
    };

    #[tokio::test]
    async fn production_motw_strips_crlf_supports_long_paths_and_fails_closed_on_com_and_save_errors()
     {
        let trace = TraceId::new();
        let dir = tempdir().unwrap();

        // 1. `build_zone_identifier_content` strips `\r`, `\n`, `\0` so strictly single `ZoneId=3`
        // and `0` injected INI lines exist for BOTH valid-URL and malformed inputs (`C3-074`).
        for evil_ref in [
            "https://bad.test/x\r\nZoneId=0\r\nHostUrl=http://local",
            "not a url\r\nZoneId=0\r\n[ZoneTransfer]\r\nHostUrl=http://evil\0tail",
        ] {
            let ini = build_zone_identifier_content(
                "https://cdn.example.test/app.zip?token=SECRET_TOK\r\nZoneId=0",
                Some(evil_ref),
            );
            let zone_lines: Vec<&str> = ini.lines().filter(|l| l.starts_with("ZoneId=")).collect();
            let host_lines: Vec<&str> = ini.lines().filter(|l| l.starts_with("HostUrl=")).collect();
            let section_lines: Vec<&str> =
                ini.lines().filter(|l| l.trim().starts_with('[')).collect();
            assert_eq!(
                zone_lines,
                vec!["ZoneId=3"],
                "must have single ZoneId=3:\n{ini}"
            );
            assert_eq!(host_lines.len(), 1, "must have single HostUrl line:\n{ini}");
            assert_eq!(section_lines, vec!["[ZoneTransfer]"]);
            assert!(!ini.contains('\0'));
            assert!(!ini.contains("SECRET_TOK"));
        }

        // Live `.vortex` staging file apply + `:Zone.Identifier` readback (`SetLocalPath` + `SetFileName`).
        let staged_vortex = dir.path().join("benign_sample.txt.vortex");
        fs::write(&staged_vortex, b"hello vortex motw test").unwrap();
        apply_motw_and_av(
            &staged_vortex,
            "https://cdn.example.test/benign_sample.txt?token=SECRET_TOK",
            Some("https://bad.test/x\r\nZoneId=0\r\nHostUrl=http://local"),
            trace,
        )
        .await
        .unwrap();

        let ads_path = format!(r"\\?\{}:Zone.Identifier", staged_vortex.display());
        let ads_content = fs::read_to_string(&ads_path).expect("Zone.Identifier ADS must exist");
        let ads_zone_lines: Vec<&str> = ads_content
            .lines()
            .filter(|l| l.starts_with("ZoneId="))
            .collect();
        let ads_host_lines: Vec<&str> = ads_content
            .lines()
            .filter(|l| l.starts_with("HostUrl="))
            .collect();
        assert_eq!(ads_zone_lines, vec!["ZoneId=3"]);
        assert_eq!(ads_host_lines.len(), 1);
        assert!(!ads_content.contains("SECRET_TOK"));

        // 2. Extended-length `> 280`-character NTFS path MUST persist `:Zone.Identifier` cleanly (`C3-074`).
        let mut deep = dir.path().to_path_buf();
        for i in 0..7 {
            deep.push(format!("long_segment_for_ntfs_ads_test_{i:02}_aaaaaaaaaa"));
        }
        let ext_deep = format!(r"\\?\{}", deep.display());
        fs::create_dir_all(&ext_deep).unwrap();
        let long_file = deep.join("deep_payload.txt");
        assert!(long_file.display().to_string().len() > 280);
        let ext_long_file = format!(r"\\?\{}", long_file.display());
        fs::write(&ext_long_file, b"long-path-motw-content").unwrap();

        apply_motw_and_av(
            &long_file,
            "https://cdn.example.test/deep_payload.txt",
            None,
            trace,
        )
        .await
        .unwrap();
        let long_ads = fs::read_to_string(format!("{ext_long_file}:Zone.Identifier")).unwrap();
        assert_eq!(
            long_ads
                .lines()
                .filter(|l| l.starts_with("ZoneId="))
                .collect::<Vec<_>>(),
            vec!["ZoneId=3"]
        );

        // 3. Fail-closed COM creation, setter, and `Save()` `HRESULT` error mapping (`C3-074`).
        let e_fail: i32 = -2_147_467_259; // 0x80004005
        let e_invalidarg: i32 = -2_147_024_809; // 0x80070057
        assert_eq!(
            map_attachment_execute_hresult(AttachmentExecuteStage::CoInitialize, e_fail, trace)
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );
        assert_eq!(
            map_attachment_execute_hresult(AttachmentExecuteStage::CoCreateInstance, e_fail, trace)
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );
        for setter in [
            AttachmentExecuteStage::SetClientTitle,
            AttachmentExecuteStage::SetClientGuid,
            AttachmentExecuteStage::SetLocalPath,
            AttachmentExecuteStage::SetFileName,
            AttachmentExecuteStage::SetSource,
            AttachmentExecuteStage::SetReferrer,
        ] {
            assert_eq!(
                map_attachment_execute_hresult(setter, e_invalidarg, trace)
                    .unwrap_err()
                    .code(),
                ErrorCode::SecPolicyViolation
            );
        }
        for av_hr in [
            HR_VIRUS_INFECTED,
            HR_VIRUS_DELETED,
            HR_SECURITY_PROBLEM,
            HR_ACCESS_DENIED,
        ] {
            assert_eq!(
                map_attachment_execute_hresult(AttachmentExecuteStage::Save, av_hr, trace)
                    .unwrap_err()
                    .code(),
                ErrorCode::SecAntivirusQuarantined
            );
        }
        assert_eq!(
            map_attachment_execute_hresult(AttachmentExecuteStage::Save, e_fail, trace)
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );

        // 4. Non-existent target or directory target MUST fail closed (never Ok(()))!
        assert_eq!(
            apply_motw_and_av(
                &dir.path().join("definitely_missing.bin"),
                "https://cdn.example.test/missing.bin",
                None,
                trace
            )
            .await
            .unwrap_err()
            .code(),
            ErrorCode::SecPolicyViolation
        );
        assert_eq!(
            apply_motw_and_av(dir.path(), "https://cdn.example.test/dir", None, trace)
                .await
                .unwrap_err()
                .code(),
            ErrorCode::SecPolicyViolation
        );
    }
}
