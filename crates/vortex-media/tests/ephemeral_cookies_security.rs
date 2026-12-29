//! Adversarial ephemeral cookie scoping, host-only Netscape formatting, source merging,
//! Windows DACL requirement & orphan cleanup tests (`C3-034` — `BP01 §2.5, §4.3`).

#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use tempfile::tempdir;
use url::Url;
use vortex_application::{
    AppResult, BrowserIntegrationStatusDto, DesktopShellPort, NativeHostRegistryPort,
    OsClipboardPort, OsIdentityPort, OsNetworkProbePort, OsPowerPort, OsSecurityPort,
    PlatformIntegration, SleepInhibitorGuard,
};
use vortex_error::{ErrorCode, TraceId, VortexError};
use vortex_media::{
    EphemeralCookieFile, MediaAuthContext, cookie_header_to_netscape, purge_orphaned_cookie_files,
};
use vortex_observability::SecretString;

struct AclMockPlatform;

impl OsIdentityPort for AclMockPlatform {
    fn current_user_sid(&self, _trace_id: TraceId) -> AppResult<String> {
        Ok("S-1-5-21-TEST".to_owned())
    }
}

impl OsPowerPort for AclMockPlatform {
    fn acquire_sleep_inhibitor(
        &self,
        trace_id: TraceId,
    ) -> AppResult<Box<dyn SleepInhibitorGuard>> {
        Err(VortexError::coded(
            ErrorCode::BugInternalIsolated,
            trace_id,
            "unused",
        ))
    }

    fn request_system_sleep(&self, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }

    fn request_system_shutdown(&self, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }

    fn request_app_exit(&self, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }
}

#[async_trait]
impl OsSecurityPort for AclMockPlatform {
    async fn apply_motw_and_av_scan(
        &self,
        _file_path: &Path,
        _source_url: &str,
        _referrer_url: Option<&str>,
        _trace_id: TraceId,
    ) -> AppResult<()> {
        Ok(())
    }

    fn enforce_owner_only_dir_acl(&self, _dir: &Path, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }

    fn verify_open_file_handle(
        &self,
        file: &std::fs::File,
        anchor_dir: &Path,
        trace_id: TraceId,
    ) -> AppResult<PathBuf> {
        vortex_platform::verify_open_file_handle(file, anchor_dir, trace_id)
    }

    fn bind_pid_to_kill_on_close_job(
        &self,
        pid: u32,
        trace_id: TraceId,
    ) -> AppResult<Box<dyn vortex_application::ChildJobGuard>> {
        vortex_platform::bind_pid_to_kill_on_close_job(pid, trace_id)
    }
}

impl NativeHostRegistryPort for AclMockPlatform {
    fn register_native_hosts(
        &self,
        _bridge_exe: &Path,
        _allowed_extension_ids: &[String],
        _trace_id: TraceId,
    ) -> AppResult<Vec<BrowserIntegrationStatusDto>> {
        Ok(Vec::new())
    }

    fn check_native_hosts(&self) -> Vec<BrowserIntegrationStatusDto> {
        Vec::new()
    }
}

impl OsNetworkProbePort for AclMockPlatform {
    fn is_internet_available(&self) -> bool {
        true
    }

    fn is_metered_connection(&self) -> bool {
        false
    }
}

impl DesktopShellPort for AclMockPlatform {
    fn free_disk_bytes(&self, _target_dir: &Path, _trace_id: TraceId) -> Option<u64> {
        None
    }

    fn pick_folder(
        &self,
        _initial_dir: Option<&Path>,
        _trace_id: TraceId,
    ) -> AppResult<Option<PathBuf>> {
        Ok(None)
    }

    fn reveal_in_file_manager(&self, _path: &Path, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }

    fn open_file_safely(&self, _path: &Path, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }

    fn open_url_in_browser(&self, _url: &str, _trace_id: TraceId) -> AppResult<()> {
        Ok(())
    }
}

impl OsClipboardPort for AclMockPlatform {
    fn clipboard_sequence_number(&self) -> u32 {
        0
    }

    fn read_clipboard_unprotected_text(
        &self,
        _max_utf16_units: usize,
    ) -> Option<vortex_observability::SecretString> {
        None
    }

    fn fill_clipboard_salt(&self, dest: &mut [u8]) -> AppResult<()> {
        dest.fill(0xA5);
        Ok(())
    }
}

#[test]
fn ephemeral_cookies_reject_third_party_domains_enforce_host_only_and_merge_sources() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("toolchains");
    let platform: Arc<dyn PlatformIntegration> = Arc::new(AclMockPlatform);
    let victim_url = Url::parse("https://video.victim.example/watch?v=1").unwrap();

    // 1. C3-034: Cross-domain, malformed & > 64 KiB Netscape cookie rows MUST fail closed!
    for bad_row in [
        ".attacker.example\tTRUE\t/\tTRUE\t0\tsid\tEVIL\n".to_owned(),
        "video.victim.example\tBAD_ROW\n".to_owned(),
        format!(
            "video.victim.example\tFALSE\t/\tTRUE\t0\tbig\t{}\n",
            "x".repeat(70 * 1024)
        ),
    ] {
        let auth = MediaAuthContext {
            netscape_cookies: Some(SecretString::from(bad_row)),
            ..MediaAuthContext::default()
        };
        let err =
            EphemeralCookieFile::create(&root, Some(&platform), &victim_url, &auth, TraceId::new())
                .expect_err("C3-034: invalid/cross-domain/oversized Netscape row MUST fail closed");
        assert_eq!(err.code(), ErrorCode::SecPolicyViolation);
    }

    // 2. C3-034: `cookie_header_to_netscape` MUST emit host-only cookies (`FALSE`, no leading `.`)
    //    and unbracketed IPv6 addresses!
    let sub_url = Url::parse("https://sub.example.com/v").unwrap();
    let sub_bytes =
        cookie_header_to_netscape("__Host-sess=SEC1; pref=1", &sub_url, TraceId::new()).unwrap();
    let sub_text = String::from_utf8(sub_bytes.to_vec()).unwrap();
    assert!(sub_text.contains("sub.example.com\tFALSE\t/\tTRUE\t0\t__Host-sess\tSEC1\n"));
    assert!(!sub_text.contains(".sub.example.com"));

    let ipv6_url = Url::parse("https://[2001:db8::1]/v").unwrap();
    let ipv6_bytes = cookie_header_to_netscape("sid=V6", &ipv6_url, TraceId::new()).unwrap();
    let ipv6_text = String::from_utf8(ipv6_bytes.to_vec()).unwrap();
    assert!(ipv6_text.contains("2001:db8::1\tFALSE\t/\tTRUE\t0\tsid\tV6\n"));

    // 3. C3-034: Both `netscape_cookies` AND `cookies` MUST be merged when both are provided.
    let merged_auth = MediaAuthContext {
        netscape_cookies: Some(SecretString::from(
            ".victim.example\tTRUE\t/\tTRUE\t0\tfrom_netscape\tNET1\n".to_owned(),
        )),
        cookies: Some(SecretString::from("from_header=HDR2".to_owned())),
        ..MediaAuthContext::default()
    };
    let guard = EphemeralCookieFile::create(
        &root,
        Some(&platform),
        &victim_url,
        &merged_auth,
        TraceId::new(),
    )
    .unwrap()
    .expect("merged cookie file must be created");
    let merged_disk = fs::read_to_string(guard.path()).unwrap();
    assert!(
        merged_disk.contains("from_netscape\tNET1") && merged_disk.contains("from_header\tHDR2")
    );
    let created_path = guard.path().to_path_buf();
    drop(guard);
    assert!(!created_path.exists());

    // 4. C3-034: Empty `netscape_cookies: Some("")` MUST create 0 files (Ok(None)).
    let empty_auth = MediaAuthContext {
        netscape_cookies: Some(SecretString::from(String::new())),
        ..MediaAuthContext::default()
    };
    assert!(
        EphemeralCookieFile::create(
            &root,
            Some(&platform),
            &victim_url,
            &empty_auth,
            TraceId::new()
        )
        .unwrap()
        .is_none()
    );
}

#[test]
fn ephemeral_cookies_reject_psl_supercookies_require_windows_dacl_and_purge_orphans() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("toolchains");
    let platform: Arc<dyn PlatformIntegration> = Arc::new(AclMockPlatform);
    let victim_url = Url::parse("https://video.victim.example/watch?v=1").unwrap();

    // 1. C3-034: Public-suffix supercookies (`.co.uk`, `.github.io`) and host-only `FALSE`
    //    parent-domain broadening MUST fail closed!
    let cases = [
        (
            "https://video.example.co.uk/watch?v=1",
            ".co.uk\tTRUE\t/\tTRUE\t0\tsid\tSUPER\n",
        ),
        (
            "https://user.github.io/v",
            ".github.io\tTRUE\t/\tTRUE\t0\tsid\tSUPER\n",
        ),
        (
            "https://video.victim.example/watch?v=1",
            "victim.example\tFALSE\t/\tTRUE\t0\tsid\tPARENT\n",
        ),
    ];
    for (url_str, row) in cases {
        let url = Url::parse(url_str).unwrap();
        let auth = MediaAuthContext {
            netscape_cookies: Some(SecretString::from(row.to_owned())),
            ..MediaAuthContext::default()
        };
        let err = EphemeralCookieFile::create(&root, Some(&platform), &url, &auth, TraceId::new())
            .expect_err("C3-034: PSL supercookie or host-only parent MUST fail closed");
        assert_eq!(err.code(), ErrorCode::SecPolicyViolation);
    }

    // 2. C3-034: On Windows, `platform: None` MUST be rejected fail-closed (DACL mandatory).
    #[cfg(windows)]
    {
        let auth = MediaAuthContext {
            cookies: Some(SecretString::from("sid=SECRET".to_owned())),
            ..MediaAuthContext::default()
        };
        let no_plat_err =
            EphemeralCookieFile::create(&root, None, &victim_url, &auth, TraceId::new())
                .expect_err("C3-034: Windows MUST require PlatformIntegration DACL");
        assert_eq!(no_plat_err.code(), ErrorCode::SecPolicyViolation);
    }

    // 3. C3-034: Startup orphan cookie purge zero-wipes & removes `cookies-stale.txt`.
    let orphan_path = root.join("tmp").join("cookies-stale.txt");
    let keep_path = root.join("tmp").join("other.txt");
    fs::create_dir_all(root.join("tmp")).unwrap();
    fs::write(&orphan_path, b"SECRET_ORPHAN_SESSION_COOKIE_VALUE").unwrap();
    fs::write(&keep_path, b"unrelated").unwrap();
    let purged = purge_orphaned_cookie_files(&root, Some(&platform), TraceId::new()).unwrap();
    assert_eq!(purged, 1);
    assert!(!orphan_path.exists(), "orphan cookie file must be removed");
    assert!(keep_path.exists(), "non-cookie file must remain untouched");
}
