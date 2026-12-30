//! Fail-closed `IAttachmentExecute` COM invocation on dedicated `vortex-win32-sta` (`C3-074`, `C3-080`).
//!
//! All handwritten COM vtable pointers are typed `unsafe extern "system" fn` with per-call `// SAFETY:` proofs.

#[cfg(windows)]
pub(super) mod win_com {
    use core::ffi::c_void;
    use std::path::Path;
    use std::ptr;

    use vortex_application::AppResult;
    use vortex_error::{ErrorCode, TraceId, VortexError};
    use windows_sys::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance};
    use windows_sys::core::{GUID, HRESULT};

    use super::super::ads::win_ads::write_zone_identifier_ads;
    use super::super::{
        AttachmentExecuteStage, build_zone_identifier_content, map_attachment_execute_hresult,
        sanitize_zone_url,
    };
    use crate::win32::com_sta::{ComHrVoidFn, ComHrWideFn, ComPtr, ComReleaseFn, run_on_sta_async};
    use crate::win32::path::to_extended_os_path;
    use crate::win32::sid::{try_os_to_wide_nul, try_to_wide_nul};

    static CLSID_ATTACHMENT_SERVICES: GUID = GUID {
        data1: 0x4125_DD96,
        data2: 0xE03A,
        data3: 0x4103,
        data4: [0x8F, 0x70, 0xE0, 0x59, 0x7D, 0x80, 0x3B, 0x9C],
    };
    static IID_IATTACHMENT_EXECUTE: GUID = GUID {
        data1: 0x73DB_1241,
        data2: 0x1E85,
        data3: 0x4581,
        data4: [0x8E, 0x4F, 0xA8, 0x1E, 0x1D, 0x0F, 0x8C, 0x57],
    };
    static VORTEX_CLIENT_GUID: GUID = GUID {
        data1: 0x9F72_8C41,
        data2: 0x3B92,
        data3: 0x4D1E,
        data4: [0xA4, 0x11, 0x52, 0x80, 0x01, 0x26, 0x11, 0x01],
    };

    // SAFETY: Caller must pass a live `IAttachmentExecute` pointer and valid `GUID` pointer on STA.
    type SetClientGuidFn = unsafe extern "system" fn(*mut c_void, *const GUID) -> HRESULT;

    #[repr(C)]
    struct IAttachmentExecuteVtbl {
        query_interface: *const c_void,
        add_ref: *const c_void,
        release: ComReleaseFn,
        set_client_title: ComHrWideFn,
        set_client_guid: SetClientGuidFn,
        set_local_path: ComHrWideFn,
        set_file_name: ComHrWideFn,
        set_source: ComHrWideFn,
        set_referrer: ComHrWideFn,
        check_policy: *const c_void,
        prompt: *const c_void,
        save: ComHrVoidFn,
        execute: *const c_void,
        save_with_ui: *const c_void,
        clear_client_state: *const c_void,
    }

    #[repr(C)]
    struct IAttachmentExecuteRaw {
        lp_vtbl: *const IAttachmentExecuteVtbl,
    }

    fn format_attachment_local_path(file_path: &Path, trace_id: TraceId) -> AppResult<Vec<u16>> {
        let ext = to_extended_os_path(file_path);
        let lossy = ext.to_string_lossy();
        let stripped = lossy.strip_prefix(r"\\?\").unwrap_or(&lossy);
        if stripped.encode_utf16().count() < 260 {
            try_to_wide_nul(stripped, trace_id)
        } else {
            try_os_to_wide_nul(&ext, trace_id)
        }
    }

    #[allow(unsafe_code)]
    fn create_attachment_execute(
        trace_id: TraceId,
    ) -> AppResult<(ComPtr, &'static IAttachmentExecuteVtbl)> {
        let mut instance: *mut c_void = ptr::null_mut();
        // SAFETY: Runs on dedicated `vortex-win32-sta` thread; creates `IAttachmentExecute`.
        let create_hr = unsafe {
            CoCreateInstance(
                &raw const CLSID_ATTACHMENT_SERVICES,
                ptr::null_mut(),
                CLSCTX_INPROC_SERVER,
                &raw const IID_IATTACHMENT_EXECUTE,
                &raw mut instance,
            )
        };
        map_attachment_execute_hresult(
            AttachmentExecuteStage::CoCreateInstance,
            create_hr,
            trace_id,
        )?;
        if instance.is_null() {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "CoCreateInstance(CLSID_AttachmentServices) returned null pointer",
            ));
        }
        // SAFETY: `instance` is a valid `IAttachmentExecute` COM pointer with static vtable.
        let vtbl = unsafe { &*(*instance.cast::<IAttachmentExecuteRaw>()).lp_vtbl };
        let Some(guard) = ComPtr::new(instance, vtbl.release) else {
            return Err(VortexError::coded(
                ErrorCode::SecPolicyViolation,
                trace_id,
                "Failed wrapping IAttachmentExecute in RAII ComPtr",
            ));
        };
        Ok((guard, vtbl))
    }

    #[allow(unsafe_code)]
    fn invoke_attachment_execute_on_sta(
        file_path: &Path,
        final_file_name: &str,
        clean_source: &str,
        clean_referrer: Option<&str>,
        is_long_path: bool,
        trace_id: TraceId,
    ) -> AppResult<()> {
        const HR_FILENAME_EXCED_RANGE: HRESULT = -2_147_024_690;
        const HR_INVALID_ARG: HRESULT = -2_147_024_809;

        let (guard, vtbl) = create_attachment_execute(trace_id)?;
        let title_w = try_to_wide_nul("Vortex Download Manager", trace_id)?;
        let path_w = format_attachment_local_path(file_path, trace_id)?;
        let name_w = try_to_wide_nul(final_file_name, trace_id)?;
        let src_w = try_to_wide_nul(clean_source, trace_id)?;

        // SAFETY: `guard` owns a live `IAttachmentExecute` COM object on `vortex-win32-sta`; `title_w` is NUL-terminated UTF-16.
        let title_hr = unsafe { (vtbl.set_client_title)(guard.as_ptr(), title_w.as_ptr()) };
        map_attachment_execute_hresult(AttachmentExecuteStage::SetClientTitle, title_hr, trace_id)?;

        // SAFETY: `guard` is live on STA and `VORTEX_CLIENT_GUID` is a static `GUID`.
        let guid_hr =
            unsafe { (vtbl.set_client_guid)(guard.as_ptr(), &raw const VORTEX_CLIENT_GUID) };
        map_attachment_execute_hresult(AttachmentExecuteStage::SetClientGuid, guid_hr, trace_id)?;

        // SAFETY: `guard` is live on STA and `path_w` is NUL-terminated UTF-16.
        let local_hr = unsafe { (vtbl.set_local_path)(guard.as_ptr(), path_w.as_ptr()) };
        if is_long_path && matches!(local_hr, HR_FILENAME_EXCED_RANGE | HR_INVALID_ARG) {
            tracing::warn!(
                %trace_id,
                hr = format_args!("{local_hr:#X}"),
                "IAttachmentExecute::SetLocalPath does not support >MAX_PATH; :Zone.Identifier ADS retained"
            );
            return Ok(());
        }
        map_attachment_execute_hresult(AttachmentExecuteStage::SetLocalPath, local_hr, trace_id)?;

        // SAFETY: `guard` is live on STA and `name_w` is NUL-terminated UTF-16.
        let name_hr = unsafe { (vtbl.set_file_name)(guard.as_ptr(), name_w.as_ptr()) };
        map_attachment_execute_hresult(AttachmentExecuteStage::SetFileName, name_hr, trace_id)?;

        // SAFETY: `guard` is live on STA and `src_w` is NUL-terminated UTF-16.
        let src_hr = unsafe { (vtbl.set_source)(guard.as_ptr(), src_w.as_ptr()) };
        map_attachment_execute_hresult(AttachmentExecuteStage::SetSource, src_hr, trace_id)?;

        if let Some(refer) = clean_referrer.filter(|s| !s.is_empty()) {
            let ref_w = try_to_wide_nul(refer, trace_id)?;
            // SAFETY: `guard` is live on STA and `ref_w` is NUL-terminated UTF-16.
            let ref_hr = unsafe { (vtbl.set_referrer)(guard.as_ptr(), ref_w.as_ptr()) };
            map_attachment_execute_hresult(AttachmentExecuteStage::SetReferrer, ref_hr, trace_id)?;
        }

        // SAFETY: All required `IAttachmentExecute` fields have been set on this live STA COM instance.
        let save_hr = unsafe { (vtbl.save)(guard.as_ptr()) };
        map_attachment_execute_hresult(AttachmentExecuteStage::Save, save_hr, trace_id)
    }

    pub(crate) async fn apply_motw_and_av_with_file_name(
        file_path: &Path,
        final_file_name: &str,
        source_url: &str,
        referrer_url: Option<&str>,
        trace_id: TraceId,
    ) -> AppResult<()> {
        let path_buf = file_path.to_path_buf();
        let final_name = final_file_name.to_owned();
        let zone_text = build_zone_identifier_content(source_url, referrer_url);
        let clean_source = sanitize_zone_url(source_url);
        let clean_ref = referrer_url.map(sanitize_zone_url);

        run_on_sta_async(trace_id, move || {
            write_zone_identifier_ads(&path_buf, &zone_text, trace_id)?;
            let is_long_path = to_extended_os_path(&path_buf)
                .to_string_lossy()
                .strip_prefix(r"\\?\")
                .unwrap_or("")
                .encode_utf16()
                .count()
                >= 260;
            invoke_attachment_execute_on_sta(
                &path_buf,
                &final_name,
                &clean_source,
                clean_ref.as_deref(),
                is_long_path,
                trace_id,
            )?;
            write_zone_identifier_ads(&path_buf, &zone_text, trace_id)
        })
        .await
    }
}
