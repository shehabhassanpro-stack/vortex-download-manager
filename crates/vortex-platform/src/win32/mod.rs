//! Consolidated Win32 OS integration submodules (`BP05 §2.5.3`, `C3-080`).

pub(crate) mod acl;
pub(crate) mod com_sta;
#[cfg(any(test, feature = "test-utils"))]
pub(crate) mod dacl_audit;
pub(crate) mod file_dialog;
pub(crate) mod guards;
pub(crate) mod manifest;
mod manifest_io;
pub(crate) mod path;
pub(crate) mod pipe;
pub(crate) mod power_com;
pub(crate) mod power_mta;
pub(crate) mod power_privilege;
pub(crate) mod registry;
pub(crate) mod registry_io;
pub(crate) mod shell;
pub(crate) mod shell_explorer;
pub(crate) mod sid;
pub(crate) mod sleep;
