// SPDX-License-Identifier: MIT
//! Minimal libflatpak/GLib bindings for one user-installation transaction.
#![allow(non_camel_case_types)]
use crate::{PolicyError, Result};
use std::ffi::{CStr, CString, c_char, c_int, c_uint, c_void};

pub type gboolean = c_int;
pub type Ptr = *mut c_void;

#[repr(C)]
pub struct GError {
    pub domain: u32,
    pub code: c_int,
    pub message: *mut c_char,
}

#[repr(C)]
pub struct GList {
    pub data: Ptr,
    pub next: *mut GList,
    pub prev: *mut GList,
}

#[repr(C)]
pub struct GPtrArray {
    pub pdata: *mut Ptr,
    pub len: c_uint,
}

pub const REF_KIND_APP: c_int = 0;
pub const REF_KIND_RUNTIME: c_int = 1;
pub const OPERATION_INSTALL: c_int = 0;
pub const OPERATION_UPDATE: c_int = 1;
pub const ERROR_NOT_INSTALLED: c_int = 1;

#[link(name = "flatpak")]
#[link(name = "gio-2.0")]
#[link(name = "gobject-2.0")]
#[link(name = "glib-2.0")]
#[allow(
    unsafe_code,
    reason = "Declares the libflatpak and GLib ABI used by the owned-reference wrappers."
)]
unsafe extern "C" {
    pub fn flatpak_error_quark() -> u32;
    pub fn flatpak_get_default_arch() -> *const c_char;
    pub fn flatpak_installation_new_user(cancellable: Ptr, error: *mut *mut GError) -> Ptr;
    pub fn flatpak_installation_new_system(cancellable: Ptr, error: *mut *mut GError) -> Ptr;
    pub fn flatpak_installation_get_remote_by_name(
        inst: Ptr,
        name: *const c_char,
        cancellable: Ptr,
        error: *mut *mut GError,
    ) -> Ptr;
    pub fn flatpak_installation_list_installed_refs(
        inst: Ptr,
        cancellable: Ptr,
        error: *mut *mut GError,
    ) -> *mut GPtrArray;
    pub fn flatpak_installation_fetch_remote_ref_sync(
        inst: Ptr,
        remote: *const c_char,
        kind: c_int,
        name: *const c_char,
        arch: *const c_char,
        branch: *const c_char,
        cancellable: Ptr,
        error: *mut *mut GError,
    ) -> Ptr;
    pub fn flatpak_installation_get_installed_ref(
        inst: Ptr,
        kind: c_int,
        name: *const c_char,
        arch: *const c_char,
        branch: *const c_char,
        cancellable: Ptr,
        error: *mut *mut GError,
    ) -> Ptr;
    pub fn flatpak_remote_get_url(remote: Ptr) -> *mut c_char;
    pub fn flatpak_remote_get_collection_id(remote: Ptr) -> *mut c_char;
    pub fn flatpak_remote_get_default_branch(remote: Ptr) -> *mut c_char;
    pub fn flatpak_remote_get_gpg_verify(remote: Ptr) -> gboolean;
    pub fn flatpak_remote_get_disabled(remote: Ptr) -> gboolean;
    pub fn flatpak_remote_get_nodeps(remote: Ptr) -> gboolean;
    pub fn flatpak_remote_get_noenumerate(remote: Ptr) -> gboolean;
    pub fn flatpak_ref_get_kind(reference: Ptr) -> c_int;
    pub fn flatpak_ref_get_name(reference: Ptr) -> *const c_char;
    pub fn flatpak_ref_get_arch(reference: Ptr) -> *const c_char;
    pub fn flatpak_ref_get_branch(reference: Ptr) -> *const c_char;
    pub fn flatpak_ref_get_commit(reference: Ptr) -> *const c_char;
    pub fn flatpak_ref_format_ref(reference: Ptr) -> *mut c_char;
    pub fn flatpak_installed_ref_get_origin(reference: Ptr) -> *const c_char;
    pub fn flatpak_installed_ref_load_metadata(
        reference: Ptr,
        cancellable: Ptr,
        error: *mut *mut GError,
    ) -> Ptr;
    pub fn flatpak_transaction_new_for_installation(
        inst: Ptr,
        cancellable: Ptr,
        error: *mut *mut GError,
    ) -> Ptr;
    pub fn flatpak_transaction_set_no_interaction(tx: Ptr, value: gboolean);
    pub fn flatpak_transaction_set_reinstall(tx: Ptr, value: gboolean);
    pub fn flatpak_transaction_add_default_dependency_sources(tx: Ptr);
    pub fn flatpak_transaction_add_install(
        tx: Ptr,
        remote: *const c_char,
        reference: *const c_char,
        subpaths: *const *const c_char,
        error: *mut *mut GError,
    ) -> gboolean;
    pub fn flatpak_transaction_add_update(
        tx: Ptr,
        reference: *const c_char,
        subpaths: *const *const c_char,
        commit: *const c_char,
        error: *mut *mut GError,
    ) -> gboolean;
    pub fn flatpak_transaction_get_operations(tx: Ptr) -> *mut GList;
    pub fn flatpak_transaction_run(tx: Ptr, cancellable: Ptr, error: *mut *mut GError) -> gboolean;
    pub fn flatpak_transaction_operation_get_operation_type(op: Ptr) -> c_int;
    pub fn flatpak_transaction_operation_get_is_skipped(op: Ptr) -> gboolean;
    pub fn flatpak_transaction_operation_get_ref(op: Ptr) -> *const c_char;
    pub fn flatpak_transaction_operation_get_remote(op: Ptr) -> *const c_char;
    pub fn flatpak_transaction_operation_get_commit(op: Ptr) -> *const c_char;
    pub fn flatpak_transaction_operation_get_metadata(op: Ptr) -> Ptr;
    pub fn flatpak_transaction_progress_get_progress(progress: Ptr) -> c_int;
    pub fn g_io_error_quark() -> u32;
    pub fn g_dbus_error_quark() -> u32;
    pub fn g_key_file_to_data(
        keyfile: Ptr,
        length: *mut usize,
        error: *mut *mut GError,
    ) -> *mut c_char;
    pub fn g_bytes_get_data(bytes: Ptr, size: *mut usize) -> *const u8;
    pub fn g_bytes_unref(bytes: Ptr);
    pub fn g_cancellable_new() -> Ptr;
    pub fn g_cancellable_cancel(cancellable: Ptr);
    pub fn g_signal_connect_data(
        instance: Ptr,
        signal: *const c_char,
        handler: Ptr,
        data: Ptr,
        destroy: Ptr,
        flags: c_int,
    ) -> std::ffi::c_ulong;
    pub fn g_object_ref(object: Ptr) -> Ptr;
    pub fn g_object_unref(object: Ptr);
    pub fn g_ptr_array_unref(array: *mut GPtrArray);
    pub fn g_list_free_full(list: *mut GList, free: Ptr);
    pub fn g_error_free(error: *mut GError);
    pub fn g_free(memory: Ptr);
}

/// An owned GObject reference.
pub struct Object(pub Ptr);
impl Drop for Object {
    #[allow(unsafe_code, reason = "GLib/libflatpak ABI.")]
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { g_object_unref(self.0) };
        }
    }
}

/// The outcome of a call taking `GError **`. Callers get only a fixed reason
/// code derived from the error domain and code; the message is for the log.
pub struct Failure {
    pub not_installed: bool,
    pub reason: Option<&'static str>,
    pub detail: String,
}

impl Failure {
    /// Reads a borrowed error, which may be null.
    #[allow(unsafe_code, reason = "GLib/libflatpak ABI.")]
    pub unsafe fn from_error(error: *const GError) -> Self {
        if error.is_null() {
            return Self {
                not_installed: false,
                reason: None,
                detail: String::new(),
            };
        }
        let (domain, code) = unsafe { ((*error).domain, (*error).code) };
        let flatpak = domain == unsafe { flatpak_error_quark() };
        Self {
            not_installed: flatpak && code == ERROR_NOT_INSTALLED,
            reason: if domain == unsafe { g_dbus_error_quark() } && code == DBUS_ACCESS_DENIED {
                Some(crate::reason::NOT_ALLOWED_HERE)
            } else {
                classify(flatpak, domain == unsafe { g_io_error_quark() }, code)
            },
            detail: text(unsafe { (*error).message }).unwrap_or_default(),
        }
    }
}

/// `G_DBUS_ERROR_ACCESS_DENIED`.
const DBUS_ACCESS_DENIED: c_int = 9;

/// Bounded public reason for a GError; never its message, which can carry
/// paths, URLs or remote-supplied text.
pub fn classify(flatpak: bool, io: bool, code: c_int) -> Option<&'static str> {
    match (flatpak, io, code) {
        (true, _, 6) => Some(crate::reason::NEEDS_NEWER_FLATPAK),
        (true, _, 7) => Some(crate::reason::REMOTE_NOT_FOUND),
        (true, _, 8) => Some(crate::reason::RUNTIME_UNAVAILABLE),
        (true, _, 21) => Some(crate::reason::APP_NOT_FOUND),
        (true, _, 11) => Some(crate::reason::INVALID_DATA),
        (true, _, 12) => Some(crate::reason::UNTRUSTED_SOURCE),
        (true, _, 18) => Some(crate::reason::OUT_OF_SPACE),
        (true, _, 22..=24) => Some(crate::reason::NOT_AUTHORIZED),
        (_, true, 12) => Some(crate::reason::OUT_OF_SPACE),
        (_, true, 19) => Some(crate::reason::TIMED_OUT),
        (_, true, 24 | 28 | 37 | 38 | 39 | 45) => Some(crate::reason::REPOSITORY_UNREACHABLE),
        _ => None,
    }
}

#[allow(unsafe_code, reason = "GLib/libflatpak ABI.")]
pub fn call<T>(
    f: impl FnOnce(*mut *mut GError) -> T,
    failed: impl Fn(&T) -> bool,
) -> std::result::Result<T, Failure> {
    let mut error: *mut GError = std::ptr::null_mut();
    let value = f(&mut error);
    if error.is_null() && !failed(&value) {
        return Ok(value);
    }
    let failure = unsafe { Failure::from_error(error) };
    if !error.is_null() {
        unsafe { g_error_free(error) };
    }
    Err(failure)
}

pub fn object(f: impl FnOnce(*mut *mut GError) -> Ptr) -> std::result::Result<Object, Failure> {
    call(f, |p| p.is_null()).map(Object)
}

pub fn unavailable(failure: Failure) -> PolicyError {
    PolicyError(
        failure
            .reason
            .unwrap_or("Flatpak transaction backend unavailable")
            .into(),
    )
}

/// Copy a borrowed C string returned by libflatpak or GLib.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
#[allow(unsafe_code, reason = "Native pointer or callback ABI.")]
pub fn text(value: *const c_char) -> Option<String> {
    (!value.is_null()).then(|| {
        unsafe { CStr::from_ptr(value) }
            .to_string_lossy()
            .into_owned()
    })
}

/// Take ownership of a g_malloc'd C string.
#[allow(unsafe_code, reason = "GLib/libflatpak ABI.")]
pub fn owned(value: *mut c_char) -> Option<String> {
    let result = text(value);
    if !value.is_null() {
        unsafe { g_free(value.cast()) };
    }
    result
}

pub fn cstring(value: &str) -> Result<CString> {
    CString::new(value).map_err(|_| PolicyError("invalid string".into()))
}
