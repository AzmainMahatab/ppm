//! The registry calls of `ntdll.dll`, beneath every `Reg*` function.
//!
//! # Why this layer is hooked too
//! An application can call it directly: Chromium's launcher module does, so WebView2 and browsers
//! wrote values to the host with every `Reg*` function hooked. Windows' own helper functions reach
//! it as well, without passing through a `Reg*` export.
//!
//! # Why the `Reg*` hooks stay
//! They answer in the terms of their callers: the text encodings, type filters and merged listings
//! that only exist above this layer. While one of them runs, the shared re-entry flag makes the
//! hooks here forward, so nothing is applied twice.
//!
//! What tells about a key, or uses its handle, is in `native_keys`.

use std::ffi::c_void;
use std::sync::atomic::AtomicPtr;

use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::System::Registry::{
    KEY_VALUE_INFORMATION_CLASS, KeyValueBasicInformation, KeyValueFullInformation,
    KeyValueFullInformationAlign64, KeyValuePartialInformation, KeyValuePartialInformationAlign64,
};
use windows_sys::Win32::Foundation::{
    HANDLE, NTSTATUS, STATUS_BUFFER_OVERFLOW, STATUS_BUFFER_TOO_SMALL, STATUS_INVALID_PARAMETER,
    STATUS_NOT_SUPPORTED, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_SUCCESS, UNICODE_STRING,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Registry::{REG_CREATED_NEW_KEY, REG_OPENED_EXISTING_KEY};

use super::handle_table::{KeyScope, get_handle_table, may_be_synthetic};
use super::hooks::{IN_REG_HOOK, host_read_access, overlay_path, resolve_full_key, value_bytes};
use super::key_name;
use super::store::{ValueResolution, get_registry_store};
use crate::detour::{guard_detour, hook_export, load_trampoline};
use registry_overlay::KeyResolution;

type FnNtCreateKey = unsafe extern "system" fn(
    *mut HANDLE,
    u32,
    *const OBJECT_ATTRIBUTES,
    u32,
    *const UNICODE_STRING,
    u32,
    *mut u32,
) -> NTSTATUS;
type FnNtOpenKey = unsafe extern "system" fn(*mut HANDLE, u32, *const OBJECT_ATTRIBUTES) -> NTSTATUS;
type FnNtOpenKeyEx = unsafe extern "system" fn(*mut HANDLE, u32, *const OBJECT_ATTRIBUTES, u32) -> NTSTATUS;
type FnNtSetValueKey =
    unsafe extern "system" fn(HANDLE, *const UNICODE_STRING, u32, u32, *const c_void, u32) -> NTSTATUS;
type FnNtDeleteValueKey = unsafe extern "system" fn(HANDLE, *const UNICODE_STRING) -> NTSTATUS;
type FnNtRenameKey = FnNtDeleteValueKey;
type FnNtDeleteKey = unsafe extern "system" fn(HANDLE) -> NTSTATUS;
type FnNtClose = FnNtDeleteKey;
type FnNtQueryValueKey = unsafe extern "system" fn(
    HANDLE,
    *const UNICODE_STRING,
    KEY_VALUE_INFORMATION_CLASS,
    *mut c_void,
    u32,
    *mut u32,
) -> NTSTATUS;

static REAL_NT_CREATE_KEY: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static REAL_NT_OPEN_KEY: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static REAL_NT_OPEN_KEY_EX: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static REAL_NT_SET_VALUE_KEY: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static REAL_NT_DELETE_VALUE_KEY: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static REAL_NT_DELETE_KEY: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static REAL_NT_RENAME_KEY: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static REAL_NT_QUERY_VALUE_KEY: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static REAL_NT_CLOSE: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());

/// A key the overlay can hold. `synthetic` marks a handle without a host key behind it.
pub(super) struct Key {
    pub(super) path: String,
    synthetic: bool,
}

/// The key open as `handle`, or none for a key outside the machine and user hives: a hive file an
/// application loaded for itself, whose content is that file and not the host's registry.
pub(super) fn key_of(handle: HANDLE) -> Option<Key> {
    match get_handle_table().resolve(handle) {
        KeyScope::Tracked { path, synthetic } => Some(Key {
            path: key_name::canonical(path),
            synthetic,
        }),
        KeyScope::Untracked => None,
    }
}

/// The key a create or open call names: a full path, or a path below the key it starts from.
///
/// # Safety
/// `attributes` must be null or the caller's valid object attributes.
pub(super) unsafe fn key_named_by(attributes: *const OBJECT_ATTRIBUTES) -> Option<Key> {
    // SAFETY: per the contract.
    let attributes = unsafe { attributes.as_ref() }?;
    let name = unsafe { text_of(attributes.ObjectName) };
    if attributes.RootDirectory.is_null() {
        return Some(Key {
            path: key_name::of_native_path(&name)?,
            synthetic: false,
        });
    }
    let base = key_of(attributes.RootDirectory)?;
    Some(Key {
        path: overlay_path(resolve_full_key(&base.path, &name)),
        synthetic: base.synthetic,
    })
}

/// # Safety
/// `string` must be null or a valid counted string.
unsafe fn text_of(string: *const UNICODE_STRING) -> String {
    // SAFETY: per the contract; `Length` counts bytes.
    unsafe {
        match string.as_ref() {
            Some(string) if !string.Buffer.is_null() => String::from_utf16_lossy(std::slice::from_raw_parts(
                string.Buffer,
                usize::from(string.Length) / size_of::<u16>(),
            )),
            _ => String::new(),
        }
    }
}

/// Opens `key` for a caller, through `host_open` when the host has it.
///
/// Why a host handle is not added to the handle table: it is closed through `NtClose`, which does
/// not look there, and its value then names another key. Windows tells the name when it is needed.
///
/// # Safety
/// `out` must be the caller's writable handle parameter, which `host_open` fills on success.
unsafe fn open_key(key: Key, out: *mut HANDLE, host_open: impl Fn() -> NTSTATUS) -> NTSTATUS {
    let resolution = get_registry_store().resolve_key(&key.path);
    if resolution == KeyResolution::Masked {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }
    let status = match key.synthetic {
        true => STATUS_OBJECT_NAME_NOT_FOUND,
        false => host_open(),
    };
    if status != STATUS_OBJECT_NAME_NOT_FOUND || resolution != KeyResolution::Virtual || out.is_null() {
        return status;
    }
    // SAFETY: `out` is non-null and writable per the contract.
    unsafe { *out = get_handle_table().register_virtual_handle(key.path) };
    STATUS_SUCCESS
}

pub(super) unsafe extern "system" fn hook_nt_open_key(
    out: *mut HANDLE,
    access: u32,
    attributes: *const OBJECT_ATTRIBUTES,
) -> NTSTATUS {
    let real_fn: FnNtOpenKey = unsafe { std::mem::transmute(load_trampoline(&REAL_NT_OPEN_KEY)) };
    // SAFETY (this and the hooks below): arguments are forwarded as the caller passed them.
    let host = || unsafe { real_fn(out, access, attributes) };
    guard_detour!(&IN_REG_HOOK, host(), unsafe {
        match key_named_by(attributes) {
            Some(key) => open_key(key, out, host),
            None => host(),
        }
    })
}

pub(super) unsafe extern "system" fn hook_nt_open_key_ex(
    out: *mut HANDLE,
    access: u32,
    attributes: *const OBJECT_ATTRIBUTES,
    options: u32,
) -> NTSTATUS {
    let real_fn: FnNtOpenKeyEx = unsafe { std::mem::transmute(load_trampoline(&REAL_NT_OPEN_KEY_EX)) };
    let host = || unsafe { real_fn(out, access, attributes, options) };
    guard_detour!(&IN_REG_HOOK, host(), unsafe {
        match key_named_by(attributes) {
            Some(key) => open_key(key, out, host),
            None => host(),
        }
    })
}

/// Creates the key in the overlay. On the host it is only ever opened, for reading.
pub(super) unsafe extern "system" fn hook_nt_create_key(
    out: *mut HANDLE,
    access: u32,
    attributes: *const OBJECT_ATTRIBUTES,
    title_index: u32,
    class: *const UNICODE_STRING,
    options: u32,
    disposition: *mut u32,
) -> NTSTATUS {
    let real_fn: FnNtCreateKey = unsafe { std::mem::transmute(load_trampoline(&REAL_NT_CREATE_KEY)) };
    let host = || unsafe { real_fn(out, access, attributes, title_index, class, options, disposition) };
    guard_detour!(&IN_REG_HOOK, host(), {
        let Some(key) = (unsafe { key_named_by(attributes) }) else {
            return host();
        };
        if out.is_null() {
            return STATUS_INVALID_PARAMETER;
        }
        let host_open: FnNtOpenKeyEx = unsafe { std::mem::transmute(load_trampoline(&REAL_NT_OPEN_KEY_EX)) };
        let on_host = !key.synthetic
            && unsafe { host_open(out, host_read_access(access), attributes, options) } == STATUS_SUCCESS;

        let store = get_registry_store();
        let existed = match store.resolve_key(&key.path) {
            KeyResolution::Virtual => true,
            KeyResolution::Masked => false,
            KeyResolution::PassThrough => on_host,
        };
        store.create_key(&key.path);
        tracing::debug!("NtCreateKey: virtual key -> {}", key.path);
        // SAFETY: both are the caller's out-parameters, null-checked.
        unsafe {
            if !on_host {
                *out = get_handle_table().register_virtual_handle(key.path);
            }
            if !disposition.is_null() {
                *disposition = match existed {
                    true => REG_OPENED_EXISTING_KEY,
                    false => REG_CREATED_NEW_KEY,
                };
            }
        }
        STATUS_SUCCESS
    })
}

unsafe extern "system" fn hook_nt_set_value_key(
    handle: HANDLE,
    name: *const UNICODE_STRING,
    title_index: u32,
    val_type: u32,
    data: *const c_void,
    size: u32,
) -> NTSTATUS {
    let real_fn: FnNtSetValueKey = unsafe { std::mem::transmute(load_trampoline(&REAL_NT_SET_VALUE_KEY)) };
    let host = || unsafe { real_fn(handle, name, title_index, val_type, data, size) };
    guard_detour!(&IN_REG_HOOK, host(), {
        let Some(key) = key_of(handle) else {
            return host();
        };
        // SAFETY: the caller supplies `size` bytes at `data` and a valid counted name.
        let (name, data) = unsafe { (text_of(name), value_bytes(data.cast(), size)) };
        tracing::debug!("NtSetValueKey [CoW Virtual Store]: {} / {name}", key.path);
        get_registry_store().set_value(&key.path, &name, val_type, data);
        STATUS_SUCCESS
    })
}

unsafe extern "system" fn hook_nt_delete_value_key(handle: HANDLE, name: *const UNICODE_STRING) -> NTSTATUS {
    let real_fn: FnNtDeleteValueKey =
        unsafe { std::mem::transmute(load_trampoline(&REAL_NT_DELETE_VALUE_KEY)) };
    guard_detour!(&IN_REG_HOOK, unsafe { real_fn(handle, name) }, {
        let Some(key) = key_of(handle) else {
            return unsafe { real_fn(handle, name) };
        };
        // SAFETY: the caller supplies a valid counted name.
        let name = unsafe { text_of(name) };
        let store = get_registry_store();
        if store.resolve_value(&key.path, &name) == ValueResolution::Masked {
            return STATUS_OBJECT_NAME_NOT_FOUND;
        }
        store.delete_value(&key.path, &name);
        tracing::debug!("NtDeleteValueKey [CoW Mask]: {} / {name}", key.path);
        STATUS_SUCCESS
    })
}

unsafe extern "system" fn hook_nt_delete_key(handle: HANDLE) -> NTSTATUS {
    let real_fn: FnNtDeleteKey = unsafe { std::mem::transmute(load_trampoline(&REAL_NT_DELETE_KEY)) };
    guard_detour!(&IN_REG_HOOK, unsafe { real_fn(handle) }, {
        let Some(key) = key_of(handle) else {
            return unsafe { real_fn(handle) };
        };
        get_registry_store().delete_key(&key.path);
        tracing::debug!("NtDeleteKey [CoW Tombstone]: {}", key.path);
        STATUS_SUCCESS
    })
}

/// Why refused: the overlay has no rename, and the host's key must keep its name.
unsafe extern "system" fn hook_nt_rename_key(handle: HANDLE, name: *const UNICODE_STRING) -> NTSTATUS {
    let real_fn: FnNtRenameKey = unsafe { std::mem::transmute(load_trampoline(&REAL_NT_RENAME_KEY)) };
    guard_detour!(&IN_REG_HOOK, unsafe { real_fn(handle, name) }, {
        let Some(key) = key_of(handle) else {
            return unsafe { real_fn(handle, name) };
        };
        tracing::error!("NtRenameKey: renaming '{}' is not supported; refused", key.path);
        STATUS_NOT_SUPPORTED
    })
}

unsafe extern "system" fn hook_nt_query_value_key(
    handle: HANDLE,
    name: *const UNICODE_STRING,
    class: KEY_VALUE_INFORMATION_CLASS,
    buffer: *mut c_void,
    capacity: u32,
    needed: *mut u32,
) -> NTSTATUS {
    let real_fn: FnNtQueryValueKey =
        unsafe { std::mem::transmute(load_trampoline(&REAL_NT_QUERY_VALUE_KEY)) };
    let host = || unsafe { real_fn(handle, name, class, buffer, capacity, needed) };
    guard_detour!(&IN_REG_HOOK, host(), {
        let Some(key) = key_of(handle) else {
            return host();
        };
        // SAFETY: the caller supplies a valid counted name.
        let value_name = unsafe { text_of(name) };
        match get_registry_store().resolve_value(&key.path, &value_name) {
            ValueResolution::Virtual { val_type, data } => {
                let Some(record) = Record::of_value(class, &value_name, val_type, &data) else {
                    return STATUS_INVALID_PARAMETER;
                };
                // SAFETY: the caller's buffer of `capacity` bytes and its size cell.
                unsafe { record.serve(buffer.cast(), capacity, needed) }
            }
            ValueResolution::Masked | ValueResolution::Corrupt => STATUS_OBJECT_NAME_NOT_FOUND,
            ValueResolution::PassThrough if key.synthetic => STATUS_OBJECT_NAME_NOT_FOUND,
            ValueResolution::PassThrough => host(),
        }
    })
}

/// Reads a value the host holds, in the form the caller asked for.
///
/// # Safety
/// `handle` must be a live host key; `buffer` writable for `capacity` bytes; `needed` null or writable.
pub(super) unsafe fn query_host_value(
    handle: HANDLE,
    name: &str,
    class: KEY_VALUE_INFORMATION_CLASS,
    buffer: *mut c_void,
    capacity: u32,
    needed: *mut u32,
) -> NTSTATUS {
    let real_fn: FnNtQueryValueKey =
        unsafe { std::mem::transmute(load_trampoline(&REAL_NT_QUERY_VALUE_KEY)) };
    let mut units = name.encode_utf16().collect::<Vec<_>>();
    // A value name has at most 16,383 characters, so its size in bytes fits.
    let size = (units.len() * size_of::<u16>()) as u16;
    let name = UNICODE_STRING {
        Length: size,
        MaximumLength: size,
        Buffer: units.as_mut_ptr(),
    };
    // SAFETY: per the contract; `name` outlives the call.
    unsafe { real_fn(handle, &name, class, buffer, capacity, needed) }
}

/// Closes a handle the engine made up. Windows does not know it, and in a process that asked for
/// strict handle checks, as Chromium's do, closing an unknown handle ends the process.
unsafe extern "system" fn hook_nt_close(handle: HANDLE) -> NTSTATUS {
    // Why the value is looked at first: the loader's own threads close handles too, and they lack
    // the thread storage that creating or waiting for the table needs.
    if may_be_synthetic(handle) && get_handle_table().close_synthetic(handle) {
        return STATUS_SUCCESS;
    }
    let real_fn: FnNtClose = unsafe { std::mem::transmute(load_trampoline(&REAL_NT_CLOSE)) };
    unsafe { real_fn(handle) }
}

/// A key or value in the form the kernel describes it.
pub(super) struct Record {
    bytes: Vec<u8>,
    /// The part before the name or data; a buffer that cannot hold it receives nothing.
    header: usize,
}

impl Record {
    /// `fields` come before `body`, the name or data.
    pub(super) fn new(fields: &[u32], body: &[u8]) -> Self {
        let mut bytes = fields
            .iter()
            .flat_map(|field| field.to_ne_bytes())
            .collect::<Vec<_>>();
        let header = bytes.len();
        bytes.extend_from_slice(body);
        Self { bytes, header }
    }

    #[cfg(test)]
    pub(super) fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// `None` for an information class Windows does not document for values.
    pub(super) fn of_value(
        class: KEY_VALUE_INFORMATION_CLASS,
        name: &str,
        val_type: u32,
        data: &[u8],
    ) -> Option<Self> {
        const TITLE_INDEX: u32 = 0;
        let name = name.encode_utf16().flat_map(u16::to_ne_bytes).collect::<Vec<_>>();
        let (name_size, data_size) = (name.len() as u32, data.len() as u32);

        #[allow(non_upper_case_globals, reason = "the names Windows gives these constants")]
        match class {
            KeyValueBasicInformation => Some(Self::new(&[TITLE_INDEX, val_type, name_size], &name)),
            KeyValuePartialInformation => Some(Self::new(&[TITLE_INDEX, val_type, data_size], data)),
            KeyValuePartialInformationAlign64 => Some(Self::new(&[val_type, data_size], data)),
            KeyValueFullInformation | KeyValueFullInformationAlign64 => {
                const HEADER: usize = 5 * size_of::<u32>();
                let data_offset = (HEADER + name.len()).next_multiple_of(size_of::<u64>());
                let mut body = name;
                body.resize(data_offset - HEADER, 0);
                body.extend_from_slice(data);
                Some(Self::new(
                    &[TITLE_INDEX, val_type, data_offset as u32, data_size, name_size],
                    &body,
                ))
            }
            _ => None,
        }
    }

    /// # Safety
    /// `buffer` must be writable for `capacity` bytes, and `needed` null or writable.
    pub(super) unsafe fn serve(&self, buffer: *mut u8, capacity: u32, needed: *mut u32) -> NTSTATUS {
        let capacity = if buffer.is_null() { 0 } else { capacity as usize };
        // SAFETY: per the contract; the copy is bounded by both lengths.
        unsafe {
            if !needed.is_null() {
                *needed = self.bytes.len() as u32;
            }
            if capacity < self.header {
                return STATUS_BUFFER_TOO_SMALL;
            }
            std::ptr::copy_nonoverlapping(self.bytes.as_ptr(), buffer, capacity.min(self.bytes.len()));
        }
        match capacity < self.bytes.len() {
            true => STATUS_BUFFER_OVERFLOW,
            false => STATUS_SUCCESS,
        }
    }
}

pub(super) fn init_hooks() {
    // SAFETY: ntdll is mapped in every process.
    let ntdll = unsafe { GetModuleHandleW(windows_sys::core::w!("ntdll.dll")) };
    // Why NtClose comes first and the creators last: a handle made up by one of the others must
    // already be closable.
    let hooks: [(&str, &AtomicPtr<c_void>, *mut c_void); 9] = [
        ("NtClose", &REAL_NT_CLOSE, hook_nt_close as *mut c_void),
        (
            "NtSetValueKey",
            &REAL_NT_SET_VALUE_KEY,
            hook_nt_set_value_key as *mut c_void,
        ),
        (
            "NtDeleteValueKey",
            &REAL_NT_DELETE_VALUE_KEY,
            hook_nt_delete_value_key as *mut c_void,
        ),
        (
            "NtDeleteKey",
            &REAL_NT_DELETE_KEY,
            hook_nt_delete_key as *mut c_void,
        ),
        (
            "NtRenameKey",
            &REAL_NT_RENAME_KEY,
            hook_nt_rename_key as *mut c_void,
        ),
        (
            "NtQueryValueKey",
            &REAL_NT_QUERY_VALUE_KEY,
            hook_nt_query_value_key as *mut c_void,
        ),
        ("NtOpenKey", &REAL_NT_OPEN_KEY, hook_nt_open_key as *mut c_void),
        (
            "NtOpenKeyEx",
            &REAL_NT_OPEN_KEY_EX,
            hook_nt_open_key_ex as *mut c_void,
        ),
        (
            "NtCreateKey",
            &REAL_NT_CREATE_KEY,
            hook_nt_create_key as *mut c_void,
        ),
    ];
    for (api, slot, hook) in hooks {
        if !hook_export(ntdll, api, slot, hook) {
            tracing::error!("{api}: hook not attached; direct calls to it reach the host registry");
        }
    }
    super::native_keys::init_hooks();
}

#[cfg(test)]
mod tests {
    use super::*;

    const REG_SZ: u32 = 1;

    fn field(record: &Record, index: usize) -> u32 {
        let start = index * size_of::<u32>();
        u32::from_ne_bytes(record.bytes[start..start + 4].try_into().expect("four bytes"))
    }

    #[test]
    fn value_records_follow_the_documented_layouts() {
        let record = |class| Record::of_value(class, "ab", REG_SZ, b"data!").expect("a documented class");

        // KEY_VALUE_PARTIAL_INFORMATION: TitleIndex, Type, DataLength, Data.
        let partial = record(KeyValuePartialInformation);
        assert_eq!([field(&partial, 1), field(&partial, 2)], [REG_SZ, 5]);
        assert_eq!(&partial.bytes[12..], b"data!");

        // KEY_VALUE_BASIC_INFORMATION: TitleIndex, Type, NameLength, Name.
        let basic = record(KeyValueBasicInformation);
        assert_eq!(field(&basic, 2), 4);
        assert_eq!(&basic.bytes[12..], b"a\0b\0");

        // KEY_VALUE_FULL_INFORMATION: TitleIndex, Type, DataOffset, DataLength, NameLength, Name.
        let full = record(KeyValueFullInformation);
        assert_eq!([field(&full, 3), field(&full, 4)], [5, 4]);
        assert_eq!(&full.bytes[20..24], b"a\0b\0");
        assert_eq!(&full.bytes[field(&full, 2) as usize..], b"data!");
    }

    #[test]
    fn a_short_buffer_reports_the_size_it_needs() {
        let record =
            Record::of_value(KeyValuePartialInformation, "", REG_SZ, b"data!").expect("a documented class");
        let mut buffer = [0u8; 17];
        let mut serve = |capacity| {
            let mut needed = 0;
            // SAFETY: `capacity` never exceeds the buffer.
            let status = unsafe { record.serve(buffer.as_mut_ptr(), capacity, &mut needed) };
            (status, needed)
        };

        assert_eq!(serve(0), (STATUS_BUFFER_TOO_SMALL, 17));
        assert_eq!(serve(12), (STATUS_BUFFER_OVERFLOW, 17));
        assert_eq!(serve(17), (STATUS_SUCCESS, 17));
        assert_eq!(&buffer[12..], b"data!");
    }
}
