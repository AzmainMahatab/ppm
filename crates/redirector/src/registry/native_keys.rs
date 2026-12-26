//! What `ntdll.dll` tells about a key and does with its handle, for keys the overlay holds.
//!
//! # Why
//! A key that exists only in the overlay has a handle the engine made up. Windows' own code passes it
//! on to calls beneath the `Reg*` functions: COM asks for the key's name, `RegCopyTreeW` lists it,
//! others duplicate the handle or wait for changes. Each failed there with "the handle is invalid".
//! Listings also have to show the overlay's entries, whoever asks.
//!
//! # What is not covered
//! A wait for changes to a key does not end when the application changes the overlay. A transaction
//! is not kept: its changes count at once and stay when it is rolled back.

use std::ffi::c_void;
use std::sync::OnceLock;
use std::sync::atomic::AtomicPtr;

use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::System::Registry::{
    KEY_INFORMATION_CLASS, KEY_VALUE_INFORMATION_CLASS, KeyBasicInformation, KeyCachedInformation,
    KeyFlagsInformation, KeyFullInformation, KeyHandleTagsInformation, KeyNameInformation,
    KeyNodeInformation, KeyVirtualizationInformation,
};
use windows_sys::Win32::Foundation::{
    HANDLE, NTSTATUS, STATUS_INVALID_PARAMETER, STATUS_KEY_DELETED, STATUS_NO_MORE_ENTRIES,
    STATUS_OBJECT_NAME_NOT_FOUND, STATUS_SUCCESS, UNICODE_STRING,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Registry::{HKEY, HKEY_CURRENT_USER, KEY_READ, RegOpenKeyExW};
use windows_sys::core::w;

use super::enumeration::{KeyView, ValueOrigin};
use super::handle_table::{get_handle_table, may_be_synthetic};
use super::hooks::{IN_REG_HOOK, Listing, listing_for};
use super::key_name;
use super::native::{self, Record};
use super::store::{ValueResolution, get_registry_store};
use crate::detour::{guard_detour, hook_export, load_trampoline};

type FnNtQueryKey =
    unsafe extern "system" fn(HANDLE, KEY_INFORMATION_CLASS, *mut c_void, u32, *mut u32) -> NTSTATUS;
type FnNtEnumerateKey =
    unsafe extern "system" fn(HANDLE, u32, KEY_INFORMATION_CLASS, *mut c_void, u32, *mut u32) -> NTSTATUS;
type FnNtDuplicateObject =
    unsafe extern "system" fn(HANDLE, HANDLE, HANDLE, *mut HANDLE, u32, u32, u32) -> NTSTATUS;
type FnNtNotifyChangeKey = unsafe extern "system" fn(
    HANDLE,
    HANDLE,
    *const c_void,
    *const c_void,
    *mut c_void,
    u32,
    u8,
    *mut c_void,
    u32,
    u8,
) -> NTSTATUS;
type FnNtQuerySecurityObject = unsafe extern "system" fn(HANDLE, u32, *mut c_void, u32, *mut u32) -> NTSTATUS;
type FnNtSetSecurityObject = unsafe extern "system" fn(HANDLE, u32, *mut c_void) -> NTSTATUS;
type FnNtSetInformationKey = unsafe extern "system" fn(HANDLE, i32, *const c_void, u32) -> NTSTATUS;
type FnNtFlushKey = unsafe extern "system" fn(HANDLE) -> NTSTATUS;
type FnNtCreateKeyTransacted = unsafe extern "system" fn(
    *mut HANDLE,
    u32,
    *const OBJECT_ATTRIBUTES,
    u32,
    *const UNICODE_STRING,
    u32,
    HANDLE,
    *mut u32,
) -> NTSTATUS;
type FnNtOpenKeyTransacted =
    unsafe extern "system" fn(*mut HANDLE, u32, *const OBJECT_ATTRIBUTES, HANDLE) -> NTSTATUS;
type FnNtOpenKeyTransactedEx =
    unsafe extern "system" fn(*mut HANDLE, u32, *const OBJECT_ATTRIBUTES, u32, HANDLE) -> NTSTATUS;

static REAL_NT_QUERY_KEY: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static REAL_NT_ENUMERATE_KEY: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static REAL_NT_ENUMERATE_VALUE_KEY: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static REAL_NT_DUPLICATE_OBJECT: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static REAL_NT_NOTIFY_CHANGE_KEY: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static REAL_NT_QUERY_SECURITY_OBJECT: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static REAL_NT_SET_SECURITY_OBJECT: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static REAL_NT_SET_INFORMATION_KEY: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static REAL_NT_FLUSH_KEY: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static REAL_NT_CREATE_KEY_TRANSACTED: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static REAL_NT_OPEN_KEY_TRANSACTED: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static REAL_NT_OPEN_KEY_TRANSACTED_EX: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());

/// The merged counts of a key, lengths in bytes of UTF-16 as the kernel reports them.
struct Counts {
    subkeys: u32,
    longest_subkey: u32,
    values: u32,
    longest_value: u32,
    longest_data: u32,
}

impl Counts {
    /// `host_data` is the longest value the host holds in this key.
    fn of(listing: &Listing, host_data: u32) -> Self {
        let KeyView { subkeys, values } = &*listing.view;
        let bytes = |name: &str| (name.encode_utf16().count() * size_of::<u16>()) as u32;
        let store = get_registry_store();
        let overlay_data = values
            .iter()
            .filter_map(|value| store.overlay_value_len(&listing.path, &value.name))
            .max();
        Self {
            subkeys: subkeys.len() as u32,
            longest_subkey: subkeys.iter().map(|name| bytes(name)).max().unwrap_or(0),
            values: values.len() as u32,
            longest_value: values.iter().map(|value| bytes(&value.name)).max().unwrap_or(0),
            longest_data: host_data.max(overlay_data.unwrap_or(0) as u32),
        }
    }
}

/// The time of the last change, which the overlay does not record; zero is "unknown".
const NO_TIME: [u32; 2] = [0, 0];
const TITLE_INDEX: u32 = 0;
/// The offset that says "no class".
const NO_CLASS: u32 = u32::MAX;

/// The first count in `KEY_FULL_INFORMATION`, as an index of `u32`. The order there is: time (two),
/// title, class offset, class length, subkeys, longest subkey, longest class, values, longest value
/// name, longest data.
const FULL_SUBKEYS: usize = 5;
/// The same in `KEY_CACHED_INFORMATION`: time (two), title, subkeys, longest subkey, values, longest
/// value name, longest data, name length.
const CACHED_SUBKEYS: usize = 3;

fn utf16_bytes(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_ne_bytes).collect()
}

fn leaf(path: &str) -> &str {
    path.rsplit('\\').next().unwrap_or(path)
}

/// What `NtQueryKey` answers for a key without a host key behind it. `None` for a class of
/// information that describes something the overlay has not.
#[allow(non_upper_case_globals, reason = "the names Windows gives these constants")]
fn describe(class: KEY_INFORMATION_CLASS, path: &str, counts: impl Fn() -> Counts) -> Option<Record> {
    let [low, high] = NO_TIME;
    let name = utf16_bytes(leaf(path));
    let record = match class {
        KeyBasicInformation | KeyNodeInformation => named(class, leaf(path))?,
        KeyFullInformation => {
            let of = counts();
            Record::new(
                &[
                    low,
                    high,
                    TITLE_INDEX,
                    NO_CLASS,
                    0,
                    of.subkeys,
                    of.longest_subkey,
                    0,
                    of.values,
                    of.longest_value,
                    of.longest_data,
                ],
                &[],
            )
        }
        KeyCachedInformation => {
            let of = counts();
            // The last field only fills the structure up to its alignment.
            Record::new(
                &[
                    low,
                    high,
                    TITLE_INDEX,
                    of.subkeys,
                    of.longest_subkey,
                    of.values,
                    of.longest_value,
                    of.longest_data,
                    name.len() as u32,
                    0,
                ],
                &[],
            )
        }
        KeyNameInformation => {
            let full = utf16_bytes(&key_name::to_native(path));
            Record::new(&[full.len() as u32], &full)
        }
        KeyFlagsInformation => Record::new(&[0, 0, 0], &[]),
        KeyVirtualizationInformation | KeyHandleTagsInformation => Record::new(&[0], &[]),
        _ => return None,
    };
    Some(record)
}

/// A key by its own name, as listings give it.
#[allow(non_upper_case_globals, reason = "the names Windows gives these constants")]
fn named(class: KEY_INFORMATION_CLASS, name: &str) -> Option<Record> {
    let [low, high] = NO_TIME;
    let name = utf16_bytes(name);
    let size = name.len() as u32;
    match class {
        KeyBasicInformation => Some(Record::new(&[low, high, TITLE_INDEX, size], &name)),
        KeyNodeInformation => Some(Record::new(&[low, high, TITLE_INDEX, NO_CLASS, 0, size], &name)),
        _ => None,
    }
}

/// The merged listing of an open key.
///
/// `Err(None)` for a key outside the overlay's reach, which the host answers for.
fn listing_of(handle: HANDLE) -> Result<Listing, Option<NTSTATUS>> {
    if native::key_of(handle).is_none() {
        return Err(None);
    }
    // SAFETY: the handle is the one the intercepted call was made on, and names a key.
    unsafe { listing_for(handle.cast()) }.map_err(|_| Some(STATUS_KEY_DELETED))
}

unsafe extern "system" fn hook_nt_query_key(
    handle: HANDLE,
    class: KEY_INFORMATION_CLASS,
    buffer: *mut c_void,
    capacity: u32,
    needed: *mut u32,
) -> NTSTATUS {
    let real_fn: FnNtQueryKey = unsafe { std::mem::transmute(load_trampoline(&REAL_NT_QUERY_KEY)) };
    // SAFETY (this and the hooks below): arguments are forwarded as the caller passed them.
    let host = || unsafe { real_fn(handle, class, buffer, capacity, needed) };
    #[allow(non_upper_case_globals, reason = "the names Windows gives these constants")]
    let first_count = match class {
        KeyFullInformation => Some(FULL_SUBKEYS),
        KeyCachedInformation => Some(CACHED_SUBKEYS),
        _ => None,
    };
    if may_be_synthetic(handle) {
        // Why no guard: nothing here reads the host's registry, and Windows' own code asks from
        // inside a `Reg*` function, where the guard would let the call through to the host.
        let Some(key) = native::key_of(handle) else {
            return host();
        };
        let empty = || Counts {
            subkeys: 0,
            longest_subkey: 0,
            values: 0,
            longest_value: 0,
            longest_data: 0,
        };
        let counts = || listing_of(handle).map_or_else(|_| empty(), |listing| Counts::of(&listing, 0));
        return match describe(class, &key.path, counts) {
            // SAFETY: the caller's buffer of `capacity` bytes and its size cell.
            Some(record) => unsafe { record.serve(buffer.cast(), capacity, needed) },
            None => STATUS_INVALID_PARAMETER,
        };
    }
    let Some(first_count) = first_count else {
        return host();
    };
    guard_detour!(&IN_REG_HOOK, host(), {
        let status = host();
        if status != STATUS_SUCCESS {
            return status;
        }
        let Ok(listing) = listing_of(handle) else {
            return status;
        };
        // SAFETY: on success the buffer holds the whole structure, whose fields are `u32`s at these
        // places; the kernel requires its alignment.
        unsafe {
            let fields = buffer.cast::<u32>();
            let write = |index: usize, value: u32| fields.add(index).write_unaligned(value);
            let values = first_count + if class == KeyFullInformation { 3 } else { 2 };
            let counts = Counts::of(&listing, fields.add(values + 2).read_unaligned());
            write(first_count, counts.subkeys);
            write(first_count + 1, counts.longest_subkey);
            write(values, counts.values);
            write(values + 1, counts.longest_value);
            write(values + 2, counts.longest_data);
        }
        status
    })
}

unsafe extern "system" fn hook_nt_enumerate_key(
    handle: HANDLE,
    index: u32,
    class: KEY_INFORMATION_CLASS,
    buffer: *mut c_void,
    capacity: u32,
    needed: *mut u32,
) -> NTSTATUS {
    let real_fn: FnNtEnumerateKey = unsafe { std::mem::transmute(load_trampoline(&REAL_NT_ENUMERATE_KEY)) };
    let host = || unsafe { real_fn(handle, index, class, buffer, capacity, needed) };
    guard_detour!(&IN_REG_HOOK, host(), {
        let listing = match listing_of(handle) {
            Ok(listing) => listing,
            Err(Some(status)) => return status,
            Err(None) => return host(),
        };
        let Some(name) = listing.view.subkeys.get(index as usize) else {
            return STATUS_NO_MORE_ENTRIES;
        };
        match named(class, name) {
            // SAFETY: the caller's buffer of `capacity` bytes and its size cell.
            Some(record) => unsafe { record.serve(buffer.cast(), capacity, needed) },
            None => STATUS_INVALID_PARAMETER,
        }
    })
}

unsafe extern "system" fn hook_nt_enumerate_value_key(
    handle: HANDLE,
    index: u32,
    class: KEY_VALUE_INFORMATION_CLASS,
    buffer: *mut c_void,
    capacity: u32,
    needed: *mut u32,
) -> NTSTATUS {
    let real_fn: FnNtEnumerateKey =
        unsafe { std::mem::transmute(load_trampoline(&REAL_NT_ENUMERATE_VALUE_KEY)) };
    let host = || unsafe { real_fn(handle, index, class, buffer, capacity, needed) };
    guard_detour!(&IN_REG_HOOK, host(), {
        let listing = match listing_of(handle) {
            Ok(listing) => listing,
            Err(Some(status)) => return status,
            Err(None) => return host(),
        };
        let Some(value) = listing.view.values.get(index as usize) else {
            return STATUS_NO_MORE_ENTRIES;
        };
        if value.origin == ValueOrigin::Host {
            // SAFETY: the caller's buffer and size cell, on the caller's live host key.
            return unsafe { native::query_host_value(handle, &value.name, class, buffer, capacity, needed) };
        }
        let ValueResolution::Virtual { val_type, data } =
            get_registry_store().resolve_value(&listing.path, &value.name)
        else {
            // Another process deleted it since the listing was made.
            return STATUS_OBJECT_NAME_NOT_FOUND;
        };
        match Record::of_value(class, &value.name, val_type, &data) {
            // SAFETY: the caller's buffer of `capacity` bytes and its size cell.
            Some(record) => unsafe { record.serve(buffer.cast(), capacity, needed) },
            None => STATUS_INVALID_PARAMETER,
        }
    })
}

/// Gives the copy of a made-up handle a value of its own, so that each is closed on its own.
///
/// A copy for another process fails as before: the key exists in this one only.
unsafe extern "system" fn hook_nt_duplicate_object(
    source_process: HANDLE,
    source: HANDLE,
    target_process: HANDLE,
    target: *mut HANDLE,
    access: u32,
    attributes: u32,
    options: u32,
) -> NTSTATUS {
    const DUPLICATE_CLOSE_SOURCE: u32 = 1;
    /// `NtCurrentProcess()`.
    const THIS_PROCESS: HANDLE = -1isize as HANDLE;

    // Why the value is looked at first: this runs for handles of every kind, on the loader's own
    // threads too.
    if may_be_synthetic(source)
        && source_process == THIS_PROCESS
        && target_process == THIS_PROCESS
        && !target.is_null()
        && let Some(key) = native::key_of(source)
    {
        let table = get_handle_table();
        // SAFETY: checked above; the caller's out-parameter.
        unsafe { *target = table.register_virtual_handle(key.path) };
        if options & DUPLICATE_CLOSE_SOURCE != 0 {
            table.close_synthetic(source);
        }
        return STATUS_SUCCESS;
    }
    let real_fn: FnNtDuplicateObject =
        unsafe { std::mem::transmute(load_trampoline(&REAL_NT_DUPLICATE_OBJECT)) };
    unsafe {
        real_fn(
            source_process,
            source,
            target_process,
            target,
            access,
            attributes,
            options,
        )
    }
}

/// A key of the host that answers in place of one it does not have, for what the overlay does not
/// record: who may use a key, and a wait for changes.
fn stand_in() -> Option<HANDLE> {
    static SOFTWARE: OnceLock<usize> = OnceLock::new();
    let key = *SOFTWARE.get_or_init(|| {
        let mut key: HKEY = std::ptr::null_mut();
        // SAFETY: a plain open of a key every user has; it stays open for the life of the process.
        let status = {
            let _host = super::hooks::asking_host();
            unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, w!("Software"), 0, KEY_READ, &mut key) }
        };
        if status != 0 {
            tracing::error!("the user's Software key cannot be opened ({status})");
            return 0;
        }
        get_handle_table().close_handle(key.cast());
        key as usize
    });
    (key != 0).then_some(key as HANDLE)
}

/// `handle`, or the host key that answers for it.
fn answering_key(handle: HANDLE) -> HANDLE {
    match may_be_synthetic(handle) && native::key_of(handle).is_some() {
        true => stand_in().unwrap_or(handle),
        false => handle,
    }
}

unsafe extern "system" fn hook_nt_notify_change_key(
    handle: HANDLE,
    event: HANDLE,
    routine: *const c_void,
    context: *const c_void,
    status: *mut c_void,
    filter: u32,
    tree: u8,
    buffer: *mut c_void,
    size: u32,
    asynchronous: u8,
) -> NTSTATUS {
    let real_fn: FnNtNotifyChangeKey =
        unsafe { std::mem::transmute(load_trampoline(&REAL_NT_NOTIFY_CHANGE_KEY)) };
    unsafe {
        real_fn(
            answering_key(handle),
            event,
            routine,
            context,
            status,
            filter,
            tree,
            buffer,
            size,
            asynchronous,
        )
    }
}

unsafe extern "system" fn hook_nt_query_security_object(
    handle: HANDLE,
    parts: u32,
    descriptor: *mut c_void,
    size: u32,
    needed: *mut u32,
) -> NTSTATUS {
    let real_fn: FnNtQuerySecurityObject =
        unsafe { std::mem::transmute(load_trampoline(&REAL_NT_QUERY_SECURITY_OBJECT)) };
    unsafe { real_fn(answering_key(handle), parts, descriptor, size, needed) }
}

/// Who may use a key of the overlay is not kept: only the application itself reaches it.
unsafe extern "system" fn hook_nt_set_security_object(
    handle: HANDLE,
    parts: u32,
    descriptor: *mut c_void,
) -> NTSTATUS {
    if may_be_synthetic(handle) && native::key_of(handle).is_some() {
        return STATUS_SUCCESS;
    }
    let real_fn: FnNtSetSecurityObject =
        unsafe { std::mem::transmute(load_trampoline(&REAL_NT_SET_SECURITY_OBJECT)) };
    unsafe { real_fn(handle, parts, descriptor) }
}

unsafe extern "system" fn hook_nt_set_information_key(
    handle: HANDLE,
    class: i32,
    information: *const c_void,
    size: u32,
) -> NTSTATUS {
    if may_be_synthetic(handle) && native::key_of(handle).is_some() {
        return STATUS_SUCCESS;
    }
    let real_fn: FnNtSetInformationKey =
        unsafe { std::mem::transmute(load_trampoline(&REAL_NT_SET_INFORMATION_KEY)) };
    unsafe { real_fn(handle, class, information, size) }
}

/// The overlay writes every change at once, so there is nothing left to write for its keys.
unsafe extern "system" fn hook_nt_flush_key(handle: HANDLE) -> NTSTATUS {
    if may_be_synthetic(handle) && native::key_of(handle).is_some() {
        return STATUS_SUCCESS;
    }
    let real_fn: FnNtFlushKey = unsafe { std::mem::transmute(load_trampoline(&REAL_NT_FLUSH_KEY)) };
    unsafe { real_fn(handle) }
}

unsafe extern "system" fn hook_nt_create_key_transacted(
    out: *mut HANDLE,
    access: u32,
    attributes: *const OBJECT_ATTRIBUTES,
    title_index: u32,
    class: *const UNICODE_STRING,
    options: u32,
    transaction: HANDLE,
    disposition: *mut u32,
) -> NTSTATUS {
    // SAFETY: the caller's object attributes.
    if unsafe { native::key_named_by(attributes) }.is_some() {
        return unsafe {
            native::hook_nt_create_key(out, access, attributes, title_index, class, options, disposition)
        };
    }
    let real_fn: FnNtCreateKeyTransacted =
        unsafe { std::mem::transmute(load_trampoline(&REAL_NT_CREATE_KEY_TRANSACTED)) };
    unsafe {
        real_fn(
            out,
            access,
            attributes,
            title_index,
            class,
            options,
            transaction,
            disposition,
        )
    }
}

unsafe extern "system" fn hook_nt_open_key_transacted(
    out: *mut HANDLE,
    access: u32,
    attributes: *const OBJECT_ATTRIBUTES,
    transaction: HANDLE,
) -> NTSTATUS {
    // SAFETY: the caller's object attributes.
    if unsafe { native::key_named_by(attributes) }.is_some() {
        return unsafe { native::hook_nt_open_key(out, access, attributes) };
    }
    let real_fn: FnNtOpenKeyTransacted =
        unsafe { std::mem::transmute(load_trampoline(&REAL_NT_OPEN_KEY_TRANSACTED)) };
    unsafe { real_fn(out, access, attributes, transaction) }
}

unsafe extern "system" fn hook_nt_open_key_transacted_ex(
    out: *mut HANDLE,
    access: u32,
    attributes: *const OBJECT_ATTRIBUTES,
    options: u32,
    transaction: HANDLE,
) -> NTSTATUS {
    // SAFETY: the caller's object attributes.
    if unsafe { native::key_named_by(attributes) }.is_some() {
        return unsafe { native::hook_nt_open_key_ex(out, access, attributes, options) };
    }
    let real_fn: FnNtOpenKeyTransactedEx =
        unsafe { std::mem::transmute(load_trampoline(&REAL_NT_OPEN_KEY_TRANSACTED_EX)) };
    unsafe { real_fn(out, access, attributes, options, transaction) }
}

pub(super) fn init_hooks() {
    // SAFETY: ntdll is mapped in every process.
    let ntdll = unsafe { GetModuleHandleW(w!("ntdll.dll")) };
    let hooks: [(&str, &AtomicPtr<c_void>, *mut c_void); 12] = [
        ("NtQueryKey", &REAL_NT_QUERY_KEY, hook_nt_query_key as *mut c_void),
        (
            "NtEnumerateKey",
            &REAL_NT_ENUMERATE_KEY,
            hook_nt_enumerate_key as *mut c_void,
        ),
        (
            "NtEnumerateValueKey",
            &REAL_NT_ENUMERATE_VALUE_KEY,
            hook_nt_enumerate_value_key as *mut c_void,
        ),
        (
            "NtDuplicateObject",
            &REAL_NT_DUPLICATE_OBJECT,
            hook_nt_duplicate_object as *mut c_void,
        ),
        (
            "NtNotifyChangeKey",
            &REAL_NT_NOTIFY_CHANGE_KEY,
            hook_nt_notify_change_key as *mut c_void,
        ),
        (
            "NtQuerySecurityObject",
            &REAL_NT_QUERY_SECURITY_OBJECT,
            hook_nt_query_security_object as *mut c_void,
        ),
        (
            "NtSetSecurityObject",
            &REAL_NT_SET_SECURITY_OBJECT,
            hook_nt_set_security_object as *mut c_void,
        ),
        (
            "NtSetInformationKey",
            &REAL_NT_SET_INFORMATION_KEY,
            hook_nt_set_information_key as *mut c_void,
        ),
        ("NtFlushKey", &REAL_NT_FLUSH_KEY, hook_nt_flush_key as *mut c_void),
        (
            "NtCreateKeyTransacted",
            &REAL_NT_CREATE_KEY_TRANSACTED,
            hook_nt_create_key_transacted as *mut c_void,
        ),
        (
            "NtOpenKeyTransacted",
            &REAL_NT_OPEN_KEY_TRANSACTED,
            hook_nt_open_key_transacted as *mut c_void,
        ),
        (
            "NtOpenKeyTransactedEx",
            &REAL_NT_OPEN_KEY_TRANSACTED_EX,
            hook_nt_open_key_transacted_ex as *mut c_void,
        ),
    ];
    for (api, slot, hook) in hooks {
        if !hook_export(ntdll, api, slot, hook) {
            tracing::error!("{api}: hook not attached; keys of the overlay are unknown to it");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fields(record: &Record) -> Vec<u32> {
        let (words, _) = record.bytes().as_chunks::<4>();
        words.iter().map(|word| u32::from_ne_bytes(*word)).collect()
    }

    #[test]
    fn a_key_is_described_in_the_documented_layouts() {
        let counts = || Counts {
            subkeys: 2,
            longest_subkey: 6,
            values: 3,
            longest_value: 8,
            longest_data: 10,
        };
        let describe = |class| describe(class, r"HKCU\Software\App", counts).expect("a documented class");

        // KEY_FULL_INFORMATION: …, SubKeys, MaxNameLen, MaxClassLen, Values, MaxValueNameLen, MaxValueDataLen.
        assert_eq!(fields(&describe(KeyFullInformation))[5..], [2, 6, 0, 3, 8, 10]);
        // KEY_CACHED_INFORMATION: …, SubKeys, MaxNameLen, Values, MaxValueNameLen, MaxValueDataLen, NameLength.
        assert_eq!(fields(&describe(KeyCachedInformation))[3..9], [2, 6, 3, 8, 10, 6]);
        // KEY_BASIC_INFORMATION: LastWriteTime, TitleIndex, NameLength, Name.
        let basic = describe(KeyBasicInformation);
        assert_eq!(fields(&basic)[3], 6);
        assert_eq!(&basic.bytes()[16..], b"A\0p\0p\0");
    }
}
