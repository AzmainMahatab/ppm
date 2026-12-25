//! Registry calls made directly to `ntdll.dll`, as Chromium's launcher module makes them, stay in
//! the overlay. The harness checks that the host tree is unchanged afterwards.

use std::ffi::c_void;
use std::ptr;

use windows_sys::Wdk::Foundation::{NtClose, OBJECT_ATTRIBUTES};
use windows_sys::Wdk::System::Registry::{
    KeyValuePartialInformation, NtCreateKey, NtDeleteValueKey, NtOpenKey, NtQueryValueKey, NtSetValueKey,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, HANDLE, NTSTATUS, OBJ_CASE_INSENSITIVE, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_SUCCESS,
    UNICODE_STRING,
};
use windows_sys::Win32::System::Registry::{KEY_ALL_ACCESS, KEY_READ, REG_SZ};

use super::names::{expect_value, user_sid};

/// A counted string over text that outlives it.
struct Name {
    text: Vec<u16>,
}

impl Name {
    fn new(text: &str) -> Self {
        Self {
            text: text.encode_utf16().collect(),
        }
    }

    fn as_counted(&self) -> UNICODE_STRING {
        let size = size_of_val(self.text.as_slice()) as u16;
        UNICODE_STRING {
            Length: size,
            MaximumLength: size,
            Buffer: self.text.as_ptr().cast_mut(),
        }
    }
}

fn check(api: &str, status: NTSTATUS, expected: NTSTATUS) -> Result<(), String> {
    match status == expected {
        true => Ok(()),
        false => Err(format!(
            "{api} returned {status:#010x}, expected {expected:#010x}"
        )),
    }
}

pub(super) fn run(root: &str) -> Result<(), String> {
    let users = format!(r"\REGISTRY\USER\{}", user_sid()?);
    // One key the harness seeded on the host, and one that exists nowhere.
    for subkey in [root.to_string(), format!(r"{root}\NativeOnly")] {
        writes_stay_in_the_overlay(&format!(r"{users}\{subkey}"), &subkey)
            .map_err(|error| format!("native calls on '{subkey}': {error}"))?;
    }
    a_thread_without_storage_can_call(&users)
}

/// Regression: every ARM64 application crashed when Windows' loader, on a thread it had started
/// without thread-local storage, read a key.
///
/// Why the storage is taken away for the calls: such a thread cannot be started on purpose on every
/// architecture. Nothing between the two swaps uses it but the engine.
fn a_thread_without_storage_can_call(existing: &str) -> Result<(), String> {
    let path = Name::new(existing);
    let path = path.as_counted();
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        ObjectName: &path,
        Attributes: OBJ_CASE_INSENSITIVE,
        ..Default::default()
    };
    let mut key: HANDLE = ptr::null_mut();
    // SAFETY: the storage pointer is put back on the same thread before anything else runs.
    let (opened, closed) = unsafe {
        let storage = swap_thread_storage(ptr::null_mut());
        let opened = NtOpenKey(&mut key, KEY_READ, &attributes);
        let closed = NtClose(key);
        swap_thread_storage(storage);
        (opened, closed)
    };
    check("NtOpenKey without thread storage", opened, STATUS_SUCCESS)?;
    check("NtClose without thread storage", closed, STATUS_SUCCESS)
}

/// Replaces ThreadLocalStoragePointer in the thread's environment block and returns the old one.
///
/// # Safety
/// No thread-local may be used until the old value is back.
unsafe fn swap_thread_storage(new: *mut c_void) -> *mut c_void {
    let old: *mut c_void;
    // SAFETY: the field's place is part of the ABI; the rest is per the contract.
    unsafe {
        #[cfg(target_arch = "x86_64")]
        std::arch::asm!("mov {old}, gs:[0x58]", "mov gs:[0x58], {new}", old = out(reg) old, new = in(reg) new);
        #[cfg(target_arch = "x86")]
        std::arch::asm!("mov {old}, fs:[0x2C]", "mov fs:[0x2C], {new}", old = out(reg) old, new = in(reg) new);
        #[cfg(target_arch = "aarch64")]
        std::arch::asm!("ldr {old}, [x18, #0x58]", "str {new}, [x18, #0x58]", old = out(reg) old, new = in(reg) new);
    }
    old
}

fn writes_stay_in_the_overlay(native: &str, subkey: &str) -> Result<(), String> {
    let (path, value) = (Name::new(native), Name::new("Native"));
    let (path, value) = (path.as_counted(), value.as_counted());
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        ObjectName: &path,
        Attributes: OBJ_CASE_INSENSITIVE,
        ..Default::default()
    };
    let data = "Direct\0".encode_utf16().collect::<Vec<_>>();
    let mut key: HANDLE = ptr::null_mut();

    // SAFETY: every name, structure and buffer is a live local of the size passed, and each key
    // handle is closed once.
    unsafe {
        let status = NtCreateKey(
            &mut key,
            KEY_ALL_ACCESS,
            &attributes,
            0,
            ptr::null(),
            0,
            ptr::null_mut(),
        );
        check("NtCreateKey", status, STATUS_SUCCESS)?;
        let size = size_of_val(data.as_slice()) as u32;
        let status = NtSetValueKey(key, &value, 0, REG_SZ, data.as_ptr().cast(), size);
        CloseHandle(key);
        check("NtSetValueKey", status, STATUS_SUCCESS)?;
        expect_value(subkey, "Native", "Direct")?;

        let status = NtOpenKey(&mut key, KEY_READ, &attributes);
        check("NtOpenKey", status, STATUS_SUCCESS)?;
        // KEY_VALUE_PARTIAL_INFORMATION: three numbers, then the data.
        const HEADER: usize = 3 * size_of::<u32>();
        let mut buffer = [0u32; 16];
        let mut query = || {
            let mut needed = 0u32;
            let status = NtQueryValueKey(
                key,
                &value,
                KeyValuePartialInformation,
                buffer.as_mut_ptr().cast(),
                size_of_val(&buffer) as u32,
                &mut needed,
            );
            (status, needed)
        };
        let (read, needed) = query();
        let deleted = NtDeleteValueKey(key, &value);
        let (read_after, _) = query();
        CloseHandle(key);

        check("NtQueryValueKey", read, STATUS_SUCCESS)?;
        if needed as usize != HEADER + size as usize {
            return Err(format!("NtQueryValueKey reported {needed} bytes"));
        }
        check("NtDeleteValueKey", deleted, STATUS_SUCCESS)?;
        check(
            "NtQueryValueKey after the delete",
            read_after,
            STATUS_OBJECT_NAME_NOT_FOUND,
        )
    }
}
