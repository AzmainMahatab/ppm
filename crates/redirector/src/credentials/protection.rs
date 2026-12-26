//! `CryptProtectData` and `CryptUnprotectData`, answered with the key of the portable root.
//!
//! The request for a key of the whole PC (`CRYPTPROTECT_LOCAL_MACHINE`) is answered the same way: it
//! would not outlive a change of PC either. The prompt that a caller can ask for is not shown.

use std::ffi::c_void;
use std::io;
use std::sync::atomic::AtomicPtr;

use windows_sys::Win32::Foundation::{
    ERROR_INVALID_DATA, ERROR_INVALID_PARAMETER, ERROR_NOT_ENOUGH_MEMORY, ERROR_WRITE_FAULT, SetLastError,
};
use windows_sys::Win32::Security::Cryptography::{CRYPT_INTEGER_BLOB, CRYPTPROTECT_PROMPTSTRUCT};
use windows_sys::Win32::System::Memory::{LMEM_FIXED, LocalAlloc};
use windows_sys::core::{PCWSTR, PWSTR, w};

use super::sealed::{Opened, Sealer, Secret, body_of};
use crate::detour::{hook_export, load_trampoline};
use crate::{BOOL, FALSE, TRUE};

type FnCryptUnprotectData = unsafe extern "system" fn(
    *const CRYPT_INTEGER_BLOB,
    *mut PWSTR,
    *const CRYPT_INTEGER_BLOB,
    *const c_void,
    *const CRYPTPROTECT_PROMPTSTRUCT,
    u32,
    *mut CRYPT_INTEGER_BLOB,
) -> BOOL;

static REAL_CRYPT_PROTECT_DATA: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static REAL_CRYPT_UNPROTECT_DATA: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());

fn fail(error: u32) -> BOOL {
    // SAFETY: only sets this thread's last error.
    unsafe { SetLastError(error) };
    FALSE
}

/// Reported instead of falling back to Windows' key: the application would store secrets that are
/// lost on the next PC, without anybody noticing.
fn fail_without_key(api: &str, error: &io::Error) -> BOOL {
    tracing::error!("{api}: the key of this portable root cannot be used: {error}");
    fail(error.raw_os_error().map_or(ERROR_WRITE_FAULT, i32::cast_unsigned))
}

/// # Safety
/// `blob` must be null or the caller's valid structure.
unsafe fn bytes_of<'a>(blob: *const CRYPT_INTEGER_BLOB) -> &'a [u8] {
    // SAFETY: per the contract, `pbData` holds `cbData` bytes.
    match unsafe { blob.as_ref() } {
        Some(blob) if !blob.pbData.is_null() => unsafe {
            std::slice::from_raw_parts(blob.pbData, blob.cbData as usize)
        },
        _ => &[],
    }
}

/// The bytes of a description with its terminator, or none when the caller gave none.
///
/// # Safety
/// `text` must be null or NUL-terminated.
unsafe fn description_bytes(text: PCWSTR) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut next = text;
    while !next.is_null() {
        // SAFETY: the terminator, which ends the loop, has not been passed.
        let unit = unsafe { next.read_unaligned() };
        bytes.extend(unit.to_ne_bytes());
        if unit == 0 {
            break;
        }
        // SAFETY: as above.
        next = unsafe { next.add(1) };
    }
    bytes
}

/// A copy that the caller frees with `LocalFree`, as both functions document. Null without memory.
fn copy_for_caller(bytes: &[u8]) -> *mut u8 {
    // SAFETY: plain allocation; at least one byte, so that an empty result is not taken for a failure.
    let copy: *mut u8 = unsafe { LocalAlloc(LMEM_FIXED, bytes.len().max(1)) }.cast();
    if !copy.is_null() {
        // SAFETY: the allocation holds `bytes.len()` bytes and is new.
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), copy, bytes.len()) };
    }
    copy
}

/// # Safety
/// `out` must be writable.
unsafe fn hand_over(bytes: &[u8], out: *mut CRYPT_INTEGER_BLOB) -> BOOL {
    let copy = copy_for_caller(bytes);
    let (Ok(size), false) = (u32::try_from(bytes.len()), copy.is_null()) else {
        return fail(ERROR_NOT_ENOUGH_MEMORY);
    };
    // SAFETY: per the contract.
    unsafe {
        (*out).cbData = size;
        (*out).pbData = copy;
    }
    TRUE
}

unsafe extern "system" fn hook_crypt_protect_data(
    data: *const CRYPT_INTEGER_BLOB,
    description: PCWSTR,
    entropy: *const CRYPT_INTEGER_BLOB,
    _reserved: *const c_void,
    _prompt: *const CRYPTPROTECT_PROMPTSTRUCT,
    _flags: u32,
    out: *mut CRYPT_INTEGER_BLOB,
) -> BOOL {
    if data.is_null() || out.is_null() {
        return fail(ERROR_INVALID_PARAMETER);
    }
    let sealer = match Sealer::of_root() {
        Ok(sealer) => sealer,
        Err(e) => return fail_without_key("CryptProtectData", &e),
    };
    // SAFETY: the arguments are the caller's, under CryptProtectData's own contract.
    unsafe {
        let secret = Secret {
            data: bytes_of(data).to_vec(),
            description: description_bytes(description),
        };
        match sealer.seal(&secret, bytes_of(entropy)) {
            Some(blob) => hand_over(&blob, out),
            None => fail(ERROR_INVALID_PARAMETER),
        }
    }
}

unsafe extern "system" fn hook_crypt_unprotect_data(
    blob: *const CRYPT_INTEGER_BLOB,
    description: *mut PWSTR,
    entropy: *const CRYPT_INTEGER_BLOB,
    reserved: *const c_void,
    prompt: *const CRYPTPROTECT_PROMPTSTRUCT,
    flags: u32,
    out: *mut CRYPT_INTEGER_BLOB,
) -> BOOL {
    // SAFETY: the arguments are the caller's, under CryptUnprotectData's own contract.
    unsafe {
        // What Windows encrypted: before the engine did, or in a file from outside.
        if body_of(bytes_of(blob)).is_none() || out.is_null() {
            let real: FnCryptUnprotectData = std::mem::transmute(load_trampoline(&REAL_CRYPT_UNPROTECT_DATA));
            return real(blob, description, entropy, reserved, prompt, flags, out);
        }
        let sealer = match Sealer::of_root() {
            Ok(sealer) => sealer,
            Err(e) => return fail_without_key("CryptUnprotectData", &e),
        };
        let Opened::Secret(secret) = sealer.open(bytes_of(blob), bytes_of(entropy)) else {
            return fail(ERROR_INVALID_DATA);
        };
        if !description.is_null() {
            let text = match secret.description.is_empty() {
                true => &[0, 0],
                false => secret.description.as_slice(),
            };
            let copy = copy_for_caller(text);
            if copy.is_null() {
                return fail(ERROR_NOT_ENOUGH_MEMORY);
            }
            description.write(copy.cast());
        }
        hand_over(&secret.data, out)
    }
}

pub(super) fn init_hooks() {
    let crypt32 = crate::host_modules::loaded(w!("crypt32.dll"));
    let hooks: [(&str, &AtomicPtr<c_void>, *mut c_void); 2] = [
        // Why first: nothing may be encrypted with the root's key before it can be decrypted.
        (
            "CryptUnprotectData",
            &REAL_CRYPT_UNPROTECT_DATA,
            hook_crypt_unprotect_data as *mut c_void,
        ),
        (
            "CryptProtectData",
            &REAL_CRYPT_PROTECT_DATA,
            hook_crypt_protect_data as *mut c_void,
        ),
    ];
    for (api, slot, hook) in hooks {
        hook_export(crypt32, api, slot, hook);
    }
}
