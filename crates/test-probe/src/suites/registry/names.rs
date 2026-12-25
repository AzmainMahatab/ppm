//! One key reached under several names, or through a handle the engine did not see being opened,
//! is one key in the overlay.

use std::ptr;

use windows_sys::Win32::Foundation::{
    CloseHandle, DUPLICATE_SAME_ACCESS, DuplicateHandle, ERROR_SUCCESS, HANDLE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_USERS, KEY_ALL_ACCESS, KEY_READ, RRF_RT_REG_SZ, RegCloseKey,
    RegCreateKeyExW, RegGetValueW, RegOpenKeyExW,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use super::set_string_value;
use crate::support::{from_wide_ptr, to_wide};

pub(super) fn run(root: &str) -> Result<(), String> {
    a_duplicated_handle_names_the_same_key(root)?;
    the_users_hive_is_the_same_key_under_both_names(root)
}

/// Regression: a write through a key handle the engine never saw being opened was refused, so the
/// application lost the value. A duplicated handle stands for every such route.
fn a_duplicated_handle_names_the_same_key(root: &str) -> Result<(), String> {
    let path = to_wide(root);
    let mut key: HKEY = ptr::null_mut();
    let mut duplicate: HANDLE = ptr::null_mut();
    // SAFETY: both out-parameters are live locals, and each handle is closed once.
    unsafe {
        let status = RegOpenKeyExW(HKEY_CURRENT_USER, path.as_ptr(), 0, KEY_READ, &mut key);
        if status != ERROR_SUCCESS {
            return Err(format!("RegOpenKeyExW('{root}') failed with code {status}"));
        }
        let process = GetCurrentProcess();
        let duplicated = DuplicateHandle(
            process,
            key.cast(),
            process,
            &mut duplicate,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        );
        let error = std::io::Error::last_os_error();
        let _ = RegCloseKey(key);
        if duplicated == 0 {
            return Err(format!("DuplicateHandle on a registry key: {error}"));
        }
        let written = set_string_value(duplicate.cast(), "ThroughDuplicate", "Duplicated");
        CloseHandle(duplicate);
        written.map_err(|error| format!("through a duplicated key handle: {error}"))?;
    }
    expect_value(root, "ThroughDuplicate", "Duplicated")
}

/// Regression: `HKEY_USERS\<the user's identifier>` was filed apart from `HKEY_CURRENT_USER`, so a
/// setting written under one name was missing under the other, and lost on a PC with another user.
fn the_users_hive_is_the_same_key_under_both_names(root: &str) -> Result<(), String> {
    let path = to_wide(&format!(r"{}\{root}", user_sid()?));
    let mut key: HKEY = ptr::null_mut();
    // SAFETY: `key` receives an open key on success and is closed once.
    unsafe {
        let status = RegCreateKeyExW(
            HKEY_USERS,
            path.as_ptr(),
            0,
            ptr::null_mut(),
            0,
            KEY_ALL_ACCESS,
            ptr::null_mut(),
            &mut key,
            ptr::null_mut(),
        );
        if status != ERROR_SUCCESS {
            return Err(format!(
                "RegCreateKeyExW under HKEY_USERS failed with code {status}"
            ));
        }
        let written = set_string_value(key, "ThroughUsers", "SameHive");
        let _ = RegCloseKey(key);
        written?;
    }
    expect_value(root, "ThroughUsers", "SameHive")
}

pub(super) fn expect_value(subkey: &str, name: &str, expected: &str) -> Result<(), String> {
    let (path, value) = (to_wide(subkey), to_wide(name));
    let mut buffer = [0u16; 64];
    let mut size = size_of_val(&buffer) as u32;
    // SAFETY: the buffer is valid for `size` bytes, and RegGetValueW terminates the string.
    let (status, read) = unsafe {
        let status = RegGetValueW(
            HKEY_CURRENT_USER,
            path.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_SZ,
            ptr::null_mut(),
            buffer.as_mut_ptr().cast(),
            &mut size,
        );
        (status, from_wide_ptr(buffer.as_ptr()))
    };
    if status != ERROR_SUCCESS || read != expected {
        return Err(format!(
            "HKCU '{name}' read back as '{read}' (code {status}) instead of '{expected}'"
        ));
    }
    Ok(())
}

pub(super) fn user_sid() -> Result<String, String> {
    let failed = |api: &str| format!("{api}: {}", std::io::Error::last_os_error());
    let mut token: HANDLE = ptr::null_mut();
    // Why u64: TOKEN_USER starts with a pointer, and the identifier it points to follows it in the
    // same buffer; an identifier takes at most 68 bytes.
    let mut buffer = [0u64; 16];
    let mut needed = 0u32;
    let mut text = ptr::null_mut();
    // SAFETY: every out-parameter is a live local of the size passed; the token and the string
    // are released once.
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(failed("OpenProcessToken"));
        }
        let read = GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            size_of_val(&buffer) as u32,
            &mut needed,
        );
        let error = failed("GetTokenInformation");
        CloseHandle(token);
        if read == 0 {
            return Err(error);
        }
        let user = &*buffer.as_ptr().cast::<TOKEN_USER>();
        if ConvertSidToStringSidW(user.User.Sid, &mut text) == 0 {
            return Err(failed("ConvertSidToStringSidW"));
        }
        let sid = from_wide_ptr(text);
        LocalFree(text.cast());
        Ok(sid)
    }
}
