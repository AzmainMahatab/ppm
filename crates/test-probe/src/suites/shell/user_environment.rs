//! The variables Windows builds from a user's profile rather than from the caller's environment.

use std::ffi::c_void;
use std::path::Path;
use std::ptr;

use windows_sys::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, GetLastError, HANDLE};
use windows_sys::Win32::Security::{TOKEN_DUPLICATE, TOKEN_QUERY};
use windows_sys::Win32::System::Environment::{
    CreateEnvironmentBlock, DestroyEnvironmentBlock, ExpandEnvironmentStringsForUserA,
    ExpandEnvironmentStringsForUserW,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::Win32::UI::Shell::{GetUserProfileDirectoryA, GetUserProfileDirectoryW};

use super::{MAX_PATH_CHARS, expect_ansi, expect_folder, folder_under};
use crate::support::{from_wide_ptr, to_ansi, to_wide};

const PROFILE_VARIABLES: [(&str, &str); 4] = [
    ("USERPROFILE", ""),
    ("LOCALAPPDATA", r"AppData\Local"),
    ("APPDATA", r"AppData\Roaming"),
    ("TEMP", r"AppData\Local\Temp"),
];

pub(super) fn run(home: &Path) -> Result<(), String> {
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: `token` receives a handle, closed below.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &mut token) } == 0 {
        return Err(format!("OpenProcessToken: {}", std::io::Error::last_os_error()));
    }
    let outcome = verify(home, token);
    // SAFETY: opened above and closed once.
    unsafe { CloseHandle(token) };
    outcome
}

fn verify(home: &Path, token: HANDLE) -> Result<(), String> {
    let block = environment_block(token)?;
    for (name, place) in PROFILE_VARIABLES {
        let expected = folder_under(home, place);
        let reference = format!("%{name}%");
        expect_folder(
            "ExpandEnvironmentStringsForUserW",
            name,
            expand_w(token, &reference)?,
            &expected,
        )?;
        expect_ansi(
            "ExpandEnvironmentStringsForUserA",
            name,
            &expand_a(token, &reference)?,
            &expected,
        )?;
        let value = block
            .iter()
            .filter_map(|entry| entry.split_once('='))
            .find(|(listed, _)| listed.eq_ignore_ascii_case(name))
            .ok_or_else(|| format!("CreateEnvironmentBlock left out {name}"))?
            .1;
        expect_folder("CreateEnvironmentBlock", name, value.to_string(), &expected)?;
    }
    expect_folder(
        "GetUserProfileDirectoryW",
        "profile",
        profile_directory_w(token)?,
        home,
    )?;
    expect_ansi(
        "GetUserProfileDirectoryA",
        "profile",
        &profile_directory_a(token)?,
        home,
    )?;
    refuses_a_short_buffer(token)
}

fn environment_block(token: HANDLE) -> Result<Vec<String>, String> {
    let mut block: *mut c_void = ptr::null_mut();
    // SAFETY: the block is read up to the empty entry that ends it, then released once.
    unsafe {
        if CreateEnvironmentBlock(&mut block, token, 0) == 0 {
            return Err(format!(
                "CreateEnvironmentBlock: {}",
                std::io::Error::last_os_error()
            ));
        }
        let mut entries = Vec::new();
        let mut at = block.cast::<u16>().cast_const();
        while *at != 0 {
            let entry = from_wide_ptr(at);
            at = at.add(entry.encode_utf16().count() + 1);
            entries.push(entry);
        }
        DestroyEnvironmentBlock(block);
        Ok(entries)
    }
}

fn expand_w(token: HANDLE, text: &str) -> Result<String, String> {
    let mut expanded = [0u16; MAX_PATH_CHARS];
    // SAFETY: the text is NUL-terminated and the buffer has the size passed.
    unsafe {
        if ExpandEnvironmentStringsForUserW(
            token,
            to_wide(text).as_ptr(),
            expanded.as_mut_ptr(),
            expanded.len() as u32,
        ) == 0
        {
            return Err(format!(
                "ExpandEnvironmentStringsForUserW({text}): {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(from_wide_ptr(expanded.as_ptr()))
    }
}

fn expand_a(token: HANDLE, text: &str) -> Result<[u8; MAX_PATH_CHARS], String> {
    let source = to_ansi(text).ok_or_else(|| format!("'{text}' has no ANSI form"))?;
    let mut expanded = [0u8; MAX_PATH_CHARS];
    // SAFETY: as in the wide form.
    unsafe {
        if ExpandEnvironmentStringsForUserA(
            token,
            source.as_ptr(),
            expanded.as_mut_ptr(),
            expanded.len() as u32,
        ) == 0
        {
            return Err(format!(
                "ExpandEnvironmentStringsForUserA({text}): {}",
                std::io::Error::last_os_error()
            ));
        }
    }
    Ok(expanded)
}

fn profile_directory_w(token: HANDLE) -> Result<String, String> {
    let mut path = [0u16; MAX_PATH_CHARS];
    let mut size = path.len() as u32;
    // SAFETY: the buffer has the size passed.
    unsafe {
        if GetUserProfileDirectoryW(token, path.as_mut_ptr(), &mut size) == 0 {
            return Err(format!(
                "GetUserProfileDirectoryW: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(from_wide_ptr(path.as_ptr()))
    }
}

/// Asks for the size first, as callers do.
fn profile_directory_a(token: HANDLE) -> Result<Vec<u8>, String> {
    let mut size = 0;
    // SAFETY: a null buffer asks for the size; the second buffer has the size passed.
    unsafe {
        let measured = GetUserProfileDirectoryA(token, ptr::null_mut(), &mut size);
        let error = GetLastError();
        if measured != 0 || error != ERROR_INSUFFICIENT_BUFFER {
            return Err(format!(
                "GetUserProfileDirectoryA without a buffer returned {measured}, error {error}"
            ));
        }
        let mut path = vec![0u8; size as usize];
        if GetUserProfileDirectoryA(token, path.as_mut_ptr(), &mut size) == 0 {
            return Err(format!(
                "GetUserProfileDirectoryA: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(path)
    }
}

fn refuses_a_short_buffer(token: HANDLE) -> Result<(), String> {
    let mut expanded = [0u16; 2];
    // SAFETY: the text is NUL-terminated and the buffer has the size passed.
    let (accepted, error) = unsafe {
        let accepted = ExpandEnvironmentStringsForUserW(
            token,
            to_wide("%USERPROFILE%").as_ptr(),
            expanded.as_mut_ptr(),
            expanded.len() as u32,
        );
        (accepted, GetLastError())
    };
    if accepted != 0 || error != ERROR_INSUFFICIENT_BUFFER {
        return Err(format!(
            "ExpandEnvironmentStringsForUserW with a short buffer returned {accepted}, error {error}"
        ));
    }
    Ok(())
}
