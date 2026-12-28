//! Process identity boundary verification: the redirector must have proactively
//! established an AppUserModelID of its root and profile at DLL attach.

use std::ffi::c_void;
use std::ptr;

use windows_sys::Win32::Foundation::S_OK;
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::Win32::UI::Shell::GetCurrentProcessExplicitAppUserModelID;
use windows_sys::core::HRESULT;

use crate::support::from_wide_ptr;

pub(crate) fn run() -> Result<(), String> {
    println!("[SUITE 5/6] Process Identity Boundary...");
    unsafe {
        let mut aumid_ptr: *mut u16 = ptr::null_mut();
        let hr = GetCurrentProcessExplicitAppUserModelID(&mut aumid_ptr);
        if hr != S_OK || aumid_ptr.is_null() {
            return Err(format!(
                "GetCurrentProcessExplicitAppUserModelID failed: HRESULT 0x{hr:08X}"
            ));
        }

        let aumid = from_wide_ptr(aumid_ptr);
        CoTaskMemFree(aumid_ptr as *mut c_void);
        println!("  -> Process AppUserModelID: '{aumid}'");

        validate_portable_aumid(&aumid)?;
        verify_reparenting(&aumid)?;
    }

    println!("  -> Process Identity Boundary PASSED!");
    Ok(())
}

/// Validates the structural contract of the portable identity namespace:
/// `PPM.Portable.<16-hex root hash>.<16-hex profile hash>.<non-empty identity>`.
fn validate_portable_aumid(aumid: &str) -> Result<(), String> {
    let (namespace, identity) = split_portable_aumid(aumid)
        .ok_or_else(|| format!("AppUserModelID '{aumid}' is not of the portable form"))?;

    let is_hash = |part: &str| part.len() == 16 && part.bytes().all(|b| b.is_ascii_hexdigit());
    let hashes = namespace.trim_start_matches(ISOLATION_PREFIX);
    if !hashes
        .split_once('.')
        .is_some_and(|(root, profile)| is_hash(root) && is_hash(profile))
    {
        return Err(format!(
            "AppUserModelID '{aumid}' must name its root and its profile by 16 hex characters each"
        ));
    }
    if identity.is_empty() {
        return Err(format!("AppUserModelID '{aumid}' carries an empty app identity"));
    }
    Ok(())
}

const ISOLATION_PREFIX: &str = "PPM.Portable.";

/// Splits an identity into its namespace, without the last dot, and what the application is
/// called in it.
///
/// # Ex
/// `PPM.Portable.<root>.<profile>.Some.App` -> (`PPM.Portable.<root>.<profile>`, `Some.App`)
fn split_portable_aumid(aumid: &str) -> Option<(&str, &str)> {
    let mut hashes = aumid.strip_prefix(ISOLATION_PREFIX)?.splitn(3, '.');
    let (root, profile) = (hashes.next()?, hashes.next()?);
    let length = ISOLATION_PREFIX.len() + root.len() + 1 + profile.len();
    Some((&aumid[..length], hashes.next()?))
}

/// Exercises the re-parenting contract: an app-initiated identity change must be mapped
/// into the same namespace - root and profile preserved, identity segment replaced.
/// The export is resolved dynamically exactly like the redirector resolves it, so the
/// detour on the real shell32 export is what gets exercised.
fn verify_reparenting(original_aumid: &str) -> Result<(), String> {
    const APP_REQUESTED_ID: &str = "Probe.Reparenting";

    unsafe {
        let shell32 = LoadLibraryW(windows_sys::core::w!("shell32.dll"));
        if shell32.is_null() {
            return Err("shell32.dll unavailable for SetCurrentProcessExplicitAppUserModelID".to_string());
        }

        let Some(set_proc) = GetProcAddress(
            shell32,
            c"SetCurrentProcessExplicitAppUserModelID".as_ptr().cast(),
        ) else {
            return Err("SetCurrentProcessExplicitAppUserModelID not found".to_string());
        };
        type FnSetAumid = unsafe extern "system" fn(*const u16) -> HRESULT;
        // SAFETY: `set_proc` comes from GetProcAddress on shell32 with the matching ABI.
        let set_aumid: FnSetAumid = std::mem::transmute(set_proc);

        let requested_wide: Vec<u16> = APP_REQUESTED_ID
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: `requested_wide` is a NUL-terminated UTF-16 buffer outliving the call;
        // the API only reads it. The redirector detour on this export re-parents the ID.
        let hr = set_aumid(requested_wide.as_ptr());
        if hr != S_OK {
            return Err(format!(
                "SetCurrentProcessExplicitAppUserModelID failed: 0x{hr:08X}"
            ));
        }

        let mut aumid_ptr: *mut u16 = ptr::null_mut();
        let hr = GetCurrentProcessExplicitAppUserModelID(&mut aumid_ptr);
        if hr != S_OK || aumid_ptr.is_null() {
            return Err(format!(
                "GetCurrentProcessExplicitAppUserModelID failed after re-parenting: 0x{hr:08X}"
            ));
        }
        let reparented = from_wide_ptr(aumid_ptr);
        CoTaskMemFree(aumid_ptr as *mut c_void);
        println!("  -> Re-parented AppUserModelID: '{reparented}'");

        let (namespace, _) = split_portable_aumid(original_aumid)
            .ok_or_else(|| "original AUMID is not in the portable namespace".to_string())?;
        let expected = format!("{namespace}.{APP_REQUESTED_ID}");
        if reparented != expected {
            return Err(format!(
                "Re-parenting mapped '{APP_REQUESTED_ID}' to '{reparented}', expected '{expected}'"
            ));
        }
    }

    Ok(())
}
