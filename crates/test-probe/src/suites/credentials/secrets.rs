//! Data encrypted for the user (`CryptProtectData`), as browsers keep their saved sign-ins.
//!
//! The harness runs outside: it leaves a blob Windows made for this PC in the portable root, and
//! checks afterwards that Windows cannot open the one written here, which is what makes it
//! independent of the PC.

use std::path::PathBuf;
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_INVALID_DATA, GetLastError, LocalFree};
use windows_sys::Win32::Security::Cryptography::{CRYPT_INTEGER_BLOB, CryptProtectData, CryptUnprotectData};
use windows_sys::core::PWSTR;

use crate::support::{from_wide_ptr, to_wide};

const DATA: &[u8] = b"saved sign-in";
const ENTROPY: &[u8] = b"entropy";
const DESCRIPTION: &str = "the application's note";

pub(super) fn run() -> Result<(), String> {
    let root = std::env::var("PPM_ROOT")
        .map(PathBuf::from)
        .map_err(|e| format!("PPM_ROOT: {e}"))?;

    let sealed = protect(DATA, ENTROPY)?;
    let opened = unprotect(&sealed, ENTROPY).map_err(|e| format!("CryptUnprotectData failed: {e}"))?;
    if opened != (DATA.to_vec(), DESCRIPTION.to_string()) {
        return Err(format!("CryptUnprotectData returned {opened:?}"));
    }
    for (what, blob, entropy) in [
        ("another entropy", sealed.clone(), &b"other"[..]),
        ("a changed blob", changed(&sealed), ENTROPY),
    ] {
        match unprotect(&blob, entropy) {
            Err(ERROR_INVALID_DATA) => {}
            answer => return Err(format!("CryptUnprotectData with {what} answered {answer:?}")),
        }
    }

    let host_blob = root.join("host-secret.bin");
    let host_blob = std::fs::read(&host_blob).map_err(|e| format!("{}: {e}", host_blob.display()))?;
    let (data, _) = unprotect(&host_blob, &[])
        .map_err(|e| format!("a secret from before the engine cannot be read any more: {e}"))?;
    if data != DATA {
        return Err("a secret from before the engine reads differently".to_string());
    }

    std::fs::write(root.join("portable-secret.bin"), protect(DATA, &[])?)
        .map_err(|e| format!("portable-secret.bin: {e}"))?;
    println!("  -> Secrets are encrypted with the key of the portable root");
    Ok(())
}

fn changed(blob: &[u8]) -> Vec<u8> {
    let mut blob = blob.to_vec();
    if let Some(last) = blob.last_mut() {
        *last ^= 1;
    }
    blob
}

fn as_blob(bytes: &[u8]) -> CRYPT_INTEGER_BLOB {
    CRYPT_INTEGER_BLOB {
        cbData: bytes.len() as u32,
        pbData: bytes.as_ptr().cast_mut(),
    }
}

/// # Safety
/// `blob` must be one that a successful call filled; it is freed here.
unsafe fn take(blob: CRYPT_INTEGER_BLOB) -> Vec<u8> {
    // SAFETY: per the contract.
    unsafe {
        let bytes = std::slice::from_raw_parts(blob.pbData, blob.cbData as usize).to_vec();
        LocalFree(blob.pbData.cast());
        bytes
    }
}

fn protect(data: &[u8], entropy: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = as_blob(&[]);
    // SAFETY: the inputs outlive the call, which allocates `out`.
    unsafe {
        let done = CryptProtectData(
            &as_blob(data),
            to_wide(DESCRIPTION).as_ptr(),
            &as_blob(entropy),
            ptr::null(),
            ptr::null(),
            0,
            &mut out,
        );
        match done {
            0 => Err(format!("CryptProtectData failed: {}", GetLastError())),
            _ => Ok(take(out)),
        }
    }
}

/// The data and its description, or the error code.
fn unprotect(blob: &[u8], entropy: &[u8]) -> Result<(Vec<u8>, String), u32> {
    let mut out = as_blob(&[]);
    let mut description: PWSTR = ptr::null_mut();
    // SAFETY: the inputs outlive the call, which allocates both results.
    unsafe {
        let done = CryptUnprotectData(
            &as_blob(blob),
            &mut description,
            &as_blob(entropy),
            ptr::null(),
            ptr::null(),
            0,
            &mut out,
        );
        if done == 0 {
            return Err(GetLastError());
        }
        let text = from_wide_ptr(description);
        LocalFree(description.cast());
        Ok((take(out), text))
    }
}
