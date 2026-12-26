//! Windows' own encryption for the user, asked from outside the engine.

use std::ptr;

use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
};

fn as_blob(bytes: &[u8]) -> CRYPT_INTEGER_BLOB {
    CRYPT_INTEGER_BLOB {
        cbData: bytes.len() as u32,
        pbData: bytes.as_ptr().cast_mut(),
    }
}

pub(super) fn protect(data: &[u8]) -> Vec<u8> {
    let mut out = as_blob(&[]);
    // SAFETY: the input outlives the call, which allocates `out`; it is copied, then freed once.
    unsafe {
        let done = CryptProtectData(
            &as_blob(data),
            ptr::null(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out,
        );
        assert_ne!(done, 0, "CryptProtectData: {}", std::io::Error::last_os_error());
        let blob = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
        LocalFree(out.pbData.cast());
        blob
    }
}

pub(super) fn can_open(blob: &[u8]) -> bool {
    let mut out = as_blob(&[]);
    // SAFETY: as above; `out` is allocated only on success.
    unsafe {
        let done = CryptUnprotectData(
            &as_blob(blob),
            ptr::null_mut(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out,
        );
        if done != 0 {
            LocalFree(out.pbData.cast());
        }
        done != 0
    }
}
