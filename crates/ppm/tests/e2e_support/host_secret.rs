//! Windows' own encryption and key storage for the user, asked from outside the engine.

use std::ptr;

use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_ECDSA_P256_ALGORITHM, BCRYPT_PUBLIC_KEY_BLOB, CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN,
    CryptProtectData, CryptUnprotectData, MS_KEY_STORAGE_PROVIDER, NCRYPT_SILENT_FLAG,
    NCryptCreatePersistedKey, NCryptDeleteKey, NCryptExportKey, NCryptFinalizeKey, NCryptFreeObject,
    NCryptOpenKey, NCryptOpenStorageProvider,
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

/// Deletes the user's key of that name from the host, and says whether there was one.
pub(super) fn take_key(name: &str) -> bool {
    let name = name.encode_utf16().chain(std::iter::once(0)).collect::<Vec<_>>();
    let (mut provider, mut key) = (0, 0);
    // SAFETY: the name is NUL-terminated, and each handle is closed once; deleting closes the key's.
    unsafe {
        assert_eq!(
            NCryptOpenStorageProvider(&mut provider, MS_KEY_STORAGE_PROVIDER, 0),
            0
        );
        let found = NCryptOpenKey(provider, &mut key, name.as_ptr(), 0, NCRYPT_SILENT_FLAG) == 0;
        if found {
            assert_eq!(NCryptDeleteKey(key, 0), 0, "a test key is left on the host");
        }
        NCryptFreeObject(provider);
        found
    }
}

/// A key the user has on this PC, removed from it when dropped.
pub(super) struct UserKey {
    name: String,
    public: Vec<u8>,
}

impl UserKey {
    pub(super) fn make(name: String) -> Self {
        let wide = name.encode_utf16().chain(std::iter::once(0)).collect::<Vec<_>>();
        let (mut provider, mut key) = (0, 0);
        // SAFETY: the name is NUL-terminated, and each handle is closed once.
        unsafe {
            assert_eq!(
                NCryptOpenStorageProvider(&mut provider, MS_KEY_STORAGE_PROVIDER, 0),
                0
            );
            let algorithm = BCRYPT_ECDSA_P256_ALGORITHM;
            assert_eq!(
                NCryptCreatePersistedKey(provider, &mut key, algorithm, wide.as_ptr(), 0, 0),
                0
            );
            assert_eq!(NCryptFinalizeKey(key, NCRYPT_SILENT_FLAG), 0);
            NCryptFreeObject(key);
            NCryptFreeObject(provider);
        }
        let public = public_key(&name).expect("the key just made is on the host");
        Self { name, public }
    }

    pub(super) fn assert_untouched(&self) {
        assert_eq!(
            public_key(&self.name).as_ref(),
            Ok(&self.public),
            "the user's own key was replaced or deleted"
        );
    }
}

impl Drop for UserKey {
    fn drop(&mut self) {
        take_key(&self.name);
    }
}

/// The error is Windows' status, in hexadecimal.
fn public_key(name: &str) -> Result<Vec<u8>, String> {
    let name = name.encode_utf16().chain(std::iter::once(0)).collect::<Vec<_>>();
    let (mut provider, mut key, mut size) = (0, 0, 0);
    let mut blob = vec![0u8; 1024];
    // SAFETY: the name is NUL-terminated, the buffer is of the size given, and each handle is closed
    // once.
    unsafe {
        assert_eq!(
            NCryptOpenStorageProvider(&mut provider, MS_KEY_STORAGE_PROVIDER, 0),
            0
        );
        let opened = NCryptOpenKey(provider, &mut key, name.as_ptr(), 0, NCRYPT_SILENT_FLAG);
        if opened == 0 {
            let exported = NCryptExportKey(
                key,
                0,
                BCRYPT_PUBLIC_KEY_BLOB,
                std::ptr::null(),
                blob.as_mut_ptr(),
                blob.len() as u32,
                &mut size,
                NCRYPT_SILENT_FLAG,
            );
            assert_eq!(exported, 0, "a public key can always be exported");
            NCryptFreeObject(key);
        }
        NCryptFreeObject(provider);
        blob.truncate(size as usize);
        match opened {
            0 => Ok(blob),
            status => Err(format!("{status:#010X}")),
        }
    }
}
