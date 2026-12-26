//! Private keys saved by name, as Discord keeps its identity for encrypted calls.
//!
//! The harness checks from outside that the kept key is not on the host, and that the one tied to a
//! certificate is, where Windows' TLS looks for it.

use std::ptr;

use windows_sys::Win32::Foundation::{NTE_BAD_KEYSET, NTE_EXISTS, NTE_NO_MORE_ITEMS};
use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_ECDSA_P256_ALGORITHM, BCRYPT_PRIVATE_KEY_BLOB, BCRYPT_RSA_ALGORITHM, CERT_CONTEXT,
    CERT_CREATE_SELFSIGN_NO_KEY_INFO, CERT_CREATE_SELFSIGN_NO_SIGN, CERT_KEY_PROV_INFO_PROP_ID,
    CERT_KEY_SPEC, CRYPT_INTEGER_BLOB, CRYPT_KEY_PROV_INFO, CertCreateSelfSignCertificate,
    CertFreeCertificateContext, CertSetCertificateContextProperty, CertStrToNameW, MS_KEY_STORAGE_PROVIDER,
    NCRYPT_ALLOW_EXPORT_FLAG, NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG, NCRYPT_ALLOW_SIGNING_FLAG,
    NCRYPT_EXPORT_POLICY_PROPERTY, NCRYPT_KEY_HANDLE, NCRYPT_KEY_USAGE_PROPERTY, NCRYPT_NAME_PROPERTY,
    NCRYPT_OVERWRITE_KEY_FLAG, NCRYPT_PERSIST_FLAG, NCRYPT_PROV_HANDLE, NCRYPT_SILENT_FLAG, NCRYPT_UI_POLICY,
    NCRYPT_UI_POLICY_PROPERTY, NCryptCreatePersistedKey, NCryptDeleteKey, NCryptEnumKeys, NCryptExportKey,
    NCryptFinalizeKey, NCryptFreeBuffer, NCryptFreeObject, NCryptGetProperty, NCryptKeyName, NCryptOpenKey,
    NCryptOpenStorageProvider, NCryptSetProperty, NCryptSignHash, NCryptVerifySignature, X509_ASN_ENCODING,
};
use windows_sys::core::{HRESULT, PCWSTR, w};

use crate::support::{from_wide_ptr, to_wide};

/// The names, ending in what the harness calls this run: runs at the same time share the host.
/// `Identity` is kept to the end, and `Certificate` and `Bound` are on the host; the harness looks for them.
fn name_of(key: &str) -> Result<String, String> {
    let root = std::env::var("PPM_TEST_REGISTRY_ROOT").map_err(|e| format!("PPM_TEST_REGISTRY_ROOT: {e}"))?;
    let run = root.rsplit('\\').next().unwrap_or_default();
    Ok(format!("PPMTestProbe-{key}-{run}"))
}

const HASH: [u8; 32] = [7; 32];
const KEY_SPEC: CERT_KEY_SPEC = 2; // AT_SIGNATURE, which Discord passes.

fn check(api: &str, status: HRESULT) -> Result<(), String> {
    expect(api, status, 0)
}

fn expect(api: &str, status: HRESULT, expected: HRESULT) -> Result<(), String> {
    match status == expected {
        true => Ok(()),
        false => Err(format!(
            "{api} returned {status:#010X}, expected {expected:#010X}"
        )),
    }
}

/// A handle of the key storage, closed when dropped.
struct Object(usize);

impl Drop for Object {
    fn drop(&mut self) {
        // SAFETY: opened by this module and closed once.
        unsafe { NCryptFreeObject(self.0) };
    }
}

impl Object {
    fn provider() -> Result<Self, String> {
        let mut provider: NCRYPT_PROV_HANDLE = 0;
        // SAFETY: `provider` receives the handle.
        check("NCryptOpenStorageProvider", unsafe {
            NCryptOpenStorageProvider(&mut provider, MS_KEY_STORAGE_PROVIDER, 0)
        })?;
        Ok(Self(provider))
    }

    fn open(&self, name: &str) -> Result<Self, HRESULT> {
        let mut key: NCRYPT_KEY_HANDLE = 0;
        // SAFETY: a live provider and a NUL-terminated name.
        let status = unsafe {
            NCryptOpenKey(
                self.0,
                &mut key,
                to_wide(name).as_ptr(),
                KEY_SPEC,
                NCRYPT_SILENT_FLAG,
            )
        };
        match status {
            0 => Ok(Self(key)),
            _ => Err(status),
        }
    }

    fn create(&self, algorithm: PCWSTR, name: &str) -> Result<Self, HRESULT> {
        self.create_with(algorithm, name, 0)
    }

    fn create_with(&self, algorithm: PCWSTR, name: &str, flags: u32) -> Result<Self, HRESULT> {
        let mut key: NCRYPT_KEY_HANDLE = 0;
        // SAFETY: a live provider and NUL-terminated names.
        let status = unsafe {
            NCryptCreatePersistedKey(
                self.0,
                &mut key,
                algorithm,
                to_wide(name).as_ptr(),
                KEY_SPEC,
                flags,
            )
        };
        match status {
            0 => Ok(Self(key)),
            _ => Err(status),
        }
    }

    fn set(&self, property: PCWSTR, value: &[u8]) -> Result<(), String> {
        // SAFETY: a live key and a buffer of the size given.
        check("NCryptSetProperty", unsafe {
            NCryptSetProperty(
                self.0,
                property,
                value.as_ptr(),
                value.len() as u32,
                NCRYPT_PERSIST_FLAG | NCRYPT_SILENT_FLAG,
            )
        })
    }

    fn get(&self, property: PCWSTR) -> Result<Vec<u8>, String> {
        let mut value = vec![0u8; 512];
        let mut size = 0;
        // SAFETY: a live key and a buffer of the size given.
        check("NCryptGetProperty", unsafe {
            NCryptGetProperty(
                self.0,
                property,
                value.as_mut_ptr(),
                value.len() as u32,
                &mut size,
                0,
            )
        })?;
        value.truncate(size as usize);
        Ok(value)
    }

    fn finalize(&self) -> Result<(), String> {
        // SAFETY: a live key.
        check("NCryptFinalizeKey", unsafe {
            NCryptFinalizeKey(self.0, NCRYPT_SILENT_FLAG)
        })
    }

    fn sign(&self) -> Result<Vec<u8>, String> {
        let mut signature = vec![0u8; 512];
        let mut size = 0;
        // SAFETY: a live key and buffers of the sizes given.
        check("NCryptSignHash", unsafe {
            NCryptSignHash(
                self.0,
                ptr::null(),
                HASH.as_ptr(),
                HASH.len() as u32,
                signature.as_mut_ptr(),
                signature.len() as u32,
                &mut size,
                NCRYPT_SILENT_FLAG,
            )
        })?;
        signature.truncate(size as usize);
        Ok(signature)
    }

    fn verify(&self, signature: &[u8]) -> Result<(), String> {
        // SAFETY: a live key and buffers of the sizes given.
        check("NCryptVerifySignature by the key opened again", unsafe {
            NCryptVerifySignature(
                self.0,
                ptr::null(),
                HASH.as_ptr(),
                HASH.len() as u32,
                signature.as_ptr(),
                signature.len() as u32,
                0,
            )
        })
    }

    fn export(&self) -> HRESULT {
        let mut size = 0;
        // SAFETY: a live key; without a buffer only the size is asked for.
        unsafe {
            NCryptExportKey(
                self.0,
                0,
                BCRYPT_PRIVATE_KEY_BLOB,
                ptr::null(),
                ptr::null_mut(),
                0,
                &mut size,
                NCRYPT_SILENT_FLAG,
            )
        }
    }
}

pub(super) fn run() -> Result<(), String> {
    let provider = Object::provider()?;
    a_saved_key_is_found_again(&provider)?;
    println!("  -> A saved key is found again");
    a_deleted_key_is_gone(&provider)?;
    println!("  -> A deleted key is gone");
    saved_keys_are_listed(&provider)?;
    println!("  -> Saved keys are listed");
    tie_to_a_certificate(&provider, &name_of("Certificate")?, Tie::ByWindows)?;
    tie_to_a_certificate(&provider, &name_of("Bound")?, Tie::ByApplication)?;
    println!("  -> A certificate's key is placed on the host");
    let removed = name_of("Removed")?;
    tie_to_a_certificate(&provider, &removed, Tie::ByApplication)?;
    delete(&provider, &removed)?;
    a_key_of_the_user_is_left_alone(&provider)?;
    println!("  -> Saved keys are kept in the portable root");
    Ok(())
}

fn a_saved_key_is_found_again(provider: &Object) -> Result<(), String> {
    let kept = name_of("Identity")?;
    let kept = kept.as_str();
    let open = |name: &str| {
        provider
            .open(name)
            .map_err(|status| format!("NCryptOpenKey({name}) returned {status:#010X}"))
    };
    match provider.open(kept) {
        Err(NTE_BAD_KEYSET) => {}
        Err(status) => return Err(format!("opening an absent key returned {status:#010X}")),
        Ok(_) => return Err("the key exists before it is made".to_string()),
    }

    // The calls Discord makes, in its order.
    let made = provider
        .create(BCRYPT_ECDSA_P256_ALGORITHM, kept)
        .map_err(|status| format!("NCryptCreatePersistedKey returned {status:#010X}"))?;
    let policy = NCRYPT_ALLOW_EXPORT_FLAG | NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG;
    made.set(NCRYPT_EXPORT_POLICY_PROPERTY, &policy.to_ne_bytes())?;
    let question = NCRYPT_UI_POLICY {
        dwVersion: 1,
        dwFlags: 0,
        pszCreationTitle: ptr::null(),
        pszFriendlyName: ptr::null(),
        pszDescription: ptr::null(),
    };
    // SAFETY: the bytes of a live structure without gaps that hold pointers.
    let question = unsafe {
        std::slice::from_raw_parts((&raw const question).cast::<u8>(), size_of::<NCRYPT_UI_POLICY>())
    };
    made.set(NCRYPT_UI_POLICY_PROPERTY, question)?;
    made.set(
        NCRYPT_KEY_USAGE_PROPERTY,
        &NCRYPT_ALLOW_SIGNING_FLAG.to_ne_bytes(),
    )?;
    made.finalize()?;
    if made
        .set(NCRYPT_EXPORT_POLICY_PROPERTY, &0u32.to_ne_bytes())
        .is_ok()
    {
        return Err("a complete key took another export policy".to_string());
    }
    let signature = made.sign()?;
    drop(made);

    let again = open(&kept.to_ascii_uppercase())?;
    again.verify(&signature)?;
    check("NCryptExportKey of an exportable key", again.export())?;
    // SAFETY: the value is a NUL-terminated UTF-16 text; the vector may be unaligned for it, so it is
    // copied first.
    let name = {
        let units = again
            .get(NCRYPT_NAME_PROPERTY)?
            .as_chunks::<2>()
            .0
            .iter()
            .map(|unit| u16::from_ne_bytes(*unit))
            .collect::<Vec<_>>();
        unsafe { from_wide_ptr(units.as_ptr()) }
    };
    if name != kept || again.get(NCRYPT_KEY_USAGE_PROPERTY)? != NCRYPT_ALLOW_SIGNING_FLAG.to_ne_bytes() {
        return Err(format!("the key came back as '{name}', or without its usage"));
    }
    match provider.create(BCRYPT_ECDSA_P256_ALGORITHM, kept) {
        Err(NTE_EXISTS) => Ok(()),
        Err(status) => Err(format!("making a key twice returned {status:#010X}")),
        Ok(_) => Err("a saved key was replaced without being asked".to_string()),
    }
}

/// An RSA key that may not be exported stays so after it is opened again.
fn a_deleted_key_is_gone(provider: &Object) -> Result<(), String> {
    let name = name_of("Deleted")?;
    let name = name.as_str();
    let made = provider
        .create(BCRYPT_RSA_ALGORITHM, name)
        .map_err(|status| format!("NCryptCreatePersistedKey(RSA) returned {status:#010X}"))?;
    made.set(w!("Length"), &2048u32.to_ne_bytes())?;
    made.finalize()?;
    drop(made);
    let again = provider
        .open(name)
        .map_err(|status| format!("opening the RSA key returned {status:#010X}"))?;
    if again.export() == 0 {
        return Err("a key that may not be exported was exported".to_string());
    }
    drop(again);
    delete(provider, name)
}

fn delete(provider: &Object, name: &str) -> Result<(), String> {
    let key = provider
        .open(name)
        .map_err(|status| format!("opening the key to delete returned {status:#010X}"))?;
    // SAFETY: deleting closes the handle, so it is not closed again.
    let status = unsafe { NCryptDeleteKey(key.0, 0) };
    std::mem::forget(key);
    check("NCryptDeleteKey", status)?;
    match provider.open(name) {
        Err(NTE_BAD_KEYSET) => Ok(()),
        Err(status) => Err(format!("opening a deleted key returned {status:#010X}")),
        Ok(_) => Err("a deleted key can still be opened".to_string()),
    }
}

/// The harness made a key of this name on the host, and checks afterwards that it is still the same.
fn a_key_of_the_user_is_left_alone(provider: &Object) -> Result<(), String> {
    let name = name_of("User")?;
    match provider.create(BCRYPT_RSA_ALGORITHM, &name) {
        Err(NTE_EXISTS) => {}
        Err(status) => return Err(format!("making a key the user has returned {status:#010X}")),
        Ok(_) => return Err("the user's key is not seen".to_string()),
    }
    let own = provider
        .create_with(BCRYPT_RSA_ALGORITHM, &name, NCRYPT_OVERWRITE_KEY_FLAG)
        .map_err(|status| format!("replacing the user's key returned {status:#010X}"))?;
    own.finalize()?;
    match tie(&own, &name, Tie::ByApplication) {
        Err(refused) if refused.starts_with(TYING) => {}
        Err(other) => return Err(other),
        Ok(()) => return Err("a certificate got a key that Windows cannot find".to_string()),
    }
    drop(own);
    delete(provider, &name)
}

/// Windows finds the key of a new certificate in this list.
fn saved_keys_are_listed(provider: &Object) -> Result<(), String> {
    let (kept, deleted) = (name_of("Identity")?, name_of("Deleted")?);
    let mut names = Vec::new();
    let mut position = ptr::null_mut();
    // SAFETY: Windows gives a key's description, which is read before it is freed; the position is
    // freed once, after its last use.
    let end = unsafe {
        loop {
            let mut key: *mut NCryptKeyName = ptr::null_mut();
            let status = NCryptEnumKeys(
                provider.0,
                ptr::null(),
                &mut key,
                &mut position,
                NCRYPT_SILENT_FLAG,
            );
            if status != 0 {
                break status;
            }
            names.push((from_wide_ptr((*key).pszName), from_wide_ptr((*key).pszAlgid)));
            NCryptFreeBuffer(key.cast());
        }
    };
    if !position.is_null() {
        // SAFETY: as above.
        check("NCryptFreeBuffer", unsafe { NCryptFreeBuffer(position) })?;
    }
    expect("NCryptEnumKeys at its end", end, NTE_NO_MORE_ITEMS)?;
    let of_kept = names.iter().filter(|(name, _)| *name == kept).collect::<Vec<_>>();
    match of_kept.as_slice() {
        [(_, algorithm)] if algorithm == "ECDSA_P256" && names.iter().all(|(name, _)| *name != deleted) => {
            Ok(())
        }
        _ => Err(format!("the list of saved keys is {names:?}")),
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Tie {
    /// The application names no key: Windows searches the list of keys for it.
    ByWindows,
    ByApplication,
}

/// A certificate, freed when dropped.
struct Certificate(*mut CERT_CONTEXT);

impl Drop for Certificate {
    fn drop(&mut self) {
        // SAFETY: made by this module and freed once.
        unsafe { CertFreeCertificateContext(self.0) };
    }
}

/// Windows' TLS then looks for the key on the host.
fn tie_to_a_certificate(provider: &Object, container: &str, tie_by: Tie) -> Result<(), String> {
    let key = provider
        .create(BCRYPT_RSA_ALGORITHM, container)
        .map_err(|status| format!("NCryptCreatePersistedKey(certificate) returned {status:#010X}"))?;
    key.finalize()?;
    tie(&key, container, tie_by)
}

const TYING: &str = "tying a key to its certificate";

fn tie(key: &Object, container: &str, tie: Tie) -> Result<(), String> {
    let mut name = [0u8; 64];
    let mut size = name.len() as u32;
    let mut container = to_wide(container);
    let info = CRYPT_KEY_PROV_INFO {
        pwszContainerName: container.as_mut_ptr(),
        pwszProvName: MS_KEY_STORAGE_PROVIDER.cast_mut(),
        ..Default::default()
    };
    // SAFETY: every pointer names a live local of the size passed.
    unsafe {
        let encoded = CertStrToNameW(
            X509_ASN_ENCODING,
            w!("CN=PPMTestProbe"),
            0,
            ptr::null(),
            name.as_mut_ptr(),
            &mut size,
            ptr::null_mut(),
        );
        if encoded == 0 {
            return Err(format!("CertStrToNameW: {}", std::io::Error::last_os_error()));
        }
        let subject = CRYPT_INTEGER_BLOB {
            cbData: size,
            pbData: name.as_mut_ptr(),
        };
        let certificate = Certificate(CertCreateSelfSignCertificate(
            key.0,
            &subject,
            match tie {
                Tie::ByWindows => CERT_CREATE_SELFSIGN_NO_SIGN,
                Tie::ByApplication => CERT_CREATE_SELFSIGN_NO_SIGN | CERT_CREATE_SELFSIGN_NO_KEY_INFO,
            },
            ptr::null(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
        ));
        if certificate.0.is_null() {
            return Err(format!(
                "CertCreateSelfSignCertificate: {}",
                std::io::Error::last_os_error()
            ));
        }
        if tie == Tie::ByWindows {
            return Ok(());
        }
        let tied = CertSetCertificateContextProperty(
            certificate.0,
            CERT_KEY_PROV_INFO_PROP_ID,
            0,
            (&raw const info).cast(),
        );
        match tied {
            0 => Err(format!("{TYING}: {}", std::io::Error::last_os_error())),
            _ => Ok(()),
        }
    }
}
