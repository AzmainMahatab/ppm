//! Private keys saved by name (`NCryptCreatePersistedKey`), kept in the portable root.
//!
//! # Why the application gets a key without a name
//! A Windows service writes a named key into the host's profile, where no hook of the application
//! reaches. A key made without a name stays in memory, so the engine makes one, keeps a copy of it
//! under the name the application gave, and brings it back when that name is opened.
//!
//! # Keys of certificates
//! Windows' TLS looks for a certificate's key in the host's profile, from a service of its own. When
//! the application ties a key to a certificate, the key is therefore placed on the host as well.
//! Certificates imported with their key are left to Windows altogether.
//!
//! The copy is recognized by its public key, never by its name alone: on another PC a key of that name
//! can be the user's own, which is neither replaced nor removed.
//!
//! # Listing
//! Windows finds the key of a new certificate by listing all keys and comparing them. A key missing
//! from the list makes it search smart cards, which asks the user for one.
//!
//! # What is not covered
//! Only the software key storage for the user is: keys of a security chip, of Windows Hello and of
//! the whole PC belong to that PC.

use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::io;
use std::sync::LazyLock;
use std::sync::atomic::AtomicPtr;

use parking_lot::Mutex;
use windows_sys::Win32::Foundation::{
    NTE_BAD_KEY_STATE, NTE_BAD_KEYSET, NTE_BUFFER_TOO_SMALL, NTE_EXISTS, NTE_FAIL, NTE_INVALID_PARAMETER,
    SetLastError,
};
use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_ECCFULLPRIVATE_BLOB, BCRYPT_PRIVATE_KEY_BLOB, BCRYPT_PUBLIC_KEY_BLOB, BCryptBuffer,
    BCryptBufferDesc, CERT_CONTEXT, CERT_KEY_PROV_INFO_PROP_ID, CRYPT_KEY_PROV_INFO, CRYPT_MACHINE_KEYSET,
    CertFreeCertificateContext, CertGetCertificateContextProperty, MS_KEY_STORAGE_PROVIDER,
    NCRYPT_ALGORITHM_PROPERTY, NCRYPT_ALLOW_EXPORT_FLAG, NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG,
    NCRYPT_DO_NOT_FINALIZE_FLAG, NCRYPT_EXPORT_POLICY_PROPERTY, NCRYPT_HANDLE, NCRYPT_KEY_HANDLE,
    NCRYPT_MACHINE_KEY_FLAG, NCRYPT_NAME_PROPERTY, NCRYPT_OVERWRITE_KEY_FLAG, NCRYPT_PERSIST_FLAG,
    NCRYPT_PROV_HANDLE, NCRYPT_SILENT_FLAG, NCRYPT_UNIQUE_NAME_PROPERTY, NCRYPTBUFFER_PKCS_KEY_NAME,
    NCRYPTBUFFER_VERSION, NCryptExportKey, NCryptImportKey, NCryptKeyName, NCryptOpenStorageProvider,
};
use windows_sys::core::{HRESULT, PCWSTR, w};

use super::keys::{Entry, KeyStore, Property, SavedKey, id_of};
use crate::detour::{hook_export, load_trampoline};
use crate::winstr::{to_wide, wide_to_string};
use crate::{BOOL, FALSE};

type FnOpenKey =
    unsafe extern "system" fn(NCRYPT_PROV_HANDLE, *mut NCRYPT_KEY_HANDLE, PCWSTR, u32, u32) -> HRESULT;
type FnCreatePersistedKey = unsafe extern "system" fn(
    NCRYPT_PROV_HANDLE,
    *mut NCRYPT_KEY_HANDLE,
    PCWSTR,
    PCWSTR,
    u32,
    u32,
) -> HRESULT;
type FnKeyCall = unsafe extern "system" fn(NCRYPT_KEY_HANDLE, u32) -> HRESULT;
type FnFreeObject = unsafe extern "system" fn(NCRYPT_HANDLE) -> HRESULT;
type FnGetProperty = unsafe extern "system" fn(NCRYPT_HANDLE, PCWSTR, *mut u8, u32, *mut u32, u32) -> HRESULT;
type FnSetProperty = unsafe extern "system" fn(NCRYPT_HANDLE, PCWSTR, *const u8, u32, u32) -> HRESULT;
type FnEnumKeys = unsafe extern "system" fn(
    NCRYPT_PROV_HANDLE,
    PCWSTR,
    *mut *mut NCryptKeyName,
    *mut *mut c_void,
    u32,
) -> HRESULT;
type FnFreeBuffer = unsafe extern "system" fn(*mut c_void) -> HRESULT;
type FnCreateSelfSigned = unsafe extern "system" fn(
    NCRYPT_HANDLE,
    *const c_void,
    u32,
    *const CRYPT_KEY_PROV_INFO,
    *const c_void,
    *const c_void,
    *const c_void,
    *const c_void,
) -> *mut CERT_CONTEXT;
type FnFindKeyOfCertificate = unsafe extern "system" fn(*const CERT_CONTEXT, u32, *const c_void) -> BOOL;
type FnSetCertificateProperty =
    unsafe extern "system" fn(*const CERT_CONTEXT, u32, u32, *const c_void) -> BOOL;

static REAL_OPEN_KEY: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static REAL_CREATE_PERSISTED_KEY: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static REAL_FINALIZE_KEY: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static REAL_DELETE_KEY: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static REAL_FREE_OBJECT: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static REAL_GET_PROPERTY: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static REAL_SET_PROPERTY: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static REAL_ENUM_KEYS: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static REAL_FREE_BUFFER: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static REAL_CREATE_SELF_SIGNED: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static REAL_FIND_KEY_OF_CERTIFICATE: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static REAL_SET_CERTIFICATE_PROPERTY: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());

/// What the application believes about a key handle it holds.
#[derive(Debug, Clone)]
enum Held {
    /// Created and not finalized: nothing is saved yet.
    New(Described),
    Saved(Described),
    /// A named key of the host.
    Host {
        name: String,
    },
}

#[derive(Debug, Clone)]
struct Described {
    name: String,
    export_policy: u32,
    properties: Vec<Property>,
}

impl Described {
    fn remember(&mut self, name: String, value: &[u8]) {
        self.properties.retain(|property| property.name != name);
        self.properties.push(Property {
            name,
            value: value.to_vec(),
        });
    }
}

static HELD: LazyLock<Mutex<HashMap<NCRYPT_HANDLE, Held>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

fn held(handle: NCRYPT_HANDLE) -> Option<Held> {
    HELD.lock().get(&handle).cloned()
}

fn hold(handle: NCRYPT_HANDLE, key: Held) {
    HELD.lock().insert(handle, key);
}

fn fail(api: &str, name: &str, error: &io::Error) -> HRESULT {
    tracing::error!("{api}: the saved key '{name}' cannot be read or written: {error}");
    NTE_FAIL
}

/// Properties that are not brought back with a key: the first two are part of the key itself, the
/// others hold addresses or belong to one PC.
const NOT_KEPT: [&str; 5] = [
    "Length",
    "ECCCurveName",
    "UI Policy",
    "HWND Handle",
    "Security Descr",
];

/// Windows refuses to change these once a named key is complete, but not for a key without a name.
const FIXED_WHEN_COMPLETE: [&str; 3] = ["Export Policy", "Key Usage", "Length"];

fn is_property(property: PCWSTR, name: PCWSTR) -> bool {
    wide_to_string(property) == wide_to_string(name)
}

// The calls to Windows itself, past the hooks below.

unsafe fn real_open(
    provider: NCRYPT_PROV_HANDLE,
    key: *mut NCRYPT_KEY_HANDLE,
    name: PCWSTR,
    spec: u32,
    flags: u32,
) -> HRESULT {
    // SAFETY (this and the ones below): the slot holds the function of this type once its hook is
    // installed; the arguments are under the function's own contract.
    unsafe {
        let real: FnOpenKey = std::mem::transmute(load_trampoline(&REAL_OPEN_KEY));
        real(provider, key, name, spec, flags)
    }
}

unsafe fn real_finalize(key: NCRYPT_KEY_HANDLE, flags: u32) -> HRESULT {
    unsafe {
        let real: FnKeyCall = std::mem::transmute(load_trampoline(&REAL_FINALIZE_KEY));
        real(key, flags)
    }
}

unsafe fn real_free(object: NCRYPT_HANDLE) -> HRESULT {
    unsafe {
        let real: FnFreeObject = std::mem::transmute(load_trampoline(&REAL_FREE_OBJECT));
        real(object)
    }
}

unsafe fn real_get(
    object: NCRYPT_HANDLE,
    property: PCWSTR,
    out: *mut u8,
    size: u32,
    needed: *mut u32,
    flags: u32,
) -> HRESULT {
    unsafe {
        let real: FnGetProperty = std::mem::transmute(load_trampoline(&REAL_GET_PROPERTY));
        real(object, property, out, size, needed, flags)
    }
}

unsafe fn real_set(
    object: NCRYPT_HANDLE,
    property: PCWSTR,
    value: *const u8,
    size: u32,
    flags: u32,
) -> HRESULT {
    unsafe {
        let real: FnSetProperty = std::mem::transmute(load_trampoline(&REAL_SET_PROPERTY));
        real(object, property, value, size, flags)
    }
}

/// The name, when it names a key this boundary keeps.
unsafe fn covered_name(provider: NCRYPT_PROV_HANDLE, name: PCWSTR, flags: u32) -> Option<String> {
    // SAFETY: `provider` is the caller's.
    let is_covered = !name.is_null() && unsafe { is_covered(provider, flags) };
    is_covered.then(|| wide_to_string(name))
}

/// Whether the call is about the user's keys in Windows' software storage.
unsafe fn is_covered(provider: NCRYPT_PROV_HANDLE, flags: u32) -> bool {
    // SAFETY: `provider` is the caller's.
    flags & NCRYPT_MACHINE_KEY_FLAG == 0
        && unsafe { text_of(provider, NCRYPT_NAME_PROPERTY) }
            .is_ok_and(|provider| provider == wide_to_string(MS_KEY_STORAGE_PROVIDER))
}

/// A property that is a short name, as Windows has it.
unsafe fn text_of(object: NCRYPT_HANDLE, property: PCWSTR) -> Result<String, HRESULT> {
    let mut buffer = [0u16; 128];
    let mut size = 0;
    // SAFETY: the buffer is of the size given, and Windows ends the text in it with a NUL.
    let status = unsafe {
        real_get(
            object,
            property,
            buffer.as_mut_ptr().cast(),
            size_of_val(&buffer) as u32,
            &mut size,
            0,
        )
    };
    match status {
        0 => Ok(wide_to_string(buffer.as_ptr())),
        status => Err(status),
    }
}

/// The user's key of that name on the host. The caller closes it.
unsafe fn host_key(provider: NCRYPT_PROV_HANDLE, name: &str) -> Option<NCRYPT_KEY_HANDLE> {
    let mut key = 0;
    // SAFETY: the name is NUL-terminated and outlives the call.
    let status = unsafe { real_open(provider, &mut key, to_wide(name).as_ptr(), 0, NCRYPT_SILENT_FLAG) };
    (status == 0).then_some(key)
}

unsafe fn host_has(provider: NCRYPT_PROV_HANDLE, name: &str) -> bool {
    // SAFETY: the handle is closed once.
    unsafe { host_key(provider, name).inspect(|key| _ = real_free(*key)) }.is_some()
}

/// The host's key of that name, when it is a copy of this one. The caller closes it.
unsafe fn host_copy(provider: NCRYPT_PROV_HANDLE, saved: &SavedKey) -> Option<NCRYPT_KEY_HANDLE> {
    // SAFETY: each handle is live until it is closed, once.
    unsafe {
        let on_host = host_key(provider, &saved.name)?;
        let is_copy = import(provider, saved, None).is_ok_and(|own| {
            let public = export_as(own, BCRYPT_PUBLIC_KEY_BLOB);
            real_free(own);
            public.is_some() && public == export_as(on_host, BCRYPT_PUBLIC_KEY_BLOB)
        });
        if !is_copy {
            real_free(on_host);
        }
        is_copy.then_some(on_host)
    }
}

/// Removes the copy the engine placed on the host, if there is one.
unsafe fn delete_host_copy(provider: NCRYPT_PROV_HANDLE, saved: &SavedKey) {
    // SAFETY: deleting closes the handle; when it fails, the handle is closed here.
    unsafe {
        let Some(copy) = host_copy(provider, saved) else {
            return;
        };
        let real: FnKeyCall = std::mem::transmute(load_trampoline(&REAL_DELETE_KEY));
        let status = real(copy, NCRYPT_SILENT_FLAG);
        if status != 0 {
            real_free(copy);
            tracing::error!(
                "the copy of the key '{}' stays on the host ({status:#010X})",
                saved.name
            );
        }
    }
}

unsafe fn export_as(key: NCRYPT_KEY_HANDLE, form: PCWSTR) -> Option<Vec<u8>> {
    let mut size = 0;
    let mut blob = Vec::new();
    // The first call asks for the size of the buffer that the second one fills.
    for _ in 0..2 {
        blob.resize(size as usize, 0u8);
        let out = match blob.is_empty() {
            true => std::ptr::null_mut(),
            false => blob.as_mut_ptr(),
        };
        // SAFETY: a live key, and a buffer of the size given.
        let status = unsafe {
            NCryptExportKey(
                key,
                0,
                form,
                std::ptr::null(),
                out,
                size,
                &mut size,
                NCRYPT_SILENT_FLAG,
            )
        };
        if status != 0 {
            return None;
        }
    }
    blob.truncate(size as usize);
    Some(blob)
}

/// The key in the first export form that Windows also takes back.
///
/// `PRIVATEBLOB` fits every algorithm, but leaves out the parameters of a curve without a number of
/// its own; the second form holds them.
unsafe fn export(provider: NCRYPT_PROV_HANDLE, key: NCRYPT_KEY_HANDLE) -> Option<(PCWSTR, Vec<u8>)> {
    [BCRYPT_PRIVATE_KEY_BLOB, BCRYPT_ECCFULLPRIVATE_BLOB]
        .into_iter()
        .find_map(|form| {
            // SAFETY: a live key; the key made to try the form is closed once.
            let blob = unsafe {
                let blob = export_as(key, form)?;
                let mut again = 0;
                let taken = NCryptImportKey(
                    provider,
                    0,
                    form,
                    std::ptr::null(),
                    &mut again,
                    blob.as_ptr(),
                    blob.len() as u32,
                    NCRYPT_SILENT_FLAG,
                );
                if taken != 0 {
                    return None;
                }
                real_free(again);
                blob
            };
            Some((form, blob))
        })
}

/// Gives Windows a saved key: in memory only, or under its name in the host's profile.
unsafe fn import(
    provider: NCRYPT_PROV_HANDLE,
    saved: &SavedKey,
    host_name: Option<&str>,
) -> Result<NCRYPT_KEY_HANDLE, HRESULT> {
    let mut name = to_wide(host_name.unwrap_or_default());
    let mut buffer = BCryptBuffer {
        cbBuffer: size_of_val(name.as_slice()) as u32,
        BufferType: NCRYPTBUFFER_PKCS_KEY_NAME,
        pvBuffer: name.as_mut_ptr().cast(),
    };
    let named = BCryptBufferDesc {
        ulVersion: NCRYPTBUFFER_VERSION,
        cBuffers: 1,
        pBuffers: &mut buffer,
    };
    let parameters = match host_name {
        Some(_) => &raw const named,
        None => std::ptr::null(),
    };
    let mut key = 0;
    // SAFETY: every buffer is a live local of the size passed. The key is not final until its
    // properties are set, as they cannot be set afterwards.
    unsafe {
        let status = NCryptImportKey(
            provider,
            0,
            to_wide(&saved.form).as_ptr(),
            parameters,
            &mut key,
            saved.blob.as_ptr(),
            saved.blob.len() as u32,
            NCRYPT_DO_NOT_FINALIZE_FLAG | NCRYPT_SILENT_FLAG,
        );
        if status != 0 {
            return Err(status);
        }
        let policy = saved.export_policy.to_ne_bytes();
        let policy = std::iter::once((wide_to_string(NCRYPT_EXPORT_POLICY_PROPERTY), policy.as_slice()));
        let others = saved
            .properties
            .iter()
            .map(|property| (property.name.clone(), property.value.as_slice()));
        for (property, value) in policy.chain(others) {
            let status = real_set(
                key,
                to_wide(&property).as_ptr(),
                value.as_ptr(),
                value.len() as u32,
                NCRYPT_SILENT_FLAG,
            );
            if status != 0 {
                tracing::warn!(
                    "the saved key '{}' is used without its property '{property}' ({status:#010X})",
                    saved.name
                );
            }
        }
        match real_finalize(key, NCRYPT_SILENT_FLAG) {
            0 => Ok(key),
            status => {
                real_free(key);
                Err(status)
            }
        }
    }
}

unsafe extern "system" fn hook_open_key(
    provider: NCRYPT_PROV_HANDLE,
    key: *mut NCRYPT_KEY_HANDLE,
    name: PCWSTR,
    spec: u32,
    flags: u32,
) -> HRESULT {
    // SAFETY (this and the hooks below): the arguments are the caller's, under the function's own
    // contract.
    unsafe {
        let host = || real_open(provider, key, name, spec, flags);
        let Some(name) = covered_name(provider, name, flags) else {
            return host();
        };
        if key.is_null() {
            return host();
        }
        match KeyStore::of_root().get(&name) {
            Err(e) => fail("NCryptOpenKey", &name, &e),
            Ok(Some(Entry::Deleted)) => NTE_BAD_KEYSET,
            Ok(Some(Entry::Saved(saved))) => match import(provider, &saved, None) {
                Err(status) => {
                    tracing::error!("NCryptOpenKey: Windows refuses the saved key '{name}' ({status:#010X})");
                    status
                }
                Ok(opened) => {
                    key.write(opened);
                    let described = Described {
                        name: saved.name,
                        export_policy: saved.export_policy,
                        properties: saved.properties,
                    };
                    hold(opened, Held::Saved(described));
                    0
                }
            },
            // A key the user has on this PC, such as that of a certificate for signing in.
            Ok(None) => {
                let status = host();
                if status == 0 {
                    hold(key.read(), Held::Host { name });
                }
                status
            }
        }
    }
}

/// Allows the engine to copy the key; `NCryptGetProperty` answers with what the application allowed.
unsafe fn set_copyable(key: NCRYPT_KEY_HANDLE, wanted: u32) -> HRESULT {
    let policy = (wanted | NCRYPT_ALLOW_EXPORT_FLAG | NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG).to_ne_bytes();
    // SAFETY: a live key, and a buffer of the size given.
    unsafe {
        real_set(
            key,
            NCRYPT_EXPORT_POLICY_PROPERTY,
            policy.as_ptr(),
            policy.len() as u32,
            NCRYPT_SILENT_FLAG,
        )
    }
}

unsafe extern "system" fn hook_create_persisted_key(
    provider: NCRYPT_PROV_HANDLE,
    key: *mut NCRYPT_KEY_HANDLE,
    algorithm: PCWSTR,
    name: PCWSTR,
    spec: u32,
    flags: u32,
) -> HRESULT {
    unsafe {
        let real: FnCreatePersistedKey = std::mem::transmute(load_trampoline(&REAL_CREATE_PERSISTED_KEY));
        let Some(name) = covered_name(provider, name, flags) else {
            return real(provider, key, algorithm, name, spec, flags);
        };
        if flags & NCRYPT_OVERWRITE_KEY_FLAG == 0 {
            let exists = match KeyStore::of_root().get(&name) {
                Err(e) => return fail("NCryptCreatePersistedKey", &name, &e),
                Ok(Some(Entry::Saved(_))) => true,
                Ok(Some(Entry::Deleted)) => false,
                Ok(None) => host_has(provider, &name),
            };
            if exists {
                return NTE_EXISTS;
            }
        }
        // Why no legacy use either: it describes a named key only.
        let flags = flags & !NCRYPT_OVERWRITE_KEY_FLAG;
        let status = real(provider, key, algorithm, std::ptr::null(), 0, flags);
        if status != 0 {
            return status;
        }
        let made = key.read();
        let status = set_copyable(made, 0);
        if status != 0 {
            real_free(made);
            key.write(0);
            return status;
        }
        let described = Described {
            name,
            export_policy: 0,
            properties: Vec::new(),
        };
        hold(made, Held::New(described));
        0
    }
}

/// The provider a key belongs to. The caller frees it.
unsafe fn software_provider() -> Result<NCRYPT_PROV_HANDLE, HRESULT> {
    let mut provider = 0;
    // SAFETY: `provider` receives the handle.
    match unsafe { NCryptOpenStorageProvider(&mut provider, MS_KEY_STORAGE_PROVIDER, 0) } {
        0 => Ok(provider),
        status => Err(status),
    }
}

/// # Safety
/// `key` must be a final key that may be exported.
unsafe fn save(key: NCRYPT_KEY_HANDLE, described: &Described) -> HRESULT {
    // SAFETY: per the contract; the provider is closed once.
    unsafe {
        let provider = match software_provider() {
            Ok(provider) => provider,
            Err(status) => return status,
        };
        let status = save_from(provider, key, described);
        real_free(provider);
        status
    }
}

unsafe fn save_from(provider: NCRYPT_PROV_HANDLE, key: NCRYPT_KEY_HANDLE, described: &Described) -> HRESULT {
    // SAFETY: per the contract of `save`.
    let Some((form, blob)) = (unsafe { export(provider, key) }) else {
        tracing::error!(
            "the key '{}' is of a kind that cannot be saved in the portable root",
            described.name
        );
        return NTE_FAIL;
    };
    let replaced = match KeyStore::of_root().get(&described.name) {
        Ok(entry) => entry,
        Err(e) => return fail("saving a key", &described.name, &e),
    };
    // SAFETY: a live key, per the contract.
    let algorithm = match unsafe { text_of(key, NCRYPT_ALGORITHM_PROPERTY) } {
        Ok(algorithm) => algorithm,
        Err(status) => return status,
    };
    let saved = SavedKey {
        name: described.name.clone(),
        algorithm,
        form: wide_to_string(form),
        blob,
        export_policy: described.export_policy,
        properties: described.properties.clone(),
    };
    if let Err(e) = KeyStore::of_root().save(saved) {
        return fail("saving a key", &described.name, &e);
    }
    if let Some(Entry::Saved(replaced)) = replaced {
        // SAFETY: a live provider.
        unsafe { delete_host_copy(provider, &replaced) };
    }
    0
}

unsafe extern "system" fn hook_finalize_key(key: NCRYPT_KEY_HANDLE, flags: u32) -> HRESULT {
    unsafe {
        let status = real_finalize(key, flags);
        let Some(Held::New(described)) = held(key) else {
            return status;
        };
        if status != 0 {
            return status;
        }
        let status = save(key, &described);
        if status == 0 {
            hold(key, Held::Saved(described));
        }
        status
    }
}

unsafe extern "system" fn hook_delete_key(key: NCRYPT_KEY_HANDLE, flags: u32) -> HRESULT {
    unsafe {
        let name = match held(key) {
            Some(Held::Host { name }) => name,
            Some(Held::Saved(described)) => described.name,
            Some(Held::New(_)) => return hook_free_object(key),
            None => {
                let real: FnKeyCall = std::mem::transmute(load_trampoline(&REAL_DELETE_KEY));
                return real(key, flags);
            }
        };
        let entry = match KeyStore::of_root().get(&name) {
            Ok(entry) => entry,
            Err(e) => return fail("NCryptDeleteKey", &name, &e),
        };
        let host_has_one = match software_provider() {
            Ok(provider) => {
                if let Some(Entry::Saved(saved)) = &entry {
                    delete_host_copy(provider, saved);
                }
                let found = host_has(provider, &name);
                real_free(provider);
                found
            }
            Err(status) => return status,
        };
        if let Err(e) = KeyStore::of_root().delete(&name, host_has_one) {
            return fail("NCryptDeleteKey", &name, &e);
        }
        // Deleting a key closes its handle.
        hook_free_object(key)
    }
}

unsafe extern "system" fn hook_free_object(object: NCRYPT_HANDLE) -> HRESULT {
    // Why first: Windows can give the value to another key as soon as this one is closed.
    HELD.lock().remove(&object);
    unsafe { real_free(object) }
}

/// Answers a question for `value` as `NCryptGetProperty` does.
unsafe fn answer(value: &[u8], out: *mut u8, size: u32, needed: *mut u32) -> HRESULT {
    // SAFETY: per NCryptGetProperty's contract, `out` holds `size` bytes, and `needed` is writable.
    unsafe {
        if !needed.is_null() {
            needed.write(value.len() as u32);
        }
        if out.is_null() {
            return 0;
        }
        if (size as usize) < value.len() {
            return NTE_BUFFER_TOO_SMALL;
        }
        std::ptr::copy_nonoverlapping(value.as_ptr(), out, value.len());
    }
    0
}

unsafe extern "system" fn hook_get_property(
    object: NCRYPT_HANDLE,
    property: PCWSTR,
    out: *mut u8,
    size: u32,
    needed: *mut u32,
    flags: u32,
) -> HRESULT {
    unsafe {
        if let Some(Held::New(described) | Held::Saved(described)) = held(object) {
            if is_property(property, NCRYPT_NAME_PROPERTY)
                || is_property(property, NCRYPT_UNIQUE_NAME_PROPERTY)
            {
                let name = to_wide(&described.name)
                    .into_iter()
                    .flat_map(u16::to_ne_bytes)
                    .collect::<Vec<_>>();
                return answer(&name, out, size, needed);
            }
            if is_property(property, NCRYPT_EXPORT_POLICY_PROPERTY) {
                return answer(&described.export_policy.to_ne_bytes(), out, size, needed);
            }
        }
        real_get(object, property, out, size, needed, flags)
    }
}

unsafe extern "system" fn hook_set_property(
    object: NCRYPT_HANDLE,
    property: PCWSTR,
    value: *const u8,
    size: u32,
    flags: u32,
) -> HRESULT {
    unsafe {
        let (mut described, is_final) = match held(object) {
            Some(Held::New(described)) => (described, false),
            Some(Held::Saved(described)) => (described, true),
            _ => return real_set(object, property, value, size, flags),
        };
        if is_final && FIXED_WHEN_COMPLETE.contains(&wide_to_string(property).as_str()) {
            return NTE_BAD_KEY_STATE;
        }
        let bytes = match value.is_null() {
            true => &[],
            false => std::slice::from_raw_parts(value, size as usize),
        };
        // Why not passed on: Windows has nowhere to save it for a key without a name.
        let in_memory = flags & !NCRYPT_PERSIST_FLAG;
        if !is_final
            && is_property(property, NCRYPT_EXPORT_POLICY_PROPERTY)
            && let Ok(policy) = <[u8; 4]>::try_from(bytes)
        {
            described.export_policy = u32::from_ne_bytes(policy);
            let status = set_copyable(object, described.export_policy);
            if status == 0 {
                hold(object, Held::New(described));
            }
            return status;
        }
        let status = real_set(object, property, value, size, in_memory);
        let name = wide_to_string(property);
        let is_kept = !NOT_KEPT.contains(&name.as_str()) && (!is_final || flags & NCRYPT_PERSIST_FLAG != 0);
        if status != 0 || !is_kept {
            return status;
        }
        described.remember(name, bytes);
        if !is_final {
            hold(object, Held::New(described));
            return 0;
        }
        let stored = match KeyStore::of_root().get(&described.name) {
            Ok(Some(Entry::Saved(saved))) => KeyStore::of_root().save(SavedKey {
                properties: described.properties.clone(),
                ..saved
            }),
            // Deleted meanwhile through another handle.
            Ok(_) => Ok(()),
            Err(e) => Err(e),
        };
        if let Err(e) = stored {
            return fail("NCryptSetProperty", &described.name, &e);
        }
        hold(object, Held::Saved(described));
        0
    }
}

/// A key as `NCryptEnumKeys` describes it, with the texts it points to.
#[repr(C)]
struct ListedKey {
    described: NCryptKeyName,
    name: Vec<u16>,
    algorithm: Vec<u16>,
}

// SAFETY: the addresses in it are of its own buffers, which move and end with it.
unsafe impl Send for ListedKey {}

impl ListedKey {
    fn new(key: &SavedKey) -> Box<Self> {
        let mut listed = Box::new(Self {
            described: NCryptKeyName::default(),
            name: to_wide(&key.name),
            algorithm: to_wide(&key.algorithm),
        });
        listed.described.pszName = listed.name.as_mut_ptr();
        listed.described.pszAlgid = listed.algorithm.as_mut_ptr();
        listed
    }
}

/// A listing under way: the application's keys, then those of the host that it can see.
struct Listing {
    own: std::vec::IntoIter<SavedKey>,
    /// The names of the host's keys that the application replaced or deleted.
    hidden: HashSet<String>,
    /// Windows' own position, an address.
    host: usize,
}

/// What the engine handed out for `NCryptFreeBuffer`, by its address.
enum Buffer {
    Key(#[expect(dead_code, reason = "held for the application, which reads it")] Box<ListedKey>),
    Listing(Box<Listing>),
}

static BUFFERS: LazyLock<Mutex<HashMap<usize, Buffer>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

impl Listing {
    fn start() -> io::Result<Box<Self>> {
        let entries = KeyStore::of_root().read()?;
        let hidden = entries.keys().cloned().collect();
        let own = entries
            .into_values()
            .filter_map(|entry| match entry {
                Entry::Saved(key) => Some(key),
                Entry::Deleted => None,
            })
            .collect::<Vec<_>>()
            .into_iter();
        Ok(Box::new(Self { own, hidden, host: 0 }))
    }

    /// # Safety
    /// `provider` and `scope` are those of the application's call.
    unsafe fn next(
        &mut self,
        provider: NCRYPT_PROV_HANDLE,
        scope: PCWSTR,
        flags: u32,
    ) -> Result<*mut NCryptKeyName, HRESULT> {
        if let Some(key) = self.own.next() {
            let mut listed = ListedKey::new(&key);
            let address = &raw mut listed.described;
            BUFFERS.lock().insert(address.addr(), Buffer::Key(listed));
            return Ok(address);
        }
        // SAFETY: per the contract; Windows' position is passed back only to Windows.
        unsafe {
            let real: FnEnumKeys = std::mem::transmute(load_trampoline(&REAL_ENUM_KEYS));
            loop {
                let mut key = std::ptr::null_mut();
                let mut position = self.host as *mut c_void;
                let status = real(provider, scope, &mut key, &mut position, flags);
                self.host = position.addr();
                if status != 0 {
                    return Err(status);
                }
                if !self.hidden.contains(&id_of(&wide_to_string((*key).pszName))) {
                    return Ok(key);
                }
                real_free_buffer(key.cast());
            }
        }
    }
}

unsafe fn real_free_buffer(buffer: *mut c_void) -> HRESULT {
    // SAFETY: as for the calls to Windows above.
    unsafe {
        let real: FnFreeBuffer = std::mem::transmute(load_trampoline(&REAL_FREE_BUFFER));
        real(buffer)
    }
}

unsafe extern "system" fn hook_enum_keys(
    provider: NCRYPT_PROV_HANDLE,
    scope: PCWSTR,
    key: *mut *mut NCryptKeyName,
    state: *mut *mut c_void,
    flags: u32,
) -> HRESULT {
    unsafe {
        if key.is_null() || state.is_null() || !is_covered(provider, flags) {
            let real: FnEnumKeys = std::mem::transmute(load_trampoline(&REAL_ENUM_KEYS));
            return real(provider, scope, key, state, flags);
        }
        // Taken out while it is used, so that Windows is never called under the lock.
        let position = (*state).addr();
        let mut listing = match position {
            0 => match Listing::start() {
                Ok(listing) => listing,
                Err(e) => return fail("NCryptEnumKeys", "", &e),
            },
            _ => match BUFFERS.lock().remove(&position) {
                Some(Buffer::Listing(listing)) => listing,
                _ => return NTE_INVALID_PARAMETER,
            },
        };
        let next = listing.next(provider, scope, flags);
        let address = &raw mut *listing;
        BUFFERS.lock().insert(address.addr(), Buffer::Listing(listing));
        state.write(address.cast());
        match next {
            Ok(next) => {
                key.write(next);
                0
            }
            Err(status) => status,
        }
    }
}

unsafe extern "system" fn hook_free_buffer(buffer: *mut c_void) -> HRESULT {
    let own = BUFFERS.lock().remove(&buffer.addr());
    match own {
        None => unsafe { real_free_buffer(buffer) },
        Some(Buffer::Listing(listing)) if listing.host != 0 => unsafe {
            real_free_buffer(listing.host as *mut c_void)
        },
        Some(_) => 0,
    }
}

/// Places the application's key on the host when it is about to become the key of a certificate.
unsafe extern "system" fn hook_set_certificate_property(
    certificate: *const CERT_CONTEXT,
    property: u32,
    flags: u32,
    data: *const c_void,
) -> BOOL {
    unsafe {
        if property == CERT_KEY_PROV_INFO_PROP_ID
            && let Some(info) = data.cast::<CRYPT_KEY_PROV_INFO>().as_ref()
            && !place_on_host(info)
        {
            return FALSE;
        }
        let real: FnSetCertificateProperty =
            std::mem::transmute(load_trampoline(&REAL_SET_CERTIFICATE_PROPERTY));
        real(certificate, property, flags, data)
    }
}

/// # Why after the call, and for this function and the next
/// They search for the key themselves. Only on x64 does the search tie it to the certificate through the
/// function above; on x86 and ARM64 it does so inside crypt32.dll.
unsafe extern "system" fn hook_create_self_signed(
    key: NCRYPT_HANDLE,
    subject: *const c_void,
    flags: u32,
    info: *const CRYPT_KEY_PROV_INFO,
    algorithm: *const c_void,
    start: *const c_void,
    end: *const c_void,
    extensions: *const c_void,
) -> *mut CERT_CONTEXT {
    unsafe {
        let real: FnCreateSelfSigned = std::mem::transmute(load_trampoline(&REAL_CREATE_SELF_SIGNED));
        let certificate = real(key, subject, flags, info, algorithm, start, end, extensions);
        if certificate.is_null() || place_key_of(certificate) {
            return certificate;
        }
        CertFreeCertificateContext(certificate);
        SetLastError(NTE_FAIL.cast_unsigned());
        std::ptr::null_mut()
    }
}

unsafe extern "system" fn hook_find_key_of_certificate(
    certificate: *const CERT_CONTEXT,
    flags: u32,
    reserved: *const c_void,
) -> BOOL {
    unsafe {
        let real: FnFindKeyOfCertificate =
            std::mem::transmute(load_trampoline(&REAL_FIND_KEY_OF_CERTIFICATE));
        let found = real(certificate, flags, reserved);
        if found == FALSE || place_key_of(certificate) {
            return found;
        }
        SetLastError(NTE_FAIL.cast_unsigned());
        FALSE
    }
}

/// Places the key a certificate names, if it names one. False when that fails.
unsafe fn place_key_of(certificate: *const CERT_CONTEXT) -> bool {
    let mut size = 0;
    // SAFETY: a live certificate; the first call asks for the size of the buffer the second one fills.
    // The buffer is aligned for the structure at its start, whose texts lie in the same buffer.
    unsafe {
        let read = |out: *mut c_void, size: &mut u32| {
            CertGetCertificateContextProperty(certificate, CERT_KEY_PROV_INFO_PROP_ID, out, size) != FALSE
        };
        if !read(std::ptr::null_mut(), &mut size) {
            return true;
        }
        let mut info = vec![0u64; (size as usize).div_ceil(size_of::<u64>())];
        !read(info.as_mut_ptr().cast(), &mut size)
            || place_on_host(&*info.as_ptr().cast::<CRYPT_KEY_PROV_INFO>())
    }
}

/// Does nothing for a key the portable root does not have. False when the key cannot be placed.
unsafe fn place_on_host(info: &CRYPT_KEY_PROV_INFO) -> bool {
    // A provider type is given for keys of the older functions only.
    let is_covered = info.dwProvType == 0
        && !info.pwszContainerName.is_null()
        && is_property(info.pwszProvName, MS_KEY_STORAGE_PROVIDER)
        && info.dwFlags & CRYPT_MACHINE_KEYSET == 0;
    if !is_covered {
        return true;
    }
    let name = wide_to_string(info.pwszContainerName);
    let saved = match KeyStore::of_root().get(&name) {
        Ok(Some(Entry::Saved(saved))) => saved,
        Ok(_) => return true,
        Err(e) => {
            fail("placing a certificate's key", &name, &e);
            return false;
        }
    };
    // SAFETY: each handle is closed once.
    let placed = unsafe {
        software_provider().and_then(|provider| {
            let key = match host_copy(provider, &saved) {
                Some(copy) => Ok(copy),
                // Without the overwrite flag, Windows refuses when the user has a key of that name.
                None => import(provider, &saved, Some(&saved.name)),
            };
            let placed = key.map(|key| _ = real_free(key));
            real_free(provider);
            placed
        })
    };
    if let Err(status) = placed {
        tracing::error!(
            "the certificate's key '{name}' cannot be placed where Windows looks for it ({status:#010X})"
        );
    }
    placed.is_ok()
}

pub(super) fn init_hooks() {
    let ncrypt = crate::host_modules::loaded(w!("ncrypt.dll"));
    let crypt32 = crate::host_modules::loaded(w!("crypt32.dll"));
    // Creating comes last: a key made without a name is lost unless the others are in place.
    let hooks: [(_, &str, &AtomicPtr<c_void>, *mut c_void); 12] = [
        (
            ncrypt,
            "NCryptFreeObject",
            &REAL_FREE_OBJECT,
            hook_free_object as *mut c_void,
        ),
        (
            ncrypt,
            "NCryptFreeBuffer",
            &REAL_FREE_BUFFER,
            hook_free_buffer as *mut c_void,
        ),
        (
            ncrypt,
            "NCryptEnumKeys",
            &REAL_ENUM_KEYS,
            hook_enum_keys as *mut c_void,
        ),
        (
            ncrypt,
            "NCryptGetProperty",
            &REAL_GET_PROPERTY,
            hook_get_property as *mut c_void,
        ),
        (
            ncrypt,
            "NCryptSetProperty",
            &REAL_SET_PROPERTY,
            hook_set_property as *mut c_void,
        ),
        (
            ncrypt,
            "NCryptFinalizeKey",
            &REAL_FINALIZE_KEY,
            hook_finalize_key as *mut c_void,
        ),
        (
            ncrypt,
            "NCryptOpenKey",
            &REAL_OPEN_KEY,
            hook_open_key as *mut c_void,
        ),
        (
            ncrypt,
            "NCryptDeleteKey",
            &REAL_DELETE_KEY,
            hook_delete_key as *mut c_void,
        ),
        (
            crypt32,
            "CertCreateSelfSignCertificate",
            &REAL_CREATE_SELF_SIGNED,
            hook_create_self_signed as *mut c_void,
        ),
        (
            crypt32,
            "CryptFindCertificateKeyProvInfo",
            &REAL_FIND_KEY_OF_CERTIFICATE,
            hook_find_key_of_certificate as *mut c_void,
        ),
        (
            crypt32,
            "CertSetCertificateContextProperty",
            &REAL_SET_CERTIFICATE_PROPERTY,
            hook_set_certificate_property as *mut c_void,
        ),
        (
            ncrypt,
            "NCryptCreatePersistedKey",
            &REAL_CREATE_PERSISTED_KEY,
            hook_create_persisted_key as *mut c_void,
        ),
    ];
    for (module, api, slot, hook) in hooks {
        if !hook_export(module, api, slot, hook) {
            tracing::error!("{api}: hook not attached; saved keys stay on the host");
            return;
        }
    }
}
