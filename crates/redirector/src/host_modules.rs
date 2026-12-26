//! The system modules the engine hooks, and the guarantee that they are loaded before it runs.
//!
//! # Why static imports instead of `LoadLibraryW` at attach
//! Hooks are installed in `DllMain`, under the loader lock, so that no application code runs
//! before its boundaries exist. Loading a library there is what Microsoft's DLL best practices
//! forbid: the new library's own initialization runs nested inside ours, and can deadlock or
//! touch state that is not ready. Importing each hooked module statically moves that work to the
//! loader, which maps and initializes every dependency *before* calling our `DllMain`; at attach
//! the module is then only looked up. See ADR-008.
//!
//! The statics below exist for their relocations: each references one function of a module the
//! engine hooks, which makes the linker record that module in redirector.dll's import table.
//! `loaded` reads them from live code; that read, not `#[used]`, is what keeps them through
//! `/OPT:REF` (`#[used]` alone was verified to be discarded).

use std::ffi::c_void;
use windows_sys::Win32::Foundation::{HANDLE, HMODULE};
use windows_sys::Win32::Security::Cryptography::{CRYPT_INTEGER_BLOB, CRYPTPROTECT_PROMPTSTRUCT};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::core::{BOOL, GUID, HRESULT, PCWSTR, PWSTR};

static ADVAPI32_IMPORT: unsafe extern "system" fn(*const c_void) =
    windows_sys::Win32::Security::Credentials::CredFree;

static SHELL32_IMPORT: unsafe extern "system" fn(*const GUID, u32, HANDLE, *mut PWSTR) -> HRESULT =
    windows_sys::Win32::UI::Shell::SHGetKnownFolderPath;

static USERENV_IMPORT: unsafe extern "system" fn(HANDLE, PWSTR, *mut u32) -> BOOL =
    windows_sys::Win32::UI::Shell::GetUserProfileDirectoryW;

static CRYPT32_IMPORT: unsafe extern "system" fn(
    *const CRYPT_INTEGER_BLOB,
    PCWSTR,
    *const CRYPT_INTEGER_BLOB,
    *const c_void,
    *const CRYPTPROTECT_PROMPTSTRUCT,
    u32,
    *mut CRYPT_INTEGER_BLOB,
) -> BOOL = windows_sys::Win32::Security::Cryptography::CryptProtectData;

static NCRYPT_IMPORT: unsafe extern "system" fn(usize) -> HRESULT =
    windows_sys::Win32::Security::Cryptography::NCryptFreeObject;

// Why declared here: the bindings know this function only as an export of shell32.dll.
#[cfg_attr(
    target_arch = "x86",
    link(
        name = "windows.storage.dll",
        kind = "raw-dylib",
        modifiers = "+verbatim",
        import_name_type = "undecorated"
    )
)]
#[cfg_attr(
    not(target_arch = "x86"),
    link(name = "windows.storage.dll", kind = "raw-dylib", modifiers = "+verbatim")
)]
unsafe extern "system" {
    #[link_name = "SHGetFolderPathEx"]
    fn storage_folder_path(id: *const GUID, flags: u32, token: HANDLE, path: PWSTR, length: u32) -> HRESULT;
}

static WINDOWS_STORAGE_IMPORT: unsafe extern "system" fn(*const GUID, u32, HANDLE, PWSTR, u32) -> HRESULT =
    storage_folder_path;

/// A hooked system module, already loaded and initialized by the time the engine attaches.
///
/// Returns null only if `name` is not among the engine's imports - a programming error that the
/// caller reports, since `DllMain` cannot fail the process over a missing hook.
pub(crate) fn loaded(name: PCWSTR) -> HMODULE {
    // Why: `#[used]` alone does not survive `/OPT:REF`; taking the statics' addresses from live
    //      code keeps their import relocations in the image.
    std::hint::black_box((
        &ADVAPI32_IMPORT,
        &SHELL32_IMPORT,
        &USERENV_IMPORT,
        &CRYPT32_IMPORT,
        &NCRYPT_IMPORT,
        &WINDOWS_STORAGE_IMPORT,
    ));
    // SAFETY: `name` is a NUL-terminated module name; the lookup takes no loader action.
    unsafe { GetModuleHandleW(name) }
}
