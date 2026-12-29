//! Per-user shell folders resolve under the portable `Home`.
//!
//! # Why one rule instead of a list of folders
//! Windows itself is asked for a folder's *default* path, and a default inside the host user's
//! profile is moved to the same place under `Home`. A hand-kept list of folder ids missed every
//! folder nobody thought of - `Downloads`, `LocalLow` and `Saved Games` reached the host. Asking
//! for the default also ignores where the host user moved a folder (Ex: `Downloads` on `D:`),
//! which is a fact about the host, not about the portable profile. Machine-wide folders
//! (`ProgramData`, `Windows`, `Public`) have their default outside the profile and are untouched,
//! except that `ProgramData` is where the application's own variable of that name says.

use crate::detour::{guard_detour, hook_export, load_trampoline};
use crate::locks::LazyLock;
use crate::registry::hooks::asking_host;
use crate::winstr::{alloc_cotask_wide_string, path_to_wide, to_ansi, wide_to_path};
use crate::{BOOL, FALSE, TRUE};
use std::cell::Cell;
use std::ffi::c_void;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::AtomicPtr;
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_INSUFFICIENT_BUFFER, GetLastError, HANDLE, HMODULE, HWND, S_OK, SetLastError,
};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::Win32::UI::Shell::Common::ITEMIDLIST;
use windows_sys::Win32::UI::Shell::{
    CSIDL_FLAG_DONT_VERIFY, GetAllUsersProfileDirectoryW, ILCreateFromPathW, KF_FLAG_CREATE,
    KF_FLAG_DEFAULT_PATH, KF_FLAG_DONT_VERIFY, SHGFP_TYPE_DEFAULT,
};
use windows_sys::core::{GUID, HRESULT};

#[allow(clippy::upper_case_acronyms)]
type PWSTR = *mut u16;

thread_local! {
    static IN_SHELL_HOOK: Cell<bool> = const { Cell::new(false) };
}

// The CSIDL number itself; the bits above it are CSIDL_FLAG_* options.
const CSIDL_NUMBER_MASK: i32 = 0x00FF;

// SHGetFolderPath and SHGetSpecialFolderPath document the caller buffer as MAX_PATH (260)
// characters, including the NUL terminator; the hooks must honor that contract or overflow it.
const CSIDL_BUFFER_CHARS: usize = 260;

// HRESULT_FROM_WIN32(ERROR_NOT_ENOUGH_MEMORY): the documented result when a known-folder
// query cannot allocate the buffer it must hand back to the caller.
const E_OUTOFMEMORY: HRESULT = 0x8007_000E_u32 as i32;

type FnSHGetKnownFolderPath = unsafe extern "system" fn(*const GUID, u32, HANDLE, *mut PWSTR) -> HRESULT;
type FnSHGetKnownFolderIDList =
    unsafe extern "system" fn(*const GUID, u32, HANDLE, *mut *mut ITEMIDLIST) -> HRESULT;
type FnSHGetFolderPathW = unsafe extern "system" fn(HWND, i32, HANDLE, u32, PWSTR) -> HRESULT;
type FnSHGetFolderPathA = unsafe extern "system" fn(HWND, i32, HANDLE, u32, *mut u8) -> HRESULT;
type FnSHGetFolderLocation =
    unsafe extern "system" fn(HWND, i32, HANDLE, u32, *mut *mut ITEMIDLIST) -> HRESULT;
type FnSHGetSpecialFolderPathW = unsafe extern "system" fn(HWND, PWSTR, i32, BOOL) -> BOOL;
type FnSHGetSpecialFolderPathA = unsafe extern "system" fn(HWND, *mut u8, i32, BOOL) -> BOOL;
type FnSHGetSpecialFolderLocation = unsafe extern "system" fn(HWND, i32, *mut *mut ITEMIDLIST) -> HRESULT;
type FnGetUserProfileDirectoryW = unsafe extern "system" fn(HANDLE, PWSTR, *mut u32) -> BOOL;
type FnGetUserProfileDirectoryA = unsafe extern "system" fn(HANDLE, *mut u8, *mut u32) -> BOOL;

/// The trampolines of one function, by the library it was hooked in.
///
/// # Why two libraries
/// `shell32.dll` and `windows.storage.dll` each hold a complete copy of the folder functions.
/// Applications import the first; Windows' own components reach the second through an API set.
type Slots = [AtomicPtr<c_void>; 2];
const SHELL32: usize = 0;
const WINDOWS_STORAGE: usize = 1;

const fn no_trampolines() -> Slots {
    [const { AtomicPtr::new(std::ptr::null_mut()) }; 2]
}

static REAL_SH_GET_KNOWN_FOLDER_PATH: Slots = no_trampolines();
static REAL_SH_GET_KNOWN_FOLDER_ID_LIST: Slots = no_trampolines();
static REAL_SH_GET_FOLDER_PATH_W: Slots = no_trampolines();
static REAL_SH_GET_FOLDER_PATH_A: Slots = no_trampolines();
static REAL_SH_GET_FOLDER_LOCATION: Slots = no_trampolines();
static REAL_SH_GET_SPECIAL_FOLDER_PATH_W: Slots = no_trampolines();
static REAL_SH_GET_SPECIAL_FOLDER_PATH_A: Slots = no_trampolines();
static REAL_SH_GET_SPECIAL_FOLDER_LOCATION: Slots = no_trampolines();
static REAL_GET_USER_PROFILE_DIRECTORY_W: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static REAL_GET_USER_PROFILE_DIRECTORY_A: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());

/// The host user's real profile directory, or `None` when Windows will not name it; every folder
/// then keeps its host path, which the log reports once.
static HOST_PROFILE: LazyLock<Option<PathBuf>> = LazyLock::new(|| {
    let profile = query_host_profile();
    if let Err(error) = &profile {
        tracing::error!("Cannot read the host profile directory, so no shell folder is redirected: {error}");
    }
    profile.ok()
});

fn query_host_profile() -> std::io::Result<PathBuf> {
    use windows_sys::Win32::Security::TOKEN_QUERY;

    // SAFETY: the trampoline is GetUserProfileDirectoryW; the token is opened, used and closed
    // here, and the second call writes into a buffer of the size the first one reported.
    unsafe {
        let real_fn: FnGetUserProfileDirectoryW =
            std::mem::transmute(load_trampoline(&REAL_GET_USER_PROFILE_DIRECTORY_W));
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(std::io::Error::last_os_error());
        }
        // Why: Windows reads the answer from the registry, and the host's is wanted.
        let _guard = asking_host();
        let mut length = 0u32;
        real_fn(token, std::ptr::null_mut(), &mut length);
        let mut buffer = vec![0u16; length as usize];
        let read = real_fn(token, buffer.as_mut_ptr(), &mut length);
        let cause = std::io::Error::last_os_error();
        CloseHandle(token);
        if read == 0 {
            return Err(cause);
        }
        Ok(wide_to_path(buffer.as_ptr()))
    }
}

/// The part of `path` below `base`, comparing names as Windows does, or `None` when `path` is
/// not inside `base`.
///
/// # Ex
/// (`c:\users\Ann\Saved Games`, `C:\Users\ann`) -> `Saved Games`; (`C:\Users\annex`, same) -> none
fn below(path: &Path, base: &Path) -> Option<PathBuf> {
    let name = |component: Component<'_>| component.as_os_str().to_string_lossy().to_lowercase();
    let mut rest = path.components();
    for expected in base.components() {
        if name(rest.next()?) != name(expected) {
            return None;
        }
    }
    Some(rest.as_path().to_path_buf())
}

/// Where a folder whose default path is `default` belongs in the portable profile, or `None` for
/// a folder that is not the user's own.
///
/// A default already under `home` is kept: Windows builds many defaults from `%USERPROFILE%`,
/// which the runner points at `home`.
fn portable_folder(default: &Path, host_profile: &Path, home: &Path) -> Option<PathBuf> {
    if below(default, home).is_some() {
        return Some(default.to_path_buf());
    }
    // Why collected: joining an empty tail (the profile itself) would leave a trailing separator.
    below(default, host_profile).map(|tail| home.join(tail).components().collect())
}

/// `ProgramData` when the application was given one of its own.
struct OwnMachineData {
    host: PathBuf,
    own: PathBuf,
}

/// # Why the variable decides
/// Most applications look for data there that other programs installed, so the host's folder
/// stays. One that keeps its own data there (Ex: Firefox) gets a `ProgramData` variable from its
/// catalog entry, and the folder functions must then agree with it.
static OWN_MACHINE_DATA: LazyLock<Option<OwnMachineData>> = LazyLock::new(|| {
    let own: PathBuf = PathBuf::from(std::env::var_os("ProgramData")?)
        .components()
        .collect();
    let host = query_host_machine_data()
        .inspect_err(|error| {
            tracing::error!("Cannot read the host's ProgramData folder, so it is not redirected: {error}")
        })
        .ok()?;
    below(&host, &own)
        .is_none()
        .then_some(OwnMachineData { host, own })
});

/// # Why not the shell
/// This runs while the engine answers a registry read, which the shell makes while holding a lock of
/// its own; asking the shell here can wait for a thread that waits for this value.
fn query_host_machine_data() -> std::io::Result<PathBuf> {
    // Why: Windows reads the answer from the registry, and the host's is wanted.
    let _guard = asking_host();
    let mut length = 0u32;
    // SAFETY: the first call only reports the size, which the buffer of the second one has.
    unsafe {
        GetAllUsersProfileDirectoryW(std::ptr::null_mut(), &mut length);
        let mut buffer = vec![0u16; length as usize];
        if GetAllUsersProfileDirectoryW(buffer.as_mut_ptr(), &mut length) == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(wide_to_path(buffer.as_ptr()))
    }
}

pub(crate) fn redirect(default: &Path) -> Option<PathBuf> {
    let profile = HOST_PROFILE
        .as_deref()
        .and_then(|host| portable_folder(default, host, &crate::paths::init_paths().user_profile));
    profile.or_else(|| {
        let machine = OWN_MACHINE_DATA.as_ref()?;
        portable_folder(default, &machine.host, &machine.own)
    })
}

/// The portable location of the known folder `id`, or `None` when it is not a per-user folder.
///
/// # Safety
/// `id` must point to a live GUID, and `token` must be what the caller of the hooked API passed.
unsafe fn redirected_known_folder<const LIBRARY: usize>(
    id: *const GUID,
    flags: u32,
    token: HANDLE,
) -> Option<PathBuf> {
    // SAFETY: the trampoline is SHGetKnownFolderPath; it allocates `path`, freed below.
    unsafe {
        let real_fn: FnSHGetKnownFolderPath =
            std::mem::transmute(load_trampoline(&REAL_SH_GET_KNOWN_FOLDER_PATH[LIBRARY]));
        let query = (flags & !(KF_FLAG_CREATE as u32)) | (KF_FLAG_DEFAULT_PATH | KF_FLAG_DONT_VERIFY) as u32;
        let mut path: PWSTR = std::ptr::null_mut();
        let found = real_fn(id, query, token, &mut path) == S_OK && !path.is_null();
        let default = found.then(|| wide_to_path(path));
        // Documented: the caller frees the buffer whether or not the call succeeded.
        CoTaskMemFree(path.cast());
        redirect(&default?)
    }
}

/// The portable location of the folder a CSIDL names, or `None` when it is not a per-user folder.
///
/// # Safety
/// `token` must be what the caller of the hooked API passed.
unsafe fn redirected_csidl<const LIBRARY: usize>(csidl: i32, token: HANDLE) -> Option<PathBuf> {
    let mut buffer = [0u16; CSIDL_BUFFER_CHARS];
    // SAFETY: the trampoline is SHGetFolderPathW, which writes at most MAX_PATH characters.
    unsafe {
        let real_fn: FnSHGetFolderPathW =
            std::mem::transmute(load_trampoline(&REAL_SH_GET_FOLDER_PATH_W[LIBRARY]));
        let query = (csidl & CSIDL_NUMBER_MASK) | CSIDL_FLAG_DONT_VERIFY as i32;
        let result = real_fn(
            std::ptr::null_mut(),
            query,
            token,
            SHGFP_TYPE_DEFAULT as u32,
            buffer.as_mut_ptr(),
        );
        if result != S_OK {
            return None;
        }
        redirect(&wide_to_path(buffer.as_ptr()))
    }
}

/// Makes a redirected folder exist, as every folder of a real profile does.
///
/// # Why
/// Without `CREATE` the shell APIs fail for a missing folder, and applications do not expect
/// `Desktop` or `Documents` to be missing.
fn ensure_folder(api: &str, folder: &Path) -> Result<(), HRESULT> {
    std::fs::create_dir_all(folder).map_err(|error| {
        tracing::error!("{api}: cannot create '{}': {error}", folder.display());
        hresult_from_win32(
            error
                .raw_os_error()
                .expect("invariant: directory creation fails with an OS error"),
        )
    })?;
    tracing::debug!("{api}: redirected to '{}'", folder.display());
    Ok(())
}

/// HRESULT_FROM_WIN32 for a non-zero error code (winerror.h: FACILITY_WIN32, severity error).
fn hresult_from_win32(code: i32) -> HRESULT {
    ((code as u32 & 0xFFFF) | 0x8007_0000) as i32
}

/// Copies `text`, terminator included, into a MAX_PATH caller buffer.
///
/// # Safety
/// `out` must be a writable buffer of `CSIDL_BUFFER_CHARS` elements.
unsafe fn write_csidl_buffer<T: Copy>(text: &[T], out: *mut T) -> Result<(), HRESULT> {
    if text.len() > CSIDL_BUFFER_CHARS {
        return Err(hresult_from_win32(ERROR_INSUFFICIENT_BUFFER as i32));
    }
    // SAFETY: the length was checked against the documented capacity above.
    unsafe { std::ptr::copy_nonoverlapping(text.as_ptr(), out, text.len()) };
    Ok(())
}

fn status(outcome: Result<(), HRESULT>) -> HRESULT {
    outcome.err().unwrap_or(S_OK)
}

/// Reports `outcome` as the BOOL-and-last-error pair the SHGetSpecialFolderPath family returns.
fn succeeded(outcome: Result<(), HRESULT>) -> BOOL {
    match outcome {
        Ok(()) => TRUE,
        Err(code) => {
            // SAFETY: sets the calling thread's own error value.
            unsafe { SetLastError(code as u32 & 0xFFFF) };
            FALSE
        }
    }
}

unsafe extern "system" fn hook_sh_get_known_folder_path<const LIBRARY: usize>(
    rfid: *const GUID,
    flags: u32,
    token: HANDLE,
    path_out: *mut PWSTR,
) -> HRESULT {
    let real_fn: FnSHGetKnownFolderPath =
        unsafe { std::mem::transmute(load_trampoline(&REAL_SH_GET_KNOWN_FOLDER_PATH[LIBRARY])) };
    guard_detour!(
        &IN_SHELL_HOOK,
        unsafe { real_fn(rfid, flags, token, path_out) },
        {
            if rfid.is_null() || path_out.is_null() {
                return unsafe { real_fn(rfid, flags, token, path_out) };
            }
            // SAFETY: `rfid` is non-null and owned by the caller for the duration of this call.
            let Some(folder) = (unsafe { redirected_known_folder::<LIBRARY>(rfid, flags, token) }) else {
                return unsafe { real_fn(rfid, flags, token, path_out) };
            };

            let caller_wants_it_verified = flags & KF_FLAG_DONT_VERIFY as u32 == 0;
            if caller_wants_it_verified && let Err(code) = ensure_folder("SHGetKnownFolderPath", &folder) {
                return code;
            }
            let allocated = alloc_cotask_wide_string(&path_to_wide(&folder));
            if allocated.is_null() {
                // Publishing a null path alongside S_OK would hand the caller a pointer it is
                // contractually entitled to dereference and then free.
                tracing::error!("SHGetKnownFolderPath: CoTaskMemAlloc failed for the redirected path");
                return E_OUTOFMEMORY;
            }
            // SAFETY: `path_out` is the caller-owned out-parameter, checked non-null above.
            unsafe { *path_out = allocated };
            S_OK
        }
    )
}

unsafe extern "system" fn hook_sh_get_folder_path_w<const LIBRARY: usize>(
    hwnd: HWND,
    csidl: i32,
    token: HANDLE,
    flags: u32,
    path_out: PWSTR,
) -> HRESULT {
    let real_fn: FnSHGetFolderPathW =
        unsafe { std::mem::transmute(load_trampoline(&REAL_SH_GET_FOLDER_PATH_W[LIBRARY])) };
    guard_detour!(
        &IN_SHELL_HOOK,
        unsafe { real_fn(hwnd, csidl, token, flags, path_out) },
        {
            match unsafe { redirected_csidl::<LIBRARY>(csidl, token) } {
                Some(folder) if !path_out.is_null() => status(
                    ensure_folder("SHGetFolderPathW", &folder)
                        // SAFETY: the API documents a MAX_PATH caller buffer.
                        .and_then(|()| unsafe { write_csidl_buffer(&path_to_wide(&folder), path_out) }),
                ),
                _ => unsafe { real_fn(hwnd, csidl, token, flags, path_out) },
            }
        }
    )
}

unsafe extern "system" fn hook_sh_get_folder_path_a<const LIBRARY: usize>(
    hwnd: HWND,
    csidl: i32,
    token: HANDLE,
    flags: u32,
    path_out: *mut u8,
) -> HRESULT {
    let real_fn: FnSHGetFolderPathA =
        unsafe { std::mem::transmute(load_trampoline(&REAL_SH_GET_FOLDER_PATH_A[LIBRARY])) };
    guard_detour!(
        &IN_SHELL_HOOK,
        unsafe { real_fn(hwnd, csidl, token, flags, path_out) },
        {
            match unsafe { redirected_csidl::<LIBRARY>(csidl, token) } {
                Some(folder) if !path_out.is_null() => status(
                    ensure_folder("SHGetFolderPathA", &folder)
                        // SAFETY: the API documents a MAX_PATH caller buffer.
                        .and_then(|()| unsafe {
                            write_csidl_buffer(&to_ansi(&folder.to_string_lossy()), path_out)
                        }),
                ),
                _ => unsafe { real_fn(hwnd, csidl, token, flags, path_out) },
            }
        }
    )
}

unsafe extern "system" fn hook_sh_get_special_folder_path_w<const LIBRARY: usize>(
    hwnd: HWND,
    path_out: PWSTR,
    csidl: i32,
    create: BOOL,
) -> BOOL {
    let real_fn: FnSHGetSpecialFolderPathW =
        unsafe { std::mem::transmute(load_trampoline(&REAL_SH_GET_SPECIAL_FOLDER_PATH_W[LIBRARY])) };
    guard_detour!(
        &IN_SHELL_HOOK,
        unsafe { real_fn(hwnd, path_out, csidl, create) },
        {
            match unsafe { redirected_csidl::<LIBRARY>(csidl, std::ptr::null_mut()) } {
                Some(folder) if !path_out.is_null() => succeeded(
                    ensure_folder("SHGetSpecialFolderPathW", &folder)
                        // SAFETY: the API documents a MAX_PATH caller buffer.
                        .and_then(|()| unsafe { write_csidl_buffer(&path_to_wide(&folder), path_out) }),
                ),
                _ => unsafe { real_fn(hwnd, path_out, csidl, create) },
            }
        }
    )
}

unsafe extern "system" fn hook_sh_get_special_folder_path_a<const LIBRARY: usize>(
    hwnd: HWND,
    path_out: *mut u8,
    csidl: i32,
    create: BOOL,
) -> BOOL {
    let real_fn: FnSHGetSpecialFolderPathA =
        unsafe { std::mem::transmute(load_trampoline(&REAL_SH_GET_SPECIAL_FOLDER_PATH_A[LIBRARY])) };
    guard_detour!(
        &IN_SHELL_HOOK,
        unsafe { real_fn(hwnd, path_out, csidl, create) },
        {
            match unsafe { redirected_csidl::<LIBRARY>(csidl, std::ptr::null_mut()) } {
                Some(folder) if !path_out.is_null() => succeeded(
                    ensure_folder("SHGetSpecialFolderPathA", &folder)
                        // SAFETY: the API documents a MAX_PATH caller buffer.
                        .and_then(|()| unsafe {
                            write_csidl_buffer(&to_ansi(&folder.to_string_lossy()), path_out)
                        }),
                ),
                _ => unsafe { real_fn(hwnd, path_out, csidl, create) },
            }
        }
    )
}

/// Replaces the item list a real folder-location call produced with one for the portable folder.
///
/// # Why the desktop is left alone
/// An empty item list is the root of the shell namespace, the virtual desktop. It names no
/// directory, so a file-system item list in its place would be a different object.
///
/// # Safety
/// `real_result` must be the outcome of the real call that filled `list_out`, a non-null
/// caller-owned out-parameter.
unsafe fn relocate_item_list(
    api: &str,
    folder: &Path,
    real_result: HRESULT,
    list_out: *mut *mut ITEMIDLIST,
) -> HRESULT {
    // SAFETY: on success the real call stored a shell-allocated list, which ends at the first
    // zero-length item and is freed with CoTaskMemFree, as documented.
    unsafe {
        if real_result == S_OK && !(*list_out).is_null() {
            if (**list_out).mkid.cb == 0 {
                return real_result;
            }
            CoTaskMemFree((*list_out).cast());
            *list_out = std::ptr::null_mut();
        }
        if let Err(code) = ensure_folder(api, folder) {
            return code;
        }
        let list = ILCreateFromPathW(path_to_wide(folder).as_ptr());
        if list.is_null() {
            let code = GetLastError();
            tracing::error!("{api}: no item list for '{}' (error {code})", folder.display());
            return E_OUTOFMEMORY;
        }
        *list_out = list;
        S_OK
    }
}

unsafe extern "system" fn hook_sh_get_known_folder_id_list<const LIBRARY: usize>(
    rfid: *const GUID,
    flags: u32,
    token: HANDLE,
    list_out: *mut *mut ITEMIDLIST,
) -> HRESULT {
    let real_fn: FnSHGetKnownFolderIDList =
        unsafe { std::mem::transmute(load_trampoline(&REAL_SH_GET_KNOWN_FOLDER_ID_LIST[LIBRARY])) };
    guard_detour!(
        &IN_SHELL_HOOK,
        unsafe { real_fn(rfid, flags, token, list_out) },
        {
            // SAFETY: the caller's own arguments; the redirect runs only for non-null pointers.
            unsafe {
                let result = real_fn(rfid, flags, token, list_out);
                if rfid.is_null() || list_out.is_null() {
                    return result;
                }
                match redirected_known_folder::<LIBRARY>(rfid, flags, token) {
                    Some(folder) => relocate_item_list("SHGetKnownFolderIDList", &folder, result, list_out),
                    None => result,
                }
            }
        }
    )
}

unsafe extern "system" fn hook_sh_get_folder_location<const LIBRARY: usize>(
    hwnd: HWND,
    csidl: i32,
    token: HANDLE,
    flags: u32,
    list_out: *mut *mut ITEMIDLIST,
) -> HRESULT {
    let real_fn: FnSHGetFolderLocation =
        unsafe { std::mem::transmute(load_trampoline(&REAL_SH_GET_FOLDER_LOCATION[LIBRARY])) };
    guard_detour!(
        &IN_SHELL_HOOK,
        unsafe { real_fn(hwnd, csidl, token, flags, list_out) },
        {
            // SAFETY: the caller's own arguments; the redirect runs only for a non-null pointer.
            unsafe {
                let result = real_fn(hwnd, csidl, token, flags, list_out);
                match redirected_csidl::<LIBRARY>(csidl, token) {
                    Some(folder) if !list_out.is_null() => {
                        relocate_item_list("SHGetFolderLocation", &folder, result, list_out)
                    }
                    _ => result,
                }
            }
        }
    )
}

unsafe extern "system" fn hook_sh_get_special_folder_location<const LIBRARY: usize>(
    hwnd: HWND,
    csidl: i32,
    list_out: *mut *mut ITEMIDLIST,
) -> HRESULT {
    let real_fn: FnSHGetSpecialFolderLocation =
        unsafe { std::mem::transmute(load_trampoline(&REAL_SH_GET_SPECIAL_FOLDER_LOCATION[LIBRARY])) };
    guard_detour!(&IN_SHELL_HOOK, unsafe { real_fn(hwnd, csidl, list_out) }, {
        // SAFETY: the caller's own arguments; the redirect runs only for a non-null pointer.
        unsafe {
            let result = real_fn(hwnd, csidl, list_out);
            match redirected_csidl::<LIBRARY>(csidl, std::ptr::null_mut()) {
                Some(folder) if !list_out.is_null() => {
                    relocate_item_list("SHGetSpecialFolderLocation", &folder, result, list_out)
                }
                _ => result,
            }
        }
    })
}

unsafe extern "system" fn hook_get_user_profile_directory_w(
    token: HANDLE,
    profile_dir: PWSTR,
    size: *mut u32,
) -> BOOL {
    let real_fn: FnGetUserProfileDirectoryW =
        unsafe { std::mem::transmute(load_trampoline(&REAL_GET_USER_PROFILE_DIRECTORY_W)) };
    guard_detour!(&IN_SHELL_HOOK, unsafe { real_fn(token, profile_dir, size) }, {
        if size.is_null() {
            return unsafe { real_fn(token, profile_dir, size) };
        }
        // SAFETY: the caller's buffer and its size cell, which is non-null.
        unsafe {
            fill_sized_buffer(
                &path_to_wide(&crate::paths::init_paths().user_profile),
                profile_dir,
                size,
            )
        }
    })
}

/// Its own implementation in Windows, which does not call the wide form.
unsafe extern "system" fn hook_get_user_profile_directory_a(
    token: HANDLE,
    profile_dir: *mut u8,
    size: *mut u32,
) -> BOOL {
    let real_fn: FnGetUserProfileDirectoryA =
        unsafe { std::mem::transmute(load_trampoline(&REAL_GET_USER_PROFILE_DIRECTORY_A)) };
    guard_detour!(&IN_SHELL_HOOK, unsafe { real_fn(token, profile_dir, size) }, {
        if size.is_null() {
            return unsafe { real_fn(token, profile_dir, size) };
        }
        let home = crate::paths::init_paths().user_profile.to_string_lossy();
        // SAFETY: the caller's buffer and its size cell, which is non-null.
        unsafe { fill_sized_buffer(&to_ansi(&home), profile_dir, size) }
    })
}

/// Copies `text`, terminator included, and reports its length, or the length needed when the
/// buffer is absent or too short.
///
/// # Safety
/// `size` must be valid, and `buffer` null or valid for `*size` characters.
unsafe fn fill_sized_buffer<T: Copy>(text: &[T], buffer: *mut T, size: *mut u32) -> BOOL {
    let needed = text.len() as u32;
    // SAFETY: per the contract; the copy runs only when the buffer holds `needed` characters.
    unsafe {
        let available = std::mem::replace(&mut *size, needed);
        if buffer.is_null() || available < needed {
            // Why: callers tell a short buffer from a real failure by this error.
            SetLastError(ERROR_INSUFFICIENT_BUFFER);
            return FALSE;
        }
        std::ptr::copy_nonoverlapping(text.as_ptr(), buffer, text.len());
    }
    TRUE
}

pub fn init_hooks() {
    let shell32 = crate::host_modules::loaded(windows_sys::core::w!("shell32.dll"));
    let userenv = crate::host_modules::loaded(windows_sys::core::w!("userenv.dll"));

    // Why first: the shell hooks learn the host profile through this hook's trampoline.
    if userenv.is_null() {
        tracing::warn!("userenv.dll unavailable; profile-path and shell-path hooks skipped");
        return;
    }
    hook_export(
        userenv,
        "GetUserProfileDirectoryW",
        &REAL_GET_USER_PROFILE_DIRECTORY_W,
        hook_get_user_profile_directory_w as *mut c_void,
    );
    hook_export(
        userenv,
        "GetUserProfileDirectoryA",
        &REAL_GET_USER_PROFILE_DIRECTORY_A,
        hook_get_user_profile_directory_a as *mut c_void,
    );
    super::environment::init_hooks(userenv);

    let windows_storage = crate::host_modules::loaded(windows_sys::core::w!("windows.storage.dll"));
    hook_folder_functions::<SHELL32>("shell32.dll", shell32);
    hook_folder_functions::<WINDOWS_STORAGE>("windows.storage.dll", windows_storage);
}

fn hook_folder_functions<const LIBRARY: usize>(name: &str, module: HMODULE) {
    if module.is_null() {
        tracing::error!("{name} is not loaded although it is a static import; its folder hooks are skipped");
        return;
    }
    let hooks: [(&str, &AtomicPtr<c_void>, *mut c_void); 8] = [
        (
            "SHGetKnownFolderPath",
            &REAL_SH_GET_KNOWN_FOLDER_PATH[LIBRARY],
            hook_sh_get_known_folder_path::<LIBRARY> as *mut c_void,
        ),
        (
            "SHGetKnownFolderIDList",
            &REAL_SH_GET_KNOWN_FOLDER_ID_LIST[LIBRARY],
            hook_sh_get_known_folder_id_list::<LIBRARY> as *mut c_void,
        ),
        (
            "SHGetFolderPathW",
            &REAL_SH_GET_FOLDER_PATH_W[LIBRARY],
            hook_sh_get_folder_path_w::<LIBRARY> as *mut c_void,
        ),
        (
            "SHGetFolderPathA",
            &REAL_SH_GET_FOLDER_PATH_A[LIBRARY],
            hook_sh_get_folder_path_a::<LIBRARY> as *mut c_void,
        ),
        (
            "SHGetFolderLocation",
            &REAL_SH_GET_FOLDER_LOCATION[LIBRARY],
            hook_sh_get_folder_location::<LIBRARY> as *mut c_void,
        ),
        (
            "SHGetSpecialFolderPathW",
            &REAL_SH_GET_SPECIAL_FOLDER_PATH_W[LIBRARY],
            hook_sh_get_special_folder_path_w::<LIBRARY> as *mut c_void,
        ),
        (
            "SHGetSpecialFolderPathA",
            &REAL_SH_GET_SPECIAL_FOLDER_PATH_A[LIBRARY],
            hook_sh_get_special_folder_path_a::<LIBRARY> as *mut c_void,
        ),
        (
            "SHGetSpecialFolderLocation",
            &REAL_SH_GET_SPECIAL_FOLDER_LOCATION[LIBRARY],
            hook_sh_get_special_folder_location::<LIBRARY> as *mut c_void,
        ),
    ];
    for (api, slot, hook) in hooks {
        hook_export(module, api, slot, hook);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_folders_inside_the_host_profile_move_to_home() {
        let place = |default: &str| {
            portable_folder(
                Path::new(default),
                Path::new(r"C:\Users\Ann"),
                Path::new(r"E:\Portable\Home"),
            )
        };
        let moved = |path: &str| Some(PathBuf::from(path));

        assert_eq!(place(r"C:\Users\Ann"), moved(r"E:\Portable\Home"));
        assert_eq!(
            place(r"c:\users\ann\AppData\LocalLow"),
            moved(r"E:\Portable\Home\AppData\LocalLow")
        );
        assert_eq!(
            place(r"E:\Portable\Home\Desktop"),
            moved(r"E:\Portable\Home\Desktop")
        );
        assert_eq!(place(r"C:\ProgramData"), None);
        assert_eq!(place(r"C:\Users\Public\Documents"), None);
        // A sibling profile whose name merely starts the same is not the user's profile.
        assert_eq!(place(r"C:\Users\Annex\Desktop"), None);
    }
}
