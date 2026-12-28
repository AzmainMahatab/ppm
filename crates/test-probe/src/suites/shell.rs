//! Per-user folder boundary verification: every API family an application can ask for a user
//! folder must name the same place under the portable `Home`, and the folder must exist.

use std::path::{Path, PathBuf};
use std::ptr;

use windows_sys::Win32::Foundation::{HANDLE, HWND, S_OK};
use windows_sys::Win32::Storage::FileSystem::GetTempPathW;
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::Win32::UI::Shell::Common::ITEMIDLIST;
use windows_sys::Win32::UI::Shell::{
    CSIDL_APPDATA, CSIDL_COMMON_APPDATA, CSIDL_DESKTOPDIRECTORY, CSIDL_LOCAL_APPDATA, CSIDL_PERSONAL,
    CSIDL_PROFILE, FOLDERID_Desktop, FOLDERID_Documents, FOLDERID_Downloads, FOLDERID_LocalAppData,
    FOLDERID_LocalAppDataLow, FOLDERID_Pictures, FOLDERID_Profile, FOLDERID_ProgramData,
    FOLDERID_RoamingAppData, FOLDERID_SavedGames, SHGetFolderLocation, SHGetFolderPathA, SHGetFolderPathW,
    SHGetKnownFolderIDList, SHGetKnownFolderPath, SHGetPathFromIDListW, SHGetSpecialFolderLocation,
    SHGetSpecialFolderPathA, SHGetSpecialFolderPathW,
};
use windows_sys::core::GUID;

use crate::support::{from_wide_ptr, to_ansi};

mod folder_keys;
mod user_environment;

const MAX_PATH_CHARS: usize = 260;
const NO_WINDOW: HWND = ptr::null_mut();

/// Known folders and their place in a user profile, as Windows documents their defaults.
const KNOWN_FOLDERS: [(&str, GUID, &str); 9] = [
    ("Profile", FOLDERID_Profile, ""),
    ("LocalAppData", FOLDERID_LocalAppData, r"AppData\Local"),
    ("LocalAppDataLow", FOLDERID_LocalAppDataLow, r"AppData\LocalLow"),
    ("RoamingAppData", FOLDERID_RoamingAppData, r"AppData\Roaming"),
    ("Documents", FOLDERID_Documents, "Documents"),
    ("Desktop", FOLDERID_Desktop, "Desktop"),
    ("Downloads", FOLDERID_Downloads, "Downloads"),
    ("Pictures", FOLDERID_Pictures, "Pictures"),
    ("SavedGames", FOLDERID_SavedGames, "Saved Games"),
];

/// The same for the older CSIDL numbers, which have no value for the newer folders.
const CSIDL_FOLDERS: [(&str, u32, &str); 5] = [
    ("PROFILE", CSIDL_PROFILE, ""),
    ("LOCAL_APPDATA", CSIDL_LOCAL_APPDATA, r"AppData\Local"),
    ("APPDATA", CSIDL_APPDATA, r"AppData\Roaming"),
    ("PERSONAL", CSIDL_PERSONAL, "Documents"),
    ("DESKTOPDIRECTORY", CSIDL_DESKTOPDIRECTORY, "Desktop"),
];

pub(crate) fn run() -> Result<(), String> {
    println!("[SUITE 2/6] Shell Paths Boundary...");
    let profile = std::env::var("PPM_PROFILE_DIR").map_err(|error| format!("PPM_PROFILE_DIR: {error}"))?;
    let home = Path::new(&profile).join("Home");
    let of_windows_storage = windows_storage_query()?;

    for (name, id, place) in KNOWN_FOLDERS {
        let expected = folder_under(&home, place);
        expect_folder(
            "SHGetKnownFolderPath",
            name,
            known_folder_path(SHGetKnownFolderPath, &id)?,
            &expected,
        )?;
        expect_folder(
            "SHGetKnownFolderPath of windows.storage.dll",
            name,
            known_folder_path(of_windows_storage, &id)?,
            &expected,
        )?;
        // The desktop's item list is the root of the shell namespace, which has no path.
        if name != "Desktop" {
            let listed =
                path_of_item_list(|list| unsafe { SHGetKnownFolderIDList(&id, 0, ptr::null_mut(), list) })?;
            expect_folder("SHGetKnownFolderIDList", name, listed, &expected)?;
        }
    }
    for (name, csidl, place) in CSIDL_FOLDERS {
        verify_csidl(name, csidl as i32, &folder_under(&home, place))?;
    }
    verify_temporary_folder(&home)?;
    folder_keys::run(&home)?;
    user_environment::run(&home)?;
    verify_machine_folders_stay()?;

    println!("  -> Shell Paths Boundary PASSED!");
    Ok(())
}

type KnownFolderQuery = unsafe extern "system" fn(*const GUID, u32, HANDLE, *mut *mut u16) -> i32;

/// The second copy of the function, which Windows' own components call.
fn windows_storage_query() -> Result<KnownFolderQuery, String> {
    // SAFETY: both names are NUL-terminated; the export has the signature of its shell32 namesake.
    unsafe {
        let library = LoadLibraryW(windows_sys::core::w!("windows.storage.dll"));
        let export = GetProcAddress(library, windows_sys::core::s!("SHGetKnownFolderPath"))
            .ok_or_else(|| format!("windows.storage.dll: {}", std::io::Error::last_os_error()))?;
        Ok(std::mem::transmute::<
            unsafe extern "system" fn() -> isize,
            KnownFolderQuery,
        >(export))
    }
}

fn folder_under(home: &Path, place: &str) -> PathBuf {
    home.join(place).components().collect()
}

/// Requires `actual` to name the existing folder `expected`.
///
/// Why not compare the text: an item list always yields the long form of a name, while the root may
/// have been given in its short form (`RUNNER~1` for `runneradmin`).
fn expect_folder(api: &str, name: &str, actual: String, expected: &Path) -> Result<(), String> {
    let resolved = |path: &Path| {
        path.canonicalize().map_err(|error| {
            format!(
                "{api}({name}) named '{actual}'; resolving '{}': {error}",
                path.display()
            )
        })
    };
    let folder = resolved(expected)?;
    if resolved(Path::new(&actual))? != folder {
        return Err(format!(
            "{api}({name}) named '{actual}' instead of '{}'",
            expected.display()
        ));
    }
    if !folder.is_dir() {
        return Err(format!("{api}({name}) named '{actual}', which is not a folder"));
    }
    println!("  -> {api}({name}): '{actual}'");
    Ok(())
}

fn known_folder_path(query: KnownFolderQuery, id: &GUID) -> Result<String, String> {
    let mut path_out: *mut u16 = ptr::null_mut();
    // SAFETY: `path_out` receives a CoTaskMem string that is read and then freed here.
    unsafe {
        let hr = query(id, 0, ptr::null_mut(), &mut path_out);
        if hr != S_OK || path_out.is_null() {
            return Err(format!("SHGetKnownFolderPath failed with HRESULT 0x{hr:08X}"));
        }
        let path = from_wide_ptr(path_out);
        CoTaskMemFree(path_out.cast());
        Ok(path)
    }
}

/// Runs `query`, which fills an item list, and returns the file-system path the list names.
fn path_of_item_list(query: impl FnOnce(*mut *mut ITEMIDLIST) -> i32) -> Result<String, String> {
    let mut list: *mut ITEMIDLIST = ptr::null_mut();
    let hr = query(&mut list);
    if hr != S_OK || list.is_null() {
        return Err(format!("the item list query failed with HRESULT 0x{hr:08X}"));
    }
    let mut buffer = [0u16; MAX_PATH_CHARS];
    // SAFETY: `list` is a live shell allocation freed here; the buffer has the documented size.
    unsafe {
        let named = SHGetPathFromIDListW(list, buffer.as_mut_ptr());
        CoTaskMemFree(list.cast());
        if named == 0 {
            return Err("the item list names no file-system path".to_string());
        }
        Ok(from_wide_ptr(buffer.as_ptr()))
    }
}

fn verify_csidl(name: &str, csidl: i32, expected: &Path) -> Result<(), String> {
    let mut wide = [0u16; MAX_PATH_CHARS];
    let mut ansi = [0u8; MAX_PATH_CHARS];
    // SAFETY: every buffer has the MAX_PATH size these APIs document, and is NUL-terminated by a
    // successful call.
    unsafe {
        let hr = SHGetFolderPathW(NO_WINDOW, csidl, ptr::null_mut(), 0, wide.as_mut_ptr());
        if hr != S_OK {
            return Err(format!("SHGetFolderPathW({name}) failed: 0x{hr:08X}"));
        }
        expect_folder("SHGetFolderPathW", name, from_wide_ptr(wide.as_ptr()), expected)?;

        if SHGetSpecialFolderPathW(NO_WINDOW, wide.as_mut_ptr(), csidl, 0) == 0 {
            return Err(format!("SHGetSpecialFolderPathW({name}) failed"));
        }
        expect_folder(
            "SHGetSpecialFolderPathW",
            name,
            from_wide_ptr(wide.as_ptr()),
            expected,
        )?;

        let hr = SHGetFolderPathA(NO_WINDOW, csidl, ptr::null_mut(), 0, ansi.as_mut_ptr());
        if hr != S_OK {
            return Err(format!("SHGetFolderPathA({name}) failed: 0x{hr:08X}"));
        }
        expect_ansi("SHGetFolderPathA", name, &ansi, expected)?;
        if SHGetSpecialFolderPathA(NO_WINDOW, ansi.as_mut_ptr(), csidl, 0) == 0 {
            return Err(format!("SHGetSpecialFolderPathA({name}) failed"));
        }
        expect_ansi("SHGetSpecialFolderPathA", name, &ansi, expected)?;
    }

    let located =
        path_of_item_list(|list| unsafe { SHGetFolderLocation(NO_WINDOW, csidl, ptr::null_mut(), 0, list) })?;
    expect_folder("SHGetFolderLocation", name, located, expected)?;
    let located = path_of_item_list(|list| unsafe { SHGetSpecialFolderLocation(NO_WINDOW, csidl, list) })?;
    expect_folder("SHGetSpecialFolderLocation", name, located, expected)
}

fn expect_ansi(api: &str, name: &str, actual: &[u8], expected: &Path) -> Result<(), String> {
    let Some(expected_ansi) = to_ansi(&expected.to_string_lossy()) else {
        println!("  -> {api}({name}): skipped, the root path has no exact ANSI form");
        return Ok(());
    };
    if !actual.starts_with(&expected_ansi) {
        return Err(format!("{api}({name}) did not name '{}'", expected.display()));
    }
    println!("  -> {api}({name}): '{}'", expected.display());
    Ok(())
}

fn verify_temporary_folder(home: &Path) -> Result<(), String> {
    let mut buffer = [0u16; MAX_PATH_CHARS + 1];
    // SAFETY: the buffer has the length passed, the documented maximum for this API.
    let length = unsafe { GetTempPathW(buffer.len() as u32, buffer.as_mut_ptr()) };
    if length == 0 {
        return Err(format!("GetTempPathW: {}", std::io::Error::last_os_error()));
    }
    // SAFETY: a successful call leaves a NUL-terminated path.
    let path = unsafe { from_wide_ptr(buffer.as_ptr()) };
    let expected = home.join(r"AppData\Local\Temp");
    expect_folder(
        "GetTempPathW",
        "Temp",
        path.trim_end_matches('\\').to_string(),
        &expected,
    )
}

/// Folders shared by every user of the PC are not part of the profile and keep their host path.
fn verify_machine_folders_stay() -> Result<(), String> {
    let machine = std::env::var("ProgramData").map_err(|error| format!("ProgramData: {error}"))?;
    let machine = Path::new(&machine);
    expect_folder(
        "SHGetKnownFolderPath",
        "ProgramData",
        known_folder_path(SHGetKnownFolderPath, &FOLDERID_ProgramData)?,
        machine,
    )?;
    verify_csidl("COMMON_APPDATA", CSIDL_COMMON_APPDATA as i32, machine)
}
