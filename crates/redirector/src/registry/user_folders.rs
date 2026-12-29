//! The registry's record of the user's folders, answered for the portable profile.
//!
//! # Why
//! Windows' own components find a user folder without the shell's functions: `profapi.dll`, which
//! has no documented interface, reads these keys. The spell checker and the sign-in cache asked it
//! and wrote into the host profile. Applications read the keys directly as well.
//!
//! # Why beneath the overlay and not in it
//! The answers name the portable root, whose path changes with the drive. They are worked out in
//! each process and never recorded; a value the application writes itself shadows them.

use crate::locks::LazyLock;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_USERS, KEY_QUERY_VALUE, REG_EXPAND_SZ, REG_SZ, RegCloseKey, RegEnumValueW,
    RegOpenKeyExW,
};

use super::hooks::asking_host;
use crate::shell::folders;
use crate::winstr::{path_to_wide, to_wide};
use registry_overlay::{SerializedKey, SerializedValue, normalize_key, normalize_val_name};

/// Folder paths that begin with the profile's variable. Ex: `%USERPROFILE%\AppData\Roaming`
const USER_SHELL_FOLDERS: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders";

/// The same folders with the variable resolved, kept for older applications.
const SHELL_FOLDERS: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders";

/// The profile Windows keeps for no particular user, whose folders stand at their default places.
const DEFAULT_PROFILE: &str = ".DEFAULT";

const PROFILE_VARIABLE: &str = r"%USERPROFILE%\";

/// A registry value name holds at most 16,383 characters, and a terminator follows it.
const MAX_VALUE_NAME_CHARS: usize = 16_384;

/// A path holds at most 32,767 characters, and a terminator follows it.
const MAX_PATH_CHARS: usize = 32_768;

struct FolderValue {
    name: String,
    val_type: u32,
    text: String,
}

/// The two keys, by their overlay names.
static PORTABLE_KEYS: LazyLock<[(String, LazyLock<SerializedKey>); 2]> = LazyLock::new(|| {
    [
        (
            overlay_name(USER_SHELL_FOLDERS),
            LazyLock::new(|| portable_values(USER_SHELL_FOLDERS)),
        ),
        (
            overlay_name(SHELL_FOLDERS),
            LazyLock::new(|| portable_values(SHELL_FOLDERS)),
        ),
    ]
});

fn overlay_name(key: &str) -> String {
    normalize_key(&format!(r"HKCU\{key}"))
}

/// The values standing in for those of the key `name`, when it is one of the two.
pub(super) fn portable_key(name: &str) -> Option<&'static SerializedKey> {
    let (_, values) = PORTABLE_KEYS.iter().find(|(key, _)| key == name)?;
    Some(values)
}

/// Every folder value the host user has under `key`, naming the same folder of the portable profile.
fn portable_values(key: &str) -> SerializedKey {
    let _guard = asking_host();
    let home = &crate::paths::init_paths().user_profile;
    let defaults: HashMap<String, String> =
        read_values(HKEY_USERS, &format!(r"{DEFAULT_PROFILE}\{USER_SHELL_FOLDERS}"))
            .into_iter()
            .map(|value| (normalize_val_name(&value.name), value.text))
            .collect();

    let values = read_values(HKEY_CURRENT_USER, key)
        .into_iter()
        .filter_map(|value| {
            let name = normalize_val_name(&value.name);
            let default = defaults.get(&name).map(String::as_str);
            let folder = portable_folder(&value.text, default, home, folders::redirect)?;
            Some((name, serialized(value, &folder)))
        })
        .collect();
    SerializedKey {
        values,
        ..SerializedKey::default()
    }
}

/// Where the folder the host has at `host` belongs, or `None` for text that names no folder of the
/// user's profile.
///
/// The default place wins, because where the host user moved a folder is a fact about the host.
fn portable_folder(
    host: &str,
    default: Option<&str>,
    home: &Path,
    redirect: impl Fn(&Path) -> Option<PathBuf>,
) -> Option<PathBuf> {
    [default, Some(host)]
        .into_iter()
        .flatten()
        .find_map(below_profile)
        .map(|tail| home.join(tail))
        .or_else(|| redirect(Path::new(host)))
}

/// # Ex
/// `%USERPROFILE%\AppData\Roaming` -> `AppData\Roaming`
fn below_profile(text: &str) -> Option<&str> {
    let head = text.get(..PROFILE_VARIABLE.len())?;
    head.eq_ignore_ascii_case(PROFILE_VARIABLE)
        .then(|| &text[PROFILE_VARIABLE.len()..])
}

fn serialized(value: FolderValue, folder: &Path) -> SerializedValue {
    let bytes: Vec<u8> = path_to_wide(folder)
        .into_iter()
        .flat_map(u16::to_le_bytes)
        .collect();
    SerializedValue {
        val_type: value.val_type,
        data_hex: hex::encode(bytes),
        display_name: Some(value.name),
    }
}

/// The text values of a host key; none when the key does not exist.
fn read_values(hive: HKEY, path: &str) -> Vec<FolderValue> {
    let mut key: HKEY = std::ptr::null_mut();
    // SAFETY: the path is NUL-terminated and `key` receives an open key, closed below.
    let opened = unsafe { RegOpenKeyExW(hive, to_wide(path).as_ptr(), 0, KEY_QUERY_VALUE, &mut key) };
    if opened != ERROR_SUCCESS {
        tracing::debug!("no user folders under '{path}': error {opened}");
        return Vec::new();
    }
    let mut name = vec![0u16; MAX_VALUE_NAME_CHARS];
    let mut data = vec![0u16; MAX_PATH_CHARS];
    let mut values = Vec::new();
    for index in 0.. {
        let mut name_chars = name.len() as u32;
        let mut data_bytes = size_of_val(data.as_slice()) as u32;
        let mut val_type = 0u32;
        // SAFETY: both buffers are valid for the sizes passed, in the units the API documents.
        let status = unsafe {
            RegEnumValueW(
                key,
                index,
                name.as_mut_ptr(),
                &mut name_chars,
                std::ptr::null(),
                &mut val_type,
                data.as_mut_ptr().cast(),
                &mut data_bytes,
            )
        };
        if status != ERROR_SUCCESS {
            break;
        }
        if !matches!(val_type, REG_SZ | REG_EXPAND_SZ) {
            continue;
        }
        let text = &data[..data_bytes as usize / size_of::<u16>()];
        values.push(FolderValue {
            name: String::from_utf16_lossy(&name[..name_chars as usize]),
            val_type,
            text: String::from_utf16_lossy(text).trim_end_matches('\0').to_string(),
        });
    }
    // SAFETY: `key` was opened above and is closed once.
    unsafe { RegCloseKey(key) };
    values
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_folder_value_names_the_same_folder_of_the_portable_profile() {
        let home = Path::new(r"E:\portable\Home");
        let in_host_profile = |path: &Path| {
            let tail = path.strip_prefix(r"C:\Users\ann").ok()?;
            Some(home.join(tail))
        };
        let folder = |host: &str, default: Option<&str>| {
            portable_folder(host, default, home, in_host_profile).map(|path| path.display().to_string())
        };
        let roaming = Some(r"E:\portable\Home\AppData\Roaming".to_string());

        assert_eq!(folder(r"%USERPROFILE%\AppData\Roaming", None), roaming);
        assert_eq!(folder(r"C:\Users\ann\AppData\Roaming", None), roaming);
        // A folder the host user moved to another drive stands at its default place.
        assert_eq!(
            folder(r"D:\Downloads", Some(r"%userprofile%\Downloads")).as_deref(),
            Some(r"E:\portable\Home\Downloads")
        );
        // The key also carries a notice to programmers, and may name folders outside the profile.
        assert_eq!(
            folder(
                "Use the SHGetFolderPath or SHGetKnownFolderPath function instead",
                None
            ),
            None
        );
        assert_eq!(folder(r"D:\Shared", None), None);
    }
}
