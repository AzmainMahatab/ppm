//! One name per registry key, whichever way an application reached it.
//!
//! # Why
//! The overlay addresses keys by path, while Windows offers several paths to the same key and
//! several ways to open one that this engine does not intercept. Two names for one key would file
//! an application's settings where its next read does not look.

use crate::locks::LazyLock;
use std::ffi::c_void;

use windows_sys::Wdk::System::Registry::{KeyNameInformation, NtQueryKey};
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::Registry::{HKEY, KEY_READ, RegCloseKey, RegOpenCurrentUser};

const CLASSES_OF_USER: &str = r"HKCU\Software\Classes";

/// The security identifier naming the current user's hive under `HKEY_USERS`.
///
/// `None` when Windows cannot name the hive; its two spellings then stay apart.
static USER_SID: LazyLock<Option<String>> = LazyLock::new(|| {
    let mut hive: HKEY = std::ptr::null_mut();
    // SAFETY: `hive` receives an open key on success, which is closed after its name is read.
    let name = unsafe {
        if RegOpenCurrentUser(KEY_READ, &mut hive) != 0 {
            None
        } else {
            let name = native_name(hive.cast());
            RegCloseKey(hive);
            name
        }
    };
    let sid = name.and_then(|name| Some(strip_prefix_ignoring_case(&name, r"\REGISTRY\USER\")?.to_string()));
    if sid.is_none() {
        tracing::error!(
            "the current user's hive has no name; settings written through HKEY_USERS stay apart"
        );
    }
    sid
});

/// The canonical path of `path`: the current user's hive under `HKEY_USERS` is `HKCU`.
///
/// # Why
/// The identifier differs between PCs, so settings filed under it would be lost on the next one.
///
/// # Ex
/// `HKU\S-1-5-21-…-1001\Software\App` -> `HKCU\Software\App`;
/// `HKU\S-1-5-21-…-1001_Classes\.txt` -> `HKCU\Software\Classes\.txt`
pub(crate) fn canonical(path: String) -> String {
    match USER_SID.as_deref() {
        Some(sid) => canonical_for(path, sid),
        None => path,
    }
}

fn canonical_for(path: String, sid: &str) -> String {
    let Some(below_users) = strip_prefix_ignoring_case(&path, r"HKU\") else {
        return path;
    };
    let (hive, rest) = below_users.split_once('\\').unwrap_or((below_users, ""));
    let base = if hive.eq_ignore_ascii_case(sid) {
        "HKCU"
    } else if strip_prefix_ignoring_case(hive, sid)
        .is_some_and(|suffix| suffix.eq_ignore_ascii_case("_Classes"))
    {
        CLASSES_OF_USER
    } else {
        return path;
    };
    match rest {
        "" => base.to_string(),
        _ => format!(r"{base}\{rest}"),
    }
}

/// The canonical path of a key the engine did not see being opened, asked from Windows.
///
/// `None` when the handle is not a key, or names a key outside the machine and user hives: a hive
/// file an application loaded for itself (`\REGISTRY\A\…`) has no place in the overlay.
pub(crate) fn of_handle(key: HANDLE) -> Option<String> {
    of_native_path(&native_name(key)?)
}

/// Whether the key belongs to a hive file loaded with `RegLoadAppKey`, which only the processes that
/// load the file can reach.
pub(crate) fn is_of_own_hive(key: HANDLE) -> bool {
    native_name(key).is_some_and(|name| strip_prefix_ignoring_case(&name, r"\REGISTRY\A\").is_some())
}

/// The canonical path of a key by the name the kernel uses. Ex: `\REGISTRY\MACHINE\SOFTWARE`
pub(crate) fn of_native_path(native: &str) -> Option<String> {
    let path = path_of_native(native);
    if path.is_none() {
        tracing::debug!("no overlay path for the registry key '{native}'");
    }
    path.map(canonical)
}

/// # Ex
/// `\REGISTRY\MACHINE\SOFTWARE\App` -> `HKLM\SOFTWARE\App`; `\REGISTRY\A\{…}` -> none
fn path_of_native(native: &str) -> Option<String> {
    let (hive, rest) = [(r"\REGISTRY\MACHINE", "HKLM"), (r"\REGISTRY\USER", "HKU")]
        .into_iter()
        .find_map(|(prefix, hive)| Some((hive, strip_prefix_ignoring_case(native, prefix)?)))?;
    match rest.strip_prefix('\\') {
        Some(below) => Some(format!(r"{hive}\{}", without_redirected_view(below))),
        None => rest.is_empty().then(|| hive.to_string()),
    }
}

/// The kernel's name of a key by its canonical path. Ex: `HKLM\SOFTWARE\App` ->
/// `\REGISTRY\MACHINE\SOFTWARE\App`
pub(crate) fn to_native(path: &str) -> String {
    let (hive, rest) = path.split_once('\\').unwrap_or((path, ""));
    let base = match (hive, USER_SID.as_deref()) {
        ("HKCU", Some(sid)) => format!(r"\REGISTRY\USER\{sid}"),
        ("HKCR", _) => r"\REGISTRY\MACHINE\SOFTWARE\Classes".to_string(),
        ("HKLM", _) => r"\REGISTRY\MACHINE".to_string(),
        ("HKU", _) => r"\REGISTRY\USER".to_string(),
        _ => format!(r"\REGISTRY\{hive}"),
    };
    match rest {
        "" => base,
        _ => format!(r"{base}\{rest}"),
    }
}

/// The places Windows merges into `path` when it lies under `HKEY_CLASSES_ROOT`, the winning one
/// first: what the user registered, then what the PC did.
pub(crate) fn merged_classes(path: &str) -> Option<[String; 2]> {
    let below = strip_prefix_ignoring_case(path, r"HKCR\")?;
    Some([
        format!(r"{CLASSES_OF_USER}\{below}"),
        format!(r"HKLM\SOFTWARE\Classes\{below}"),
    ])
}

/// Removes the `WOW6432Node` segment Windows inserts into the name of a 32-bit process's keys.
///
/// Why: the application names the key without it, and that name is the overlay's.
#[cfg(target_pointer_width = "32")]
fn without_redirected_view(path: &str) -> String {
    path.split('\\')
        .filter(|segment| !segment.eq_ignore_ascii_case("WOW6432Node"))
        .collect::<Vec<_>>()
        .join("\\")
}

#[cfg(not(target_pointer_width = "32"))]
fn without_redirected_view(path: &str) -> &str {
    path
}

/// The kernel's name for an open key. Ex: `\REGISTRY\USER\S-1-5-21-…-1001\Software`
fn native_name(key: HANDLE) -> Option<String> {
    // Why: KEY_NAME_INFORMATION is a byte count followed by the name, and a key's full path is far
    //      shorter than the 32,767 characters a kernel string can hold, so one retry at the size
    //      Windows reports covers the rest.
    let mut buffer = vec![0u32; 256];
    for _ in 0..2 {
        let mut needed = 0u32;
        let capacity = u32::try_from(buffer.len() * size_of::<u32>()).ok()?;
        // SAFETY: the buffer is valid for `capacity` bytes and aligned for the structure's `u32`;
        // an invalid handle is reported through the status.
        let status = unsafe {
            NtQueryKey(
                key,
                KeyNameInformation,
                buffer.as_mut_ptr().cast::<c_void>(),
                capacity,
                &mut needed,
            )
        };
        if status >= 0 {
            let name_bytes = buffer[0] as usize;
            let units = buffer[1..]
                .iter()
                .flat_map(|pair| [*pair as u16, (*pair >> 16) as u16])
                .take(name_bytes / size_of::<u16>())
                .collect::<Vec<_>>();
            return String::from_utf16(&units).ok();
        }
        if needed <= capacity {
            return None;
        }
        buffer.resize((needed as usize).div_ceil(size_of::<u32>()), 0);
    }
    None
}

fn strip_prefix_ignoring_case<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let head = text.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix).then(|| &text[prefix.len()..])
}

#[cfg(test)]
mod tests {
    use super::*;

    const SID: &str = "S-1-5-21-1-2-3-1001";

    #[test]
    fn the_current_users_hive_has_one_name() {
        let canonical = |path: &str| canonical_for(path.to_string(), SID);

        assert_eq!(
            canonical(r"HKU\S-1-5-21-1-2-3-1001\Software\App"),
            r"HKCU\Software\App"
        );
        assert_eq!(canonical(r"hku\s-1-5-21-1-2-3-1001"), "HKCU");
        assert_eq!(
            canonical(r"HKU\S-1-5-21-1-2-3-1001_Classes\.txt"),
            r"HKCU\Software\Classes\.txt"
        );
        // Another user's hive, and one whose identifier only starts the same way, stay as they are.
        for other in [
            r"HKU\.DEFAULT\Software",
            r"HKU\S-1-5-21-1-2-3-10015\Software",
            r"HKLM\Software",
            "HKU",
        ] {
            assert_eq!(canonical(other), other);
        }
    }

    #[test]
    fn kernel_names_map_to_the_hives_applications_use() {
        let path = |native: &str| path_of_native(native);

        assert_eq!(
            path(r"\REGISTRY\MACHINE\SOFTWARE\App").as_deref(),
            Some(r"HKLM\SOFTWARE\App")
        );
        assert_eq!(path(r"\Registry\User\.DEFAULT").as_deref(), Some(r"HKU\.DEFAULT"));
        assert_eq!(path(r"\REGISTRY\MACHINE").as_deref(), Some("HKLM"));
        // A hive file the application loaded for itself, and a name that only starts like a hive.
        assert_eq!(path(r"\REGISTRY\A\{0b5f7d0e}\Software"), None);
        assert_eq!(path(r"\REGISTRY\USERS"), None);
    }

    #[test]
    fn windows_names_an_open_key() {
        let mut key: HKEY = std::ptr::null_mut();
        // SAFETY: `key` receives an open key, closed after the check.
        unsafe {
            assert_eq!(RegOpenCurrentUser(KEY_READ, &mut key), 0);
            assert_eq!(of_handle(key.cast()).as_deref(), Some("HKCU"));
            RegCloseKey(key);
        }
        assert_eq!(of_handle(std::ptr::null_mut()), None);
    }
}
