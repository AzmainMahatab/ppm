//! Which installed applications are running, however they were started.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::io;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};

use crate::core::arch::CpuArch;
use crate::core::config::AppManifests;

/// The ids of the applications that have a process running from their own directory.
///
/// # Why by directory
/// An application's first process often ends once it has started another (Firefox, Electron
/// applications), so holding on to the process `ppm` created would report it closed while its
/// window is open. Every process of an installed application runs from its directory.
pub fn running_apps(root: &Path, manifests: &AppManifests) -> Result<BTreeSet<String>> {
    let images = running_images()?;
    Ok(manifests
        .apps
        .iter()
        .filter(|(_, app)| {
            CpuArch::all()
                .iter()
                .filter_map(|&arch| comparable(&app.app_dir_for_arch(root, arch)))
                .any(|directory| images.iter().any(|image| image.starts_with(&directory)))
        })
        .map(|(id, _)| id.clone())
        .collect())
}

/// The one form a path has however it was reached, or `None` when nothing is there.
///
/// Why canonical: Windows names a process's image by the volume's own path, also when the
/// application was started through a mapped or substituted drive.
fn comparable(path: &Path) -> Option<PathBuf> {
    let canonical = path.canonicalize().ok()?;
    let text = canonical.to_string_lossy();
    let plain = match text.strip_prefix(r"\\?\UNC\") {
        Some(share) => format!(r"\\{share}"),
        None => text.strip_prefix(r"\\?\").unwrap_or(&text).to_string(),
    };
    Some(lowercase(&plain))
}

/// Windows compares file names without case, and `Path` does not.
fn lowercase(path: &str) -> PathBuf {
    PathBuf::from(path.to_lowercase())
}

/// The executables of the running processes this user may ask about.
fn running_images() -> Result<Vec<PathBuf>> {
    // SAFETY: creates a snapshot handle, checked below before it is owned.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error()).context("Failed to list the running processes");
    }
    // SAFETY: the snapshot is valid and nothing else owns it.
    let snapshot = unsafe { OwnedHandle::from_raw_handle(snapshot) };

    let mut images = Vec::new();
    // SAFETY: a zeroed PROCESSENTRY32W with its size set is what the first call expects.
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
    // SAFETY: the snapshot handle and the entry both outlive the calls.
    let mut more = unsafe { Process32FirstW(snapshot.as_raw_handle(), &mut entry) };
    while more != 0 {
        images.extend(image_of(entry.th32ProcessID));
        // SAFETY: as above.
        more = unsafe { Process32NextW(snapshot.as_raw_handle(), &mut entry) };
    }
    Ok(images)
}

/// `None` for a process that ended meanwhile or belongs to the system: neither is an
/// application of this root that the user could be running.
fn image_of(process_id: u32) -> Option<PathBuf> {
    // Why this size: the longest path Windows can name, in UTF-16 units.
    const LONGEST_PATH: usize = 32_768;

    // SAFETY: returns null or a handle nothing else owns.
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, process_id) };
    if process.is_null() {
        return None;
    }
    // SAFETY: checked above.
    let process = unsafe { OwnedHandle::from_raw_handle(process) };
    let mut buffer = vec![0u16; LONGEST_PATH];
    let mut length = LONGEST_PATH as u32;
    // SAFETY: `length` is the buffer's capacity on entry and the characters written on return.
    let named = unsafe {
        QueryFullProcessImageNameW(
            process.as_raw_handle(),
            PROCESS_NAME_WIN32,
            buffer.as_mut_ptr(),
            &mut length,
        )
    };
    if named == 0 {
        return None;
    }
    let image = OsString::from_wide(&buffer[..length as usize]);
    let image = image.to_string_lossy();
    // Windows keeps the short names a program was started with. Only those need the file system
    // to be asked, which for every process would be a few hundred files each time.
    // Ex: `C:\Users\RUNNER~1\...` -> `c:\users\runneradmin\...`
    match image.contains('~') {
        true => comparable(Path::new(&*image)),
        false => Some(lowercase(&image)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn an_application_runs_while_a_process_from_its_directory_does() {
        let root = tempfile::tempdir().expect("temp root");
        let manifests: AppManifests = serde_json::from_value(json!({ "apps": {
            "sleeper": {
                "name": "Sleeper", "target_dir": "Sleeper", "executable": "sleeper.exe",
                "version_check": {"type": "github_release", "repo": "o/r"}, "package": {"type": "zip"}
            },
            // Its directory's name continues the other's: a comparison by text would mix them up.
            "sleeper-two": {
                "name": "Sleeper Two", "target_dir": "SleeperTwo", "executable": "sleeper.exe",
                "version_check": {"type": "github_release", "repo": "o/r"}, "package": {"type": "zip"}
            }
        }}))
        .expect("invariant: test manifest is schema-valid");
        let arch = CpuArch::current();
        let system = PathBuf::from(std::env::var_os("SystemRoot").expect("SystemRoot")).join("System32");
        for id in ["sleeper", "sleeper-two"] {
            let directory = manifests.apps[id].app_dir_for_arch(root.path(), arch);
            std::fs::create_dir_all(&directory).expect("app dir");
            std::fs::copy(system.join("PING.EXE"), directory.join("sleeper.exe")).expect("copy ping");
        }

        let mut process = std::process::Command::new(
            manifests.apps["sleeper-two"]
                .app_dir_for_arch(root.path(), arch)
                .join("sleeper.exe"),
        )
        .args(["-n", "60", "127.0.0.1"])
        .stdout(std::process::Stdio::null())
        .spawn()
        .expect("start the copy");
        let running = running_apps(root.path(), &manifests);
        process.kill().expect("stop the copy");
        process.wait().expect("the copy ends");

        assert_eq!(
            running.expect("list"),
            BTreeSet::from(["sleeper-two".to_string()])
        );
        assert_eq!(
            running_apps(root.path(), &manifests).expect("list"),
            BTreeSet::new()
        );
    }
}
