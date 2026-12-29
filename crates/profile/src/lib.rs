//! The user profile an application sees: its folders under `Profiles/<id>/Home`, and every
//! variable that names one of them.
//!
//! # Why its own crate
//! ppm gives these variables to the application it starts, and the engine puts the same ones into
//! the environments Windows builds from the host user's profile.

mod badge;
mod namespace;

use std::path::{Component, Path, PathBuf};

pub use badge::{BADGE_VARIABLE, Badge, color_of};
pub use namespace::Namespace;

/// Names the portable root.
pub const ROOT_VARIABLE: &str = "PPM_ROOT";
/// Holds the id of the profile an application runs in.
pub const PROFILE_VARIABLE: &str = "PPM_PROFILE";
/// Names the folder of that profile. The engine keeps everything it saves there.
pub const PROFILE_DIR_VARIABLE: &str = "PPM_PROFILE_DIR";

/// `Profiles/<id>`: everything one profile's applications save.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileFolder(PathBuf);

impl ProfileFolder {
    pub fn new(path: PathBuf) -> Self {
        Self(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    /// The applications' user profile.
    pub fn home(&self) -> PathBuf {
        self.0.join("Home")
    }

    /// The registry, credentials and keys kept off the host.
    pub fn system(&self) -> PathBuf {
        self.0.join("system")
    }

    /// What the applications wrote to the registry.
    pub fn registry_journal(&self) -> PathBuf {
        self.system().join("registry.jsonl")
    }

    /// The commands the profile's applications offer each other.
    pub fn commands(&self) -> PathBuf {
        self.system().join("bin")
    }

    /// What opens the links and files of the profile's applications.
    pub fn openers(&self) -> PathBuf {
        self.system().join("open")
    }
}

/// Variables, in upper case, that name the host user's own folders and have no portable
/// counterpart.
///
/// # Why they are dropped
/// The OneDrive client sets them for the folders it syncs on this PC. An application that finds
/// one saves its files there, which is the host user's cloud storage.
pub const HOST_FOLDER_VARIABLES: [&str; 3] = ["ONEDRIVE", "ONEDRIVECONSUMER", "ONEDRIVECOMMERCIAL"];

pub struct PortableProfile<'a> {
    home: &'a Path,
    local_appdata: PathBuf,
    roaming_appdata: PathBuf,
    temp: PathBuf,
    webview_data: PathBuf,
}

impl<'a> PortableProfile<'a> {
    pub fn new(home: &'a Path) -> Self {
        let local_appdata = home.join("AppData").join("Local");
        Self {
            home,
            roaming_appdata: home.join("AppData").join("Roaming"),
            temp: local_appdata.join("Temp"),
            webview_data: home.join("AppData").join("WebViewData"),
            local_appdata,
        }
    }

    /// The folders that must exist before an application starts.
    ///
    /// # Why the Start menu
    /// Windows makes it for every user, so applications write shortcuts into it without looking.
    /// Microsoft Teams ends at once when it is missing. `Startup` lies inside `Programs`.
    pub fn folders(&self) -> [PathBuf; 5] {
        [
            self.temp.clone(),
            self.roaming_appdata.clone(),
            self.webview_data.clone(),
            self.home.join("Documents"),
            self.roaming_appdata
                .join(r"Microsoft\Windows\Start Menu\Programs\Startup"),
        ]
    }

    /// # Why the WebView2 folder is one of them
    /// It holds the sign-ins of every application that shows web pages through WebView2, and
    /// would otherwise lie beside the program, where all profiles share it.
    pub fn variables(&self) -> [(&'static str, String); 9] {
        let (drive, path) = self.split_at_drive();
        [
            ("USERPROFILE", to_value(self.home)),
            ("HOME", to_value(self.home)),
            ("HOMEDRIVE", drive),
            ("HOMEPATH", path),
            ("LOCALAPPDATA", to_value(&self.local_appdata)),
            ("APPDATA", to_value(&self.roaming_appdata)),
            ("TEMP", to_value(&self.temp)),
            ("TMP", to_value(&self.temp)),
            ("WEBVIEW2_USER_DATA_FOLDER", to_value(&self.webview_data)),
        ]
    }

    /// Splits the profile path into the `%HOMEDRIVE%` and `%HOMEPATH%` pair, which programs join
    /// back together. On a network share the drive part is the share itself.
    ///
    /// # Ex
    /// `E:\Portable\Home` -> (`E:`, `\Portable\Home`)
    fn split_at_drive(&self) -> (String, String) {
        let mut components = self.home.components();
        match components.next() {
            Some(Component::Prefix(prefix)) => (
                prefix.as_os_str().to_string_lossy().into_owned(),
                to_value(components.as_path()),
            ),
            _ => (String::new(), to_value(self.home)),
        }
    }
}

fn to_value(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn home_drive_and_path_join_back_to_the_portable_home() {
        let split = |home: &str| PortableProfile::new(Path::new(home)).split_at_drive();

        assert_eq!(
            split(r"E:\Portable\Home"),
            ("E:".to_string(), r"\Portable\Home".to_string())
        );
        assert_eq!(
            split(r"\\nas\apps\Portable\Home"),
            (r"\\nas\apps".to_string(), r"\Portable\Home".to_string())
        );
    }
}
