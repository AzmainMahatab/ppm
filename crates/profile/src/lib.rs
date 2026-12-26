//! The user profile an application sees: its folders under `<root>/Home`, and every standard
//! variable that names one of them.
//!
//! # Why its own crate
//! ppm gives these variables to the application it starts, and the engine puts the same ones into
//! the environments Windows builds from the host user's profile.

use std::path::{Component, Path, PathBuf};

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
}

impl<'a> PortableProfile<'a> {
    pub fn new(home: &'a Path) -> Self {
        let local_appdata = home.join("AppData").join("Local");
        Self {
            home,
            roaming_appdata: home.join("AppData").join("Roaming"),
            temp: local_appdata.join("Temp"),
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
            self.home.join("AppData").join("WebViewData"),
            self.home.join("Documents"),
            self.roaming_appdata
                .join(r"Microsoft\Windows\Start Menu\Programs\Startup"),
        ]
    }

    pub fn variables(&self) -> [(&'static str, String); 8] {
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
