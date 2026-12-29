use crate::core::arch::CpuArch;
use crate::core::config::{AppDefinition, AppManifests};
use crate::core::profiles::{ProfileId, Profiles};
use crate::engine::runner::start_app;
use crate::package::pe_info::is_console_executable;
use anyhow::{Context, Result, bail};
use std::fs;
use std::path::Path;

/// How a launcher starts its application.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaunchStyle {
    /// `start` the application and let the launcher's console close: right for a GUI
    /// application, which has no output to show and whose exit code nobody waits for.
    Detached,
    /// Run the application in the launcher's console and exit with its exit code: right for a
    /// console application, whose output belongs in that console and whose exit code a calling
    /// script reads.
    Attached,
}

impl LaunchStyle {
    const ALL: [Self; 2] = [Self::Detached, Self::Attached];
}

/// A batch file in the root that starts one application in one profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Launcher<'a> {
    app_id: &'a str,
    /// `None` for whichever profile is the default when it runs.
    profile: Option<&'a str>,
}

impl<'a> Launcher<'a> {
    /// The application's launcher for `profile` of `profiles`.
    fn new(app_id: &'a str, profile: &'a ProfileId, profiles: &Profiles) -> Self {
        let is_default = profiles.default_profile().0 == profile;
        Self {
            app_id,
            profile: (!is_default).then_some(profile.as_str()),
        }
    }

    /// Ex: `firefox.bat`, and `firefox@work.bat` for a profile that is not the default. An id has
    /// no `@`.
    fn file_name(&self) -> String {
        match self.profile {
            None => format!("{}.bat", self.app_id),
            Some(profile) => format!("{}@{profile}.bat", self.app_id),
        }
    }

    fn from_file_name(name: &'a str) -> Option<Self> {
        let stem = name.strip_suffix(".bat")?;
        Some(match stem.split_once('@') {
            None => Self {
                app_id: stem,
                profile: None,
            },
            Some((app_id, profile)) => Self {
                app_id,
                profile: Some(profile),
            },
        })
    }

    /// # Why CRLF
    /// cmd.exe reads batch files in CRLF line units; with bare LF it can mis-parse lines that
    /// follow a parenthesized block, which this script has.
    fn script(&self, style: LaunchStyle) -> String {
        let command = match self.profile {
            None => format!("run {}", self.app_id),
            Some(profile) => format!("run -p {profile} {}", self.app_id),
        };
        let run = match style {
            LaunchStyle::Detached => format!("start \"\" \"%PPM_EXE%\" {command} %*"),
            LaunchStyle::Attached => format!("\"%PPM_EXE%\" {command} %*\r\nexit /b %ERRORLEVEL%"),
        };
        format!(
            "@echo off\r\n\
             setlocal\r\n\
             set \"PPM_EXE=%~dp0ppm.exe\"\r\n\
             if not exist \"%PPM_EXE%\" (\r\n\
             \x20   echo [ERROR] ppm.exe not found beside this launcher: %~dp0\r\n\
             \x20   pause\r\n\
             \x20   exit /b 1\r\n\
             )\r\n\
             {run}\r\n"
        )
    }

    fn write(&self, root: &Path, app: &AppDefinition) -> Result<String> {
        let name = self.file_name();
        let path = root.join(&name);
        fs::write(&path, self.script(launch_style(root, app)))
            .with_context(|| format!("Failed to write launcher '{}'", path.display()))?;
        Ok(name)
    }

    /// Removes the launcher, returning whether it was there.
    ///
    /// # Why only an exact match is removed
    /// The launcher lives in the root beside anything else the user keeps there. A `.bat` file of
    /// the same name that is not byte-for-byte what `ppm` writes is the user's, not ours, and is
    /// left untouched.
    fn remove(&self, root: &Path) -> Result<bool> {
        let path = root.join(self.file_name());
        let contents = fs::read(&path).with_context(|| format!("Failed to read '{}'", path.display()))?;
        let is_generated = LaunchStyle::ALL
            .iter()
            .any(|&style| contents == self.script(style).as_bytes());
        if is_generated {
            fs::remove_file(&path).with_context(|| format!("Failed to remove '{}'", path.display()))?;
        }
        Ok(is_generated)
    }
}

/// Opens an installed application in `profile`, or the default one, from a program that has no
/// console of its own.
///
/// A console application opens in a new terminal through its launcher, and the terminal stays when
/// the application ends: a command such as `gh` prints and exits, and its output would vanish
/// with the window.
pub fn open(root: &Path, profile: Option<&ProfileId>, app_id: &str, app: &AppDefinition) -> Result<()> {
    match launch_style(root, app) {
        LaunchStyle::Detached => start_app(
            root,
            profile.map(ProfileId::as_str),
            app_id,
            &[],
            LaunchStyle::Detached,
        )
        .map(drop),
        LaunchStyle::Attached => {
            let launcher = match profile {
                None => Launcher {
                    app_id,
                    profile: None,
                },
                Some(profile) => Launcher::new(app_id, profile, &Profiles::read(root)?),
            };
            let launcher = root.join(launcher.write(root, app)?);
            open_terminal(root, &launcher)
                .with_context(|| format!("Failed to open a terminal for '{}'", app.name))
        }
    }
}

/// Runs a batch file in a terminal of its own.
///
/// # Why through the shell
/// `std::process::Command` hands a child this program's own standard handles. Where those lead
/// somewhere, as when the window was started from a script, the application would write there and
/// its terminal stay empty. The shell passes none on.
fn open_terminal(root: &Path, launcher: &Path) -> std::io::Result<()> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    use windows_sys::core::w;

    // "If the function succeeds, it returns a value greater than 32" (ShellExecuteW).
    const LAST_FAILURE: usize = 32;

    let wide = |text: &OsStr| text.encode_wide().chain([0]).collect::<Vec<u16>>();
    // Why the doubled quotes: cmd removes the outer pair, and the inner one keeps a path with
    //      spaces together.
    let mut arguments = std::ffi::OsString::from("/k \"\"");
    arguments.push(launcher);
    arguments.push("\"\"");
    let (arguments, directory) = (wide(&arguments), wide(root.as_os_str()));
    // SAFETY: every string is NUL-terminated and outlives the call.
    let result = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            w!("open"),
            w!("cmd.exe"),
            arguments.as_ptr(),
            directory.as_ptr(),
            SW_SHOWNORMAL,
        )
    };
    match result as usize > LAST_FAILURE {
        true => Ok(()),
        false => Err(std::io::Error::last_os_error()),
    }
}

/// The style an installed application's launcher needs, from its executable's PE subsystem.
///
/// An executable whose headers cannot be read is launched detached - the style every launcher
/// used before styles existed - and the cause is logged.
fn launch_style(root: &Path, app: &AppDefinition) -> LaunchStyle {
    let Some(exe) = CpuArch::all()
        .iter()
        .filter_map(|&arch| app.executable_for_arch(root, arch))
        .find(|exe| exe.is_file())
    else {
        return LaunchStyle::Detached;
    };
    match is_console_executable(&exe) {
        Ok(true) => LaunchStyle::Attached,
        Ok(false) => LaunchStyle::Detached,
        Err(error) => {
            tracing::warn!("{error:#}; its launcher starts it detached");
            LaunchStyle::Detached
        }
    }
}

/// Writes one application's launcher for `profile`, or the default one, and returns its file name.
pub fn write_launcher(
    root: &Path,
    profile: Option<&str>,
    app_id: &str,
    app: &AppDefinition,
) -> Result<String> {
    let profiles = Profiles::read(root)?;
    let (id, profile) = profiles.select(profile)?;
    if !profile.uses(app_id) {
        bail!("'{app_id}' is not in the profile '{id}'. Run 'ppm install -p {id} {app_id}' first");
    }
    Launcher::new(app_id, id, &profiles).write(root, app)
}

/// Brings the root's launchers in line with what is installed: one for every installed application
/// of every profile, and no other among those ppm generated.
pub fn generate_launchers(root: &Path, manifests: &AppManifests) -> Result<Vec<String>> {
    let profiles = Profiles::read(root)?;
    let wanted = wanted_launchers(root, manifests, &profiles);
    remove_stale(root, &wanted)?;
    wanted
        .iter()
        .map(|launcher| launcher.write(root, &manifests.apps[launcher.app_id]))
        .collect()
}

/// Removes the launchers ppm generated for what a profile no longer uses or is not installed.
pub fn remove_stale_launchers(root: &Path, manifests: &AppManifests) -> Result<()> {
    let profiles = Profiles::read(root)?;
    remove_stale(root, &wanted_launchers(root, manifests, &profiles))
}

fn wanted_launchers<'a>(root: &Path, manifests: &AppManifests, profiles: &'a Profiles) -> Vec<Launcher<'a>> {
    let is_startable = |app_id: &str| {
        manifests
            .apps
            .get(app_id)
            .is_some_and(|app| app.executable.is_some() && app.is_installed_any_arch(root))
    };
    profiles
        .profiles
        .iter()
        .flat_map(|(id, profile)| {
            profile
                .apps
                .iter()
                .filter(|app_id| is_startable(app_id))
                .map(|app_id| Launcher::new(app_id, id, profiles))
        })
        .collect()
}

fn remove_stale(root: &Path, wanted: &[Launcher<'_>]) -> Result<()> {
    let unreadable = || format!("Failed to read '{}'", root.display());
    for entry in fs::read_dir(root).with_context(unreadable)? {
        let name = entry.with_context(unreadable)?.file_name();
        let stale = name
            .to_str()
            .and_then(Launcher::from_file_name)
            .filter(|found| !wanted.contains(found));
        if let Some(launcher) = stale
            && launcher.remove(root)?
        {
            tracing::info!(
                "✓ Removed launcher {}: it has nothing to start",
                launcher.file_name()
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn manifest(executable: &str) -> AppManifests {
        serde_json::from_value(json!({ "apps": { "tool": {
            "name": "Tool",
            "target_dir": "Tool",
            "executable": executable,
            "version_check": {"type": "github_release", "repo": "o/r"},
            "package": {"type": "zip"}
        }}}))
        .expect("invariant: test manifest is schema-valid")
    }

    const GUI: u16 = 2;
    const CONSOLE: u16 = 3;

    /// A root whose `profiles` all use the tool. The first is the default.
    fn root_with(profiles: &[&str]) -> tempfile::TempDir {
        let root = tempfile::tempdir().expect("root");
        set_profiles(root.path(), profiles);
        root
    }

    fn set_profiles(root: &Path, profiles: &[&str]) {
        let entries: serde_json::Map<String, serde_json::Value> = profiles
            .iter()
            .map(|id| (id.to_string(), json!({"apps": ["tool"]})))
            .collect();
        fs::create_dir_all(root.join(".ppm")).expect(".ppm");
        fs::write(
            root.join(".ppm/profiles.json"),
            json!({"default": profiles[0], "profiles": entries}).to_string(),
        )
        .expect("profiles.json");
    }

    /// Installs, as the manifest's x64 tool, an executable of the given PE subsystem.
    fn install(root: &Path, subsystem: u16) {
        let dir = root.join("Apps").join("x64").join("Tool");
        fs::create_dir_all(&dir).unwrap();
        crate::package::pe_info::write_test_executable(&dir.join("tool.exe"), subsystem);
    }

    #[test]
    fn a_console_tool_runs_attached_and_returns_its_exit_code() {
        let root = root_with(&["main"]);
        install(root.path(), CONSOLE);

        let manifests = manifest("tool.exe");
        assert_eq!(
            generate_launchers(root.path(), &manifests).unwrap(),
            vec!["tool.bat"]
        );

        let script = fs::read_to_string(root.path().join("tool.bat")).unwrap();
        assert!(
            script.contains("\r\n\"%PPM_EXE%\" run tool %*\r\nexit /b %ERRORLEVEL%\r\n"),
            "{script}"
        );
        assert!(!script.contains("start "), "{script}");
        assert!(
            !script.replace("\r\n", "").contains('\n'),
            "every line ends in CRLF"
        );
    }

    #[test]
    fn a_gui_application_is_started_detached() {
        let root = root_with(&["main"]);
        install(root.path(), GUI);

        generate_launchers(root.path(), &manifest("tool.exe")).unwrap();

        let script = fs::read_to_string(root.path().join("tool.bat")).unwrap();
        assert!(
            script.contains("\r\nstart \"\" \"%PPM_EXE%\" run tool %*\r\n"),
            "{script}"
        );
    }

    /// Regression: launchers were only ever written, so an uninstalled application kept a
    /// launcher that could only fail.
    #[test]
    fn a_launcher_for_an_application_no_longer_installed_is_removed() {
        let root = root_with(&["main"]);
        install(root.path(), GUI);
        let manifests = manifest("tool.exe");
        generate_launchers(root.path(), &manifests).unwrap();

        fs::remove_dir_all(root.path().join("Apps")).unwrap();
        assert!(generate_launchers(root.path(), &manifests).unwrap().is_empty());

        assert!(!root.path().join("tool.bat").exists());
    }

    #[test]
    fn only_a_launcher_ppm_generated_is_removed() {
        let root = root_with(&["main"]);
        let user_script = root.path().join("tool.bat");
        fs::write(&user_script, b"@echo off\r\necho the user's own script\r\n").unwrap();

        remove_stale_launchers(root.path(), &manifest("tool.exe")).unwrap();
        assert!(
            user_script.exists(),
            "a same-named file ppm did not write is left alone"
        );

        // Generating over it is a deliberate `ppm link`, after which it is ours to remove.
        install(root.path(), GUI);
        generate_launchers(root.path(), &manifest("tool.exe")).unwrap();
        fs::remove_dir_all(root.path().join("Apps")).unwrap();
        remove_stale_launchers(root.path(), &manifest("tool.exe")).unwrap();
        assert!(!user_script.exists());
    }

    #[test]
    fn each_profile_has_launchers_of_its_own_and_the_default_ones_name_none() {
        let root = root_with(&["main", "work"]);
        let root = root.path();
        install(root, GUI);
        let manifests = manifest("tool.exe");
        let text = |name: &str| fs::read_to_string(root.join(name)).expect("launcher");

        assert_eq!(
            generate_launchers(root, &manifests).unwrap(),
            ["tool.bat", "tool@work.bat"]
        );
        assert!(text("tool.bat").contains(" run tool %*"));
        assert!(text("tool@work.bat").contains(" run -p work tool %*"));

        // The other profile becomes the default, and the first one is gone.
        set_profiles(root, &["work"]);
        assert_eq!(generate_launchers(root, &manifests).unwrap(), ["tool.bat"]);
        assert!(!root.join("tool@work.bat").exists());
    }
}
