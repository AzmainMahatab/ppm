//! The commands of a profile: a folder at the front of `PATH` with one small program per command.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use command_shim::{Action, CommandTable, OPEN_TABLE_FILE, OpenTable, TABLE_FILE};
use serde::de::DeserializeOwned;

use crate::core::app_list::{replace_file, replace_json};
use crate::core::wiring::Fallback;
use crate::engine::scripts::Script;
use crate::package::pe_info::is_console_executable;

/// The program that stands under each command's name. Built with the console subsystem.
const SHIM: &[u8] = include_bytes!(env!("CARGO_BIN_FILE_COMMAND_SHIM_command-shim"));

/// The scripts among the commands of a profile, by name.
pub(super) type Scripts = BTreeMap<String, Script>;

/// Makes the commands in `folder` those of `table` and `scripts`.
///
/// Applications of the profile may be running and using them, so only what differs is touched.
pub(super) fn write_commands(folder: &Path, table: &CommandTable, scripts: &Scripts) -> Result<()> {
    fs::create_dir_all(folder).with_context(|| format!("Failed to create '{}'", folder.display()))?;
    let table_file = folder.join(TABLE_FILE);
    if read_table::<CommandTable>(&table_file)?.as_ref() != Some(table) {
        replace_json(&table_file, table)?;
    }
    let mut wanted: BTreeSet<String> = [TABLE_FILE, OPEN_TABLE_FILE].map(String::from).into();
    let mut write = |name: String, content: &[u8]| {
        let written = write_file(&folder.join(&name), content);
        wanted.insert(name);
        written
    };
    for (name, action) in &table.0 {
        write(format!("{name}.exe"), &shim(action)?)?;
    }
    for (name, script) in scripts {
        write(format!("{name}.cmd"), script.batch.as_bytes())?;
        if let Some(shell) = &script.shell {
            write(name.clone(), shell.as_bytes())?;
        }
    }
    remove_others(folder, &wanted)
}

/// Makes what opens links and files that of `table`; `programs` has a command for each application
/// `table` starts.
pub(super) fn write_openers(folder: &Path, table: &OpenTable, programs: &CommandTable) -> Result<()> {
    write_commands(folder, programs, &Scripts::new())?;
    let table_file = folder.join(OPEN_TABLE_FILE);
    if read_table::<OpenTable>(&table_file)?.as_ref() != Some(table) {
        replace_json(&table_file, table)?;
    }
    Ok(())
}

/// The table that is there, or `None` for one that is missing or damaged and has to be written.
fn read_table<T: DeserializeOwned>(file: &Path) -> Result<Option<T>> {
    Ok(read_if_there(file)?.and_then(|content| serde_json::from_slice(&content).ok()))
}

fn read_if_there(file: &Path) -> Result<Option<Vec<u8>>> {
    match fs::read(file) {
        Ok(content) => Ok(Some(content)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("Failed to read '{}'", file.display())),
    }
}

fn shim(action: &Action) -> Result<Vec<u8>> {
    Ok(match action {
        Action::Start { program, .. } if !is_console_executable(program)? => for_a_windowed_program(SHIM),
        _ => SHIM.to_vec(),
    })
}

fn write_file(file: &Path, content: &[u8]) -> Result<()> {
    if read_if_there(file)?.is_some_and(|found| found == content) {
        return Ok(());
    }
    match replace_file(file, content) {
        // Windows does not replace a program that runs. The one there reads the same table.
        Err(error) if file.is_file() => {
            tracing::warn!("'{}' is in use and was not renewed: {error:#}", file.display());
            Ok(())
        }
        result => result,
    }
}

fn remove_others(folder: &Path, wanted: &BTreeSet<String>) -> Result<()> {
    let entries = fs::read_dir(folder).with_context(|| format!("Failed to read '{}'", folder.display()))?;
    for entry in entries {
        let file = entry?.path();
        let is_wanted = file
            .file_name()
            .is_some_and(|name| wanted.contains(&*name.to_string_lossy()));
        if !is_wanted && let Err(error) = fs::remove_file(&file) {
            tracing::warn!("'{}' is no longer a command but in use: {error}", file.display());
        }
    }
    Ok(())
}

/// `shim` marked as a windowed program, for which Windows opens no console.
///
/// # Why
/// A windowed application that starts another by its command would otherwise show a console window
/// for as long as the other one runs.
fn for_a_windowed_program(shim: &[u8]) -> Vec<u8> {
    // PE/COFF specification: the header's place is at 0x3C; the optional header follows the
    // signature and the 20 bytes of the file header, and has the subsystem at 68.
    const HEADER_PLACE: usize = 0x3C;
    const SUBSYSTEM: usize = 4 + 20 + 68;
    const WINDOWED: u16 = 2;
    let mut shim = shim.to_vec();
    let place = shim[HEADER_PLACE..HEADER_PLACE + 4]
        .try_into()
        .expect("invariant: four bytes");
    let subsystem = u32::from_le_bytes(place) as usize + SUBSYSTEM;
    shim[subsystem..subsystem + 2].copy_from_slice(&WINDOWED.to_le_bytes());
    shim
}

/// Where the applications of a profile look for programs.
pub(super) struct SearchPath<'a> {
    /// The folder of the profile's commands.
    pub commands: &'a Path,
    /// `Profiles`, with the folders of every profile.
    pub profiles: &'a Path,
    /// The folder of Windows.
    pub windows: &'a Path,
    pub fallback: Fallback,
}

impl SearchPath<'_> {
    /// The value of `PATH`: the profile's commands, then `configured` where a configuration sets
    /// the variable, else what is left of the one `ppm` was started with.
    pub(super) fn value(&self, configured: Option<&str>, inherited: &OsStr) -> Result<OsString> {
        let rest: Vec<PathBuf> = match configured {
            Some(configured) => std::env::split_paths(configured).collect(),
            None => std::env::split_paths(inherited)
                .filter(|folder| self.keeps(folder))
                .collect(),
        };
        std::env::join_paths([self.commands.to_path_buf()].into_iter().chain(rest))
            .context("A folder of the profile's commands or of PATH has a quote in its name")
    }

    /// Why no folder of a profile: `ppm` started by an application of another profile would pass on
    /// that profile's commands.
    fn keeps(&self, folder: &Path) -> bool {
        !folder.as_os_str().is_empty()
            && !lies_in(folder, self.profiles)
            && match self.fallback {
                Fallback::Host => true,
                Fallback::None => lies_in(folder, self.windows),
            }
    }
}

fn lies_in(path: &Path, folder: &Path) -> bool {
    let mut parts = path.components();
    folder.components().all(|expected| {
        parts
            .next()
            .is_some_and(|part| part.as_os_str().eq_ignore_ascii_case(expected.as_os_str()))
    })
}

/// The variables of a started command, out of `all` that its application would be started with.
///
/// # Why not all
/// The others are the caller's to set: `git` started by an editor must see what the editor gave it.
pub(super) fn own_variables(
    all: Vec<(String, String)>,
    application: &BTreeMap<String, String>,
    app_name_variable: &str,
) -> BTreeMap<String, String> {
    all.into_iter()
        .filter(|(name, _)| {
            name == app_name_variable || application.keys().any(|own| own.eq_ignore_ascii_case(name))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::package::pe_info::write_test_executable;

    const WINDOWED: u16 = 2;
    const CONSOLE: u16 = 3;

    fn starting(program: &Path) -> Action {
        Action::Start {
            program: program.to_path_buf(),
            env: BTreeMap::new(),
        }
    }

    #[test]
    fn the_folder_follows_the_table() {
        let root = tempfile::tempdir().expect("root");
        let folder = root.path().join("bin");
        let [window, console] =
            [("window.exe", WINDOWED), ("console.exe", CONSOLE)].map(|(name, subsystem)| {
                let program = root.path().join(name);
                write_test_executable(&program, subsystem);
                program
            });
        let table = |commands: &[(&str, Action)]| {
            CommandTable(
                commands
                    .iter()
                    .map(|(name, action)| (name.to_string(), action.clone()))
                    .collect(),
            )
        };

        let refused = Action::Refuse("is turned off".to_string());
        let first = table(&[
            ("view", starting(&window)),
            ("tool", starting(&console)),
            ("off", refused),
        ]);
        write_commands(&folder, &first, &Scripts::new()).expect("commands");
        let is_console = |name: &str| is_console_executable(&folder.join(name)).expect("a program");
        assert_eq!(
            ["view.exe", "tool.exe", "off.exe"].map(is_console),
            [false, true, true]
        );

        let files = || {
            let mut names: Vec<OsString> = fs::read_dir(&folder)
                .expect("folder")
                .map(|entry| entry.expect("entry").file_name())
                .collect();
            names.sort();
            names
        };
        let script = Script {
            batch: "batch".to_string(),
            shell: Some("shell".to_string()),
        };
        let scripts = [("view".to_string(), script)].into();
        write_commands(&folder, &table(&[("tool", starting(&console))]), &scripts).expect("commands");
        assert_eq!(files(), [TABLE_FILE, "tool.exe", "view", "view.cmd"]);

        write_commands(&folder, &first, &Scripts::new()).expect("commands");
        assert_eq!(files(), [TABLE_FILE, "off.exe", "tool.exe", "view.exe"]);
    }

    #[test]
    fn path_starts_with_the_profiles_commands() {
        let value = |configured, fallback| {
            SearchPath {
                commands: Path::new(r"E:\P\Profiles\work\system\bin"),
                profiles: Path::new(r"E:\P\Profiles"),
                windows: Path::new(r"C:\Windows"),
                fallback,
            }
            .value(
                configured,
                OsStr::new(r"e:\p\profiles\other\system\bin;C:\WINDOWS\system32;;C:\Tools;C:\WindowsApps"),
            )
            .expect("PATH")
        };

        assert_eq!(
            value(None, Fallback::Host),
            r"E:\P\Profiles\work\system\bin;C:\WINDOWS\system32;C:\Tools;C:\WindowsApps"
        );
        assert_eq!(
            value(None, Fallback::None),
            r"E:\P\Profiles\work\system\bin;C:\WINDOWS\system32"
        );
        assert_eq!(
            value(Some(r"E:\P\Tools"), Fallback::None),
            r"E:\P\Profiles\work\system\bin;E:\P\Tools"
        );
    }
}
