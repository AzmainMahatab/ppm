//! The commands of a profile: a folder at the front of `PATH` with one small program per command.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use command_shim::{Action, CommandTable, OPEN_TABLE_FILE, OpenTable, TABLE_FILE};
use serde::de::DeserializeOwned;

use crate::core::app_list::replace_json;
use crate::core::wiring::Fallback;
use crate::package::pe_info::is_console_executable;

/// The program that stands under each command's name. Built with the console subsystem.
const SHIM: &[u8] = include_bytes!(env!("CARGO_BIN_FILE_COMMAND_SHIM_command-shim"));

/// Makes the commands in `folder` those of `table`.
///
/// Applications of the profile may be running and using them, so only what differs is touched.
pub(super) fn write_commands(folder: &Path, table: &CommandTable) -> Result<()> {
    fs::create_dir_all(folder).with_context(|| format!("Failed to create '{}'", folder.display()))?;
    let table_file = folder.join(TABLE_FILE);
    if read_table::<CommandTable>(&table_file)?.as_ref() != Some(table) {
        replace_json(&table_file, table)?;
    }
    for (name, action) in &table.0 {
        write_shim(&folder.join(format!("{name}.exe")), action)?;
    }
    remove_others(folder, table)
}

/// Makes what opens links and files that of `table`; `programs` has a command for each application
/// `table` starts.
pub(super) fn write_openers(folder: &Path, table: &OpenTable, programs: &CommandTable) -> Result<()> {
    write_commands(folder, programs)?;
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

fn write_shim(file: &Path, action: &Action) -> Result<()> {
    let shim = match action {
        Action::Start { program, .. } if !is_console_executable(program)? => for_a_windowed_program(SHIM),
        _ => SHIM.to_vec(),
    };
    if read_if_there(file)?.is_some_and(|found| found == shim) {
        return Ok(());
    }
    let replace = || -> Result<()> {
        let folder = file.parent().expect("invariant: the file lies in a folder");
        let mut new = tempfile::NamedTempFile::new_in(folder)?;
        new.write_all(&shim)?;
        new.persist(file)?;
        Ok(())
    };
    match replace() {
        // Windows does not replace a program that runs. The one there reads the same table.
        Err(error) if file.is_file() => {
            tracing::warn!("'{}' is in use and was not renewed: {error:#}", file.display());
            Ok(())
        }
        result => result.with_context(|| format!("Failed to write '{}'", file.display())),
    }
}

fn remove_others(folder: &Path, table: &CommandTable) -> Result<()> {
    let entries = fs::read_dir(folder).with_context(|| format!("Failed to read '{}'", folder.display()))?;
    for entry in entries {
        let file = entry?.path();
        let is_command = file.extension().is_some_and(|extension| extension == "exe");
        let is_wanted = file
            .file_stem()
            .is_some_and(|name| table.0.contains_key(&*name.to_string_lossy()));
        if is_command
            && !is_wanted
            && let Err(error) = fs::remove_file(&file)
        {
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
        write_commands(&folder, &first).expect("commands");
        let is_console = |name: &str| is_console_executable(&folder.join(name)).expect("a program");
        assert_eq!(
            ["view.exe", "tool.exe", "off.exe"].map(is_console),
            [false, true, true]
        );

        write_commands(&folder, &table(&[("tool", starting(&console))])).expect("commands");
        let mut left: Vec<OsString> = fs::read_dir(&folder)
            .expect("folder")
            .map(|entry| entry.expect("entry").file_name())
            .collect();
        left.sort();
        assert_eq!(left, [TABLE_FILE, "tool.exe"]);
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
