//! Commands whose publisher made them scripts: each stands in the profile as a small script that calls
//! the publisher's.
//!
//! # Why not the program that stands for other commands
//! Callers write arguments for a batch file by other rules than for an `.exe`. Under the name of a
//! `.cmd` they know what they call, and `cmd.exe` reads the line once, as it was written.

use std::collections::BTreeMap;
use std::path::Path;

use portable_profile::ROOT_VARIABLE;

/// The files that stand for one command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Script {
    /// For `cmd.exe`, and with it for PowerShell and most programs.
    pub batch: String,
    /// For shells such as the one of Git, where the publisher has a script for them too.
    pub shell: Option<String>,
}

impl Script {
    /// Calls the script `program` with `env` added to the caller's variables. Fails with the reason
    /// for what no script can hold.
    ///
    /// # Why the root is left to its variable
    /// `cmd.exe` reads a script in the code page of its console, so the text has to be ASCII, which
    /// the folder a user chose need not be. The engine gives the variable to every process.
    pub(super) fn calling(
        program: &Path,
        env: &BTreeMap<String, String>,
        root: &Path,
    ) -> Result<Self, String> {
        let in_root = program
            .strip_prefix(root)
            .expect("invariant: applications lie in the root");
        let for_shells = in_root.with_extension("");
        let has_one_for_shells = root.join(&for_shells).is_file();
        let root = root.to_string_lossy();
        let program_text = program.to_string_lossy();
        for text in env.values().map(String::as_str).chain([&*program_text]) {
            if let Some(found) = text.replace(&*root, "").chars().find(|&c| !is_safe(c)) {
                return Err(format!(
                    "cannot be called by a script, which cannot hold {found:?} in '{text}'"
                ));
            }
        }

        let in_batch = |text: &str| {
            text.split(&*root)
                .map(|part| part.replace('%', "%%"))
                .collect::<Vec<_>>()
                .join(&format!("%{ROOT_VARIABLE}%"))
        };
        let variables: String = env
            .iter()
            .map(|(name, value)| format!("set \"{name}={}\"\r\n", in_batch(value)))
            .collect();
        // Without `call`, which would read `%` and `^` in the arguments a second time. The other script
        // then takes this one's place, and its exit code is the command's.
        let batch = format!(
            "@echo off\r\nsetlocal DisableDelayedExpansion\r\n{variables}\"{}\" %*\r\n",
            in_batch(&program_text)
        );

        let in_shell = |text: &str| {
            text.split(&*root)
                .map(|part| format!("'{}'", part.replace('\'', r"'\''")))
                .collect::<Vec<_>>()
                .join(&format!("\"${ROOT_VARIABLE}\""))
        };
        let shell = has_one_for_shells.then(|| {
            let variables: String = env
                .iter()
                .map(|(name, value)| format!("export {name}={}\n", in_shell(value)))
                .collect();
            format!(
                "#!/bin/sh\n{variables}exec \"${ROOT_VARIABLE}\"{} \"$@\"\n",
                in_shell(&format!("/{}", for_shells.to_string_lossy().replace('\\', "/")))
            )
        });
        Ok(Self { batch, shell })
    }
}

/// Whether `cmd.exe` takes the character inside quotes as it is, in every code page.
fn is_safe(character: char) -> bool {
    (character.is_ascii_graphic() || character == ' ') && character != '"'
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_script_names_the_root_by_its_variable() {
        let folder = tempfile::tempdir().expect("folder");
        let root = folder.path().join("Tëst & 100%");
        let bin = root.join("Apps").join("50%");
        std::fs::create_dir_all(&bin).expect("folder");
        std::fs::write(bin.join("code"), "").expect("the publisher's script for shells");
        let env = [
            ("DATA".to_string(), format!(r"{}\Data", root.display())),
            ("SAY".to_string(), "it's 5%".to_string()),
        ]
        .into();

        let script = Script::calling(&bin.join("code.cmd"), &env, &root).expect("a script");

        assert_eq!(
            script.batch,
            "@echo off\r\nsetlocal DisableDelayedExpansion\r\nset \"DATA=%PPM_ROOT%\\Data\"\r\n\
             set \"SAY=it's 5%%\"\r\n\"%PPM_ROOT%\\Apps\\50%%\\code.cmd\" %*\r\n"
        );
        assert_eq!(
            script.shell.as_deref(),
            Some(
                "#!/bin/sh\nexport DATA=''\"$PPM_ROOT\"'\\Data'\nexport SAY='it'\\''s 5%'\n\
                 exec \"$PPM_ROOT\"'/Apps/50%/code' \"$@\"\n"
            )
        );
    }

    #[test]
    fn what_a_script_cannot_hold_is_named() {
        let root = Path::new(r"E:\P");
        for value in ["a\"b", "ünter", "a\nb"] {
            let env = [("NAME".to_string(), value.to_string())].into();
            let reason = Script::calling(&root.join("a.cmd"), &env, root).expect_err("a reason");
            assert!(reason.contains(value), "{reason}");
        }
    }
}
