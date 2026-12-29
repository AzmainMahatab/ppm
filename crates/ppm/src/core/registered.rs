//! The links applications registered for themselves in a profile.
//!
//! Many applications register their own links when they start, with the arguments they need. The
//! engine keeps that in the profile, so their entries do not have to say it.

use std::fs::File;
use std::io::{self, BufReader};

use anyhow::{Context, Result};
use portable_profile::ProfileFolder;
use registry_overlay::{JournalRecords, VirtualRegistryData, normalize_key};
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::UI::Shell::CommandLineToArgvW;

use crate::core::arch::CpuArch;
use crate::core::config::{AppDefinition, AppManifests};
use crate::core::opens::{OpenArguments, TARGET};
use crate::core::wiring::OpenTarget;

/// Where applications register links, the place that wins in Windows first.
const CLASSES: [&str; 2] = [r"HKCU\Software\Classes", r"HKLM\Software\Classes"];

/// `manifests` with the links each application registered in `profile` among what it opens.
///
/// What an entry itself says about a link stays. A link is left out when its command does not start
/// the `executable` of an application.
pub fn with_registered_links(mut manifests: AppManifests, profile: &ProfileFolder) -> Result<AppManifests> {
    for (target, command) in links_in(&read_registry(profile)?) {
        let Some(program) = command.first() else {
            continue;
        };
        let found = manifests
            .apps
            .values_mut()
            .find_map(|app| Some((root_of(program, app)?.to_string(), app)));
        let Some((root, app)) = found else {
            continue;
        };
        match given_arguments(&command[1..], &root) {
            Ok(arguments) => app.provides.opens.add(target, arguments),
            Err(error) => tracing::debug!("the link '{}' is left out: {error}", String::from(target)),
        }
    }
    Ok(manifests)
}

fn read_registry(profile: &ProfileFolder) -> Result<VirtualRegistryData> {
    let journal = profile.registry_journal();
    let file = match File::open(&journal) {
        Ok(file) => file,
        // No application has run in the profile yet.
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(VirtualRegistryData::default()),
        Err(error) => return Err(error).with_context(|| format!("Failed to read '{}'", journal.display())),
    };
    let records = JournalRecords::read(&mut BufReader::new(file), |place, error| {
        tracing::warn!(
            "'{}' holds a damaged record at byte {place}: {error}",
            journal.display()
        );
    })
    .with_context(|| format!("Failed to read '{}'", journal.display()))?;
    Ok(records.ops.into_iter().collect())
}

/// Every registered link, with its command split into the program and its arguments. Where a link is
/// registered in both places, the winning one comes first.
fn links_in(registry: &VirtualRegistryData) -> Vec<(OpenTarget, Vec<String>)> {
    CLASSES
        .iter()
        .flat_map(|classes| {
            let classes = normalize_key(classes);
            let mut links: Vec<(OpenTarget, Vec<String>)> = registry
                .keys
                .iter()
                .filter_map(|(key, class)| {
                    let name = key.strip_prefix(&classes)?.strip_prefix('\\')?;
                    // The value that makes a class a link. A name with a `\` or a leading dot is none.
                    let is_link = !class.is_tombstone
                        && class.values.contains_key("url protocol")
                        && !name.starts_with('.');
                    let target = OpenTarget::try_from(name.to_string()).ok().filter(|_| is_link)?;
                    let command = registry.keys.get(&format!(r"{key}\SHELL\OPEN\COMMAND"))?;
                    Some((target, split(&command.values.get("")?.text()?)))
                })
                .collect();
            // The keys of a map come in no order.
            links.sort();
            links
        })
        .collect()
}

/// The portable root `program` lies in, when it is the one `app` is opened with.
///
/// # Why by the end of the path
/// The path was right when it was registered. The root may have another drive letter by now.
///
/// # Ex
/// `F:\ppm\Apps\x64\VSCode\Code.exe` -> `F:\ppm`
fn root_of<'a>(program: &'a str, app: &AppDefinition) -> Option<&'a str> {
    let executable = app.executable.as_ref()?;
    CpuArch::all().iter().find_map(|arch| {
        let end = format!(r"\Apps\{arch}\{}\{executable}", app.target_dir).replace('/', "\\");
        let (root, found) = program.split_at_checked(program.len().checked_sub(end.len())?)?;
        (!root.is_empty() && found.eq_ignore_ascii_case(&end)).then_some(root)
    })
}

/// The arguments of a registered command in the form an entry has them.
///
/// # Ex
/// `--open-url`, `--`, `%1` -> `--open-url`, `--`, `{target}`
fn given_arguments(registered: &[String], root: &str) -> Result<OpenArguments> {
    let arguments: Vec<String> = registered
        .iter()
        .map(|argument| {
            // `%L` is the long form of the same.
            ["%1", "%L", "%l"]
                .iter()
                .fold(argument.replace(root, "{root}"), |text, place| {
                    text.replace(place, TARGET)
                })
        })
        .collect();
    OpenArguments::try_from(arguments)
}

/// A command line as the program it starts receives it.
fn split(line: &str) -> Vec<String> {
    // For an empty line the function answers with this program's own path.
    if line.trim().is_empty() {
        return Vec::new();
    }
    let line: Vec<u16> = line.encode_utf16().chain([0]).collect();
    let mut count = 0;
    // SAFETY: the line is NUL-terminated. The function returns `count` NUL-terminated strings in one
    // allocation, which is freed after they are copied, or null.
    unsafe {
        let parts = CommandLineToArgvW(line.as_ptr(), &mut count);
        if parts.is_null() {
            tracing::warn!(
                "a registered command cannot be split: {}",
                io::Error::last_os_error()
            );
            return Vec::new();
        }
        let texts = (0..usize::try_from(count).unwrap_or_default())
            .map(|at| {
                let part = *parts.add(at);
                let length = (0..).take_while(|&unit| *part.add(unit) != 0).count();
                String::from_utf16_lossy(std::slice::from_raw_parts(part, length))
            })
            .collect();
        LocalFree(parts.cast());
        texts
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use registry_overlay::RegistryOp;
    use serde_json::json;

    fn value(key: &str, name: &str, text: &str) -> RegistryOp {
        RegistryOp::SetValue {
            key: key.to_string(),
            name: name.to_string(),
            val_type: 1,
            data_hex: text
                .encode_utf16()
                .chain([0])
                .flat_map(u16::to_le_bytes)
                .map(|byte| format!("{byte:02x}"))
                .collect(),
        }
    }

    fn link(classes: &str, name: &str, command: &str) -> [RegistryOp; 2] {
        [
            value(&format!(r"{classes}\{name}"), "URL Protocol", ""),
            value(&format!(r"{classes}\{name}\shell\open\command"), "", command),
        ]
    }

    /// What `editor` opens after the registry was written by `ops`.
    fn opened_by_editor(ops: impl IntoIterator<Item = RegistryOp>) -> serde_json::Value {
        let folder = tempfile::tempdir().expect("folder");
        let profile = ProfileFolder::new(folder.path().to_path_buf());
        let journal = profile.registry_journal();
        std::fs::create_dir_all(journal.parent().expect("a folder")).expect("folder");
        let records: String = ops
            .into_iter()
            .map(|op| serde_json::to_string(&op).expect("JSON") + "\n")
            .collect();
        std::fs::write(journal, records).expect("the journal");
        let manifests = serde_json::from_value(json!({"apps": {"editor": {
            "name": "N", "target_dir": "Editor", "executable": "bin/code.exe",
            "provides": {"opens": {"known": ["--known={target}"]}},
            "version_check": {"type": "github_release", "repo": "o/r"}, "package": {"type": "zip"}
        }}}))
        .expect("apps");
        let manifests = with_registered_links(manifests, &profile).expect("the registry is read");
        serde_json::to_value(&manifests.apps["editor"].provides.opens).expect("JSON")
    }

    const USER: &str = r"HKCU\Software\Classes";
    const KNOWN: &str = "--known={target}";

    #[test]
    fn a_registered_link_is_offered_with_its_arguments_wherever_the_root_is_now() {
        let command =
            r#""F:\my apps\APPS\x64\editor\bin\Code.exe" --data "F:\my apps\data" --open-url -- "%1""#;
        assert_eq!(
            opened_by_editor(link(USER, "Editor-Link", command)),
            json!({
                "editor-link": ["--data", r"{root}\data", "--open-url", "--", "{target}"],
                "known": [KNOWN]
            })
        );
    }

    #[test]
    fn the_entry_wins_over_the_registry_and_the_user_over_the_pc() {
        let program = r"F:\Apps\x64\Editor\bin\code.exe";
        let ops = link(USER, "known", &format!("{program} %1"))
            .into_iter()
            .chain(link(
                r"HKLM\Software\Classes",
                "both",
                &format!("{program} --pc %1"),
            ))
            .chain(link(USER, "both", &format!("{program} --user %1")));
        assert_eq!(
            opened_by_editor(ops),
            json!({"both": ["--user", "{target}"], "known": [KNOWN]})
        );
    }

    #[test]
    fn what_is_no_link_of_an_application_is_left_out() {
        let own = r#""F:\Apps\x64\Editor\bin\code.exe" "%1""#;
        let removed = link(USER, "removed", own)
            .into_iter()
            .chain([RegistryOp::DeleteTree {
                key: format!(r"{USER}\removed"),
            }]);
        let ops = removed
            .chain(link(USER, "other", r#""C:\Program Files\Other\other.exe" "%1""#))
            .chain(link(USER, "helper", r#""F:\Apps\x64\Editor\helper.exe" "%1""#))
            .chain(link(USER, "without", r"F:\Apps\x64\Editor\bin\code.exe"))
            .chain(link(USER, "empty", ""))
            .chain([value(&format!(r"{USER}\Editor.File\shell\open\command"), "", own)]);
        assert_eq!(opened_by_editor(ops), json!({"known": [KNOWN]}));
    }
}
