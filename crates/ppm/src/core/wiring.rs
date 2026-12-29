//! Which application of a profile answers when another one asks for a command, or opens a link or file.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Result, bail};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::core::config::{AppDefinition, AppManifests, is_valid_app_id};
use crate::core::opens::Opens;
use crate::core::profiles::Profile;
use crate::core::relpath::RelativePath;

/// Stand for the PC and for nothing where an application's id could be. No application may have
/// them as its id.
const HOST: &str = "host";
const NONE: &str = "none";

pub(crate) fn is_reserved_id(id: &str) -> bool {
    id == HOST || id == NONE
}

/// What an application offers to the others of its profile.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Provides {
    /// The commands others may start, by name without `.exe`, and the program inside `target_dir`
    /// that each one is: an `.exe`, or the publisher's script for it (`.cmd` or `.bat`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    #[schemars(with = "BTreeMap<String, String>")]
    pub commands: BTreeMap<CommandName, CommandProgram>,
    /// The links and files `executable` opens: URL schemes such as `https`, and file extensions such
    /// as `.pdf`. It is given the link or path after `default_args`. For one that needs more, an
    /// object names the arguments of each, with `{target}` for the link or path. Links an
    /// application registers by itself need no entry.
    #[serde(default, skip_serializing_if = "Opens::is_empty")]
    pub opens: Opens,
}

impl Provides {
    pub(crate) fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// Something applications of a profile offer each other: a [`CommandName`] or an [`OpenTarget`].
pub trait Offer: Clone + Ord + 'static {
    /// Where a profile chooses who answers.
    const PLACE: &'static str;

    fn as_str(&self) -> &str;
    fn offered_by(app: &AppDefinition) -> impl Iterator<Item = &Self>;
    fn choices(wiring: &Use) -> &BTreeMap<Self, String>;
    fn choices_mut(wiring: &mut Use) -> &mut BTreeMap<Self, String>;
}

impl Offer for CommandName {
    const PLACE: &'static str = "use.commands";

    fn as_str(&self) -> &str {
        &self.0
    }

    fn offered_by(app: &AppDefinition) -> impl Iterator<Item = &Self> {
        app.provides.commands.keys()
    }

    fn choices(wiring: &Use) -> &BTreeMap<Self, String> {
        &wiring.commands
    }

    fn choices_mut(wiring: &mut Use) -> &mut BTreeMap<Self, String> {
        &mut wiring.commands
    }
}

impl Offer for OpenTarget {
    const PLACE: &'static str = "use.opens";

    fn as_str(&self) -> &str {
        &self.0
    }

    fn offered_by(app: &AppDefinition) -> impl Iterator<Item = &Self> {
        app.provides.opens.targets()
    }

    fn choices(wiring: &Use) -> &BTreeMap<Self, String> {
        &wiring.opens
    }

    fn choices_mut(wiring: &mut Use) -> &mut BTreeMap<Self, String> {
        &mut wiring.opens
    }
}

/// A profile's choices, where what its applications offer does not decide alone.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Use {
    /// Applications that win over others that offer the same, the first one most. `host` stands
    /// for the programs of the PC.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prefer: Vec<String>,
    /// Who answers what no application of the profile offers.
    #[serde(default, skip_serializing_if = "Fallback::is_host")]
    pub fallback: Fallback,
    /// Who answers one command, whatever else is chosen: an application's id, `host` for the PC's
    /// own program, or `none` to turn the command off.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    #[schemars(with = "BTreeMap<String, String>")]
    pub commands: BTreeMap<CommandName, String>,
    /// Who opens links of one URL scheme (`https`) or files of one extension (`.pdf`), with the same
    /// choices as for a command.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    #[schemars(with = "BTreeMap<String, String>")]
    pub opens: BTreeMap<OpenTarget, String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Fallback {
    /// The PC's own programs, which then run in the profile.
    #[default]
    Host,
    /// Nothing but what Windows itself brings.
    None,
}

impl Fallback {
    fn is_host(&self) -> bool {
        *self == Self::Host
    }
}

/// The name of a command, without `.exe` and in lower case, because Windows ignores case.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct CommandName(String);

impl TryFrom<String> for CommandName {
    type Error = anyhow::Error;

    fn try_from(name: String) -> Result<Self> {
        let name = name.to_lowercase();
        let is_file = [".exe", ".cmd", ".bat"].iter().any(|kind| name.ends_with(kind));
        if !is_valid_app_id(&name) || is_file {
            bail!(
                "'{name}' is not the name of a command: use ASCII letters, digits, '.', '_' and '-', without '.exe' or '.cmd'"
            );
        }
        Ok(Self(name))
    }
}

impl From<CommandName> for String {
    fn from(name: CommandName) -> Self {
        name.0
    }
}

/// A URL scheme such as `https`, or a file extension with its dot, in lower case.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct OpenTarget(String);

impl TryFrom<String> for OpenTarget {
    type Error = anyhow::Error;

    fn try_from(target: String) -> Result<Self> {
        let target = target.to_lowercase();
        let is_valid = match target.strip_prefix('.') {
            Some(extension) => {
                !extension.is_empty()
                    && extension
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'+'))
            }
            // RFC 3986, 3.1. One letter would be a drive, and a `file:` link counts by its extension.
            None => {
                target.len() > 1
                    && target != "file"
                    && target.starts_with(|first: char| first.is_ascii_lowercase())
                    && target
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
            }
        };
        // What runs a program is not opened by another one.
        const PROGRAMS: [&str; 4] = [".exe", ".com", ".bat", ".cmd"];
        if !is_valid || PROGRAMS.contains(&target.as_str()) {
            bail!("'{target}' is neither a URL scheme such as 'https' nor a file extension such as '.pdf'");
        }
        Ok(Self(target))
    }
}

impl From<OpenTarget> for String {
    fn from(target: OpenTarget) -> Self {
        target.0
    }
}

/// The program behind a command: an `.exe`, or a script for `cmd.exe`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct CommandProgram(RelativePath);

impl CommandProgram {
    pub fn path(&self) -> &RelativePath {
        &self.0
    }

    pub fn is_script(&self) -> bool {
        has_extension(&self.0, &["cmd", "bat"])
    }
}

fn has_extension(path: &RelativePath, extensions: &[&str]) -> bool {
    path.as_path()
        .extension()
        .is_some_and(|found| extensions.iter().any(|wanted| found.eq_ignore_ascii_case(wanted)))
}

impl TryFrom<String> for CommandProgram {
    type Error = anyhow::Error;

    fn try_from(path: String) -> Result<Self> {
        let path = RelativePath::try_from(path)?;
        if !has_extension(&path, &["exe", "cmd", "bat"]) {
            bail!("The command's program '{path}' is neither an .exe file nor a .cmd or .bat script");
        }
        Ok(Self(path))
    }
}

impl From<CommandProgram> for String {
    fn from(program: CommandProgram) -> Self {
        program.0.into()
    }
}

/// Who answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target<'a> {
    App(&'a str),
    Host,
    Nobody,
}

impl<'a> Target<'a> {
    /// As a profile names it in `use`.
    pub fn named(name: &'a str) -> Self {
        match name {
            HOST => Self::Host,
            NONE => Self::Nobody,
            id => Self::App(id),
        }
    }

    pub fn name(self) -> &'a str {
        match self {
            Self::Host => HOST,
            Self::Nobody => NONE,
            Self::App(id) => id,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binding<'a> {
    pub target: Target<'a>,
    /// The applications that offer it, by id.
    pub offering: Vec<&'a str>,
    /// Whether the profile says who answers.
    is_decided: bool,
}

impl<'a> Binding<'a> {
    /// All applications that offer it, when the profile left the choice between several to chance.
    pub fn undecided(&self) -> &[&'a str] {
        match self.is_decided || self.offering.len() < 2 {
            true => &[],
            false => &self.offering,
        }
    }
}

/// Who answers each command, or opens each link and file, that an application of the profile offers
/// or the profile names. For all
/// others, `use.fallback` holds.
///
/// What the profile's applications depend on belongs to the profile too. `is_usable` leaves out
/// applications that cannot answer, such as ones that are not installed.
pub fn bindings<'a, T: Offer>(
    profile: &'a Profile,
    manifests: &'a AppManifests,
    is_usable: impl Fn(&AppDefinition) -> bool,
) -> BTreeMap<&'a T, Binding<'a>> {
    // Ordered by id, so that a tie always ends the same way.
    let mut offers: BTreeMap<&T, Vec<&str>> = T::choices(&profile.wiring)
        .keys()
        .map(|offer| (offer, Vec::new()))
        .collect();
    for id in manifests.with_dependencies(&profile.apps) {
        let Some(app) = manifests.apps.get(id).filter(|app| is_usable(app)) else {
            continue;
        };
        for offer in T::offered_by(app) {
            offers.entry(offer).or_default().push(id);
        }
    }
    offers
        .into_iter()
        .map(|(offer, offering)| (offer, profile.wiring.bind(offer, offering)))
        .collect()
}

impl Use {
    pub(crate) fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    fn bind<'a, T: Offer>(&'a self, offer: &T, offering: Vec<&'a str>) -> Binding<'a> {
        let preferred = || {
            self.prefer
                .iter()
                .find(|name| *name == HOST || offering.contains(&name.as_str()))
                .map(|name| Target::named(name))
        };
        let decided = self.choice(offer).or_else(preferred);
        Binding {
            target: decided.unwrap_or_else(|| Target::App(offering[0])),
            is_decided: decided.is_some(),
            offering,
        }
    }

    /// Who the profile names for this one.
    pub fn choice<T: Offer>(&self, offer: &T) -> Option<Target<'_>> {
        T::choices(self).get(offer).map(|name| Target::named(name))
    }

    /// Names who answers this one, or leaves it to what the applications offer.
    pub fn choose<T: Offer>(&mut self, offer: &T, target: Option<String>) {
        let choices = T::choices_mut(self);
        match target {
            Some(name) => choices.insert(offer.clone(), name),
            None => choices.remove(offer),
        };
    }

    /// Names that stand for nothing, given the applications of the profile.
    pub(crate) fn problems(&self, manifests: &AppManifests, used: &BTreeSet<&str>) -> Vec<String> {
        let preferred = self
            .prefer
            .iter()
            .filter(|name| *name != HOST && !used.contains(name.as_str()))
            .map(|name| format!("'{name}' in 'use.prefer' is not an application of the profile"));
        preferred
            .chain(self.empty_choices::<CommandName>(manifests, used))
            .chain(self.empty_choices::<OpenTarget>(manifests, used))
            .collect()
    }

    fn empty_choices<T: Offer>(
        &self,
        manifests: &AppManifests,
        used: &BTreeSet<&str>,
    ) -> impl Iterator<Item = String> {
        T::choices(self).iter().filter_map(|(offer, name)| {
            let Target::App(id) = Target::named(name) else {
                return None;
            };
            let place = format!("'{id}' for '{}' in '{}'", offer.as_str(), T::PLACE);
            if !used.contains(id) {
                return Some(format!("{place} is not an application of the profile"));
            }
            // One this `ppm` is too old to understand is reported by the list of applications.
            let app = manifests.apps.get(id)?;
            let is_offered = T::offered_by(app).any(|offered| offered == offer);
            (!is_offered).then(|| format!("{place} does not offer this"))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn manifests() -> AppManifests {
        let entry = |commands: Value| {
            json!({
                "name": "N", "target_dir": "D", "provides": {"commands": commands},
                "version_check": {"type": "github_release", "repo": "o/r"}, "package": {"type": "zip"}
            })
        };
        let mut editor = entry(json!({}));
        editor["dependencies"] = json!(["runtime"]);
        serde_json::from_value(json!({"apps": {
            "editor": editor,
            "runtime": entry(json!({"node": "node.exe"})),
            "git": entry(json!({"Git": "cmd/git.exe", "ssh": "usr/bin/ssh.exe"})),
            "openssh": entry(json!({"ssh": "ssh.exe"})),
            "elsewhere": entry(json!({"other": "other.exe"}))
        }}))
        .expect("apps")
    }

    fn profile(apps: &[&str], choices: Value) -> Profile {
        serde_json::from_value(json!({"apps": apps, "use": choices})).expect("profile")
    }

    /// Who answers `command`, and between how many the choice was left to chance.
    fn answer(apps: &[&str], choices: Value, command: &str) -> Option<(String, usize)> {
        let (manifests, profile) = (manifests(), profile(apps, choices));
        let name = CommandName::try_from(command.to_string()).expect("a name");
        let bindings = bindings::<CommandName>(&profile, &manifests, |_| true);
        let binding = bindings.get(&name)?;
        let target = match binding.target {
            Target::App(id) => id.to_string(),
            Target::Host => "the PC".to_string(),
            Target::Nobody => "nobody".to_string(),
        };
        Some((target, binding.undecided().len()))
    }

    #[test]
    fn the_documented_order_decides_who_answers() {
        let both = ["openssh", "git", "editor"];
        for (choices, command, expected) in [
            (json!({}), "git", Some(("git", 0))),
            // Two offer it: the first by name, and the profile is told.
            (json!({}), "ssh", Some(("git", 2))),
            (json!({"prefer": ["openssh"]}), "ssh", Some(("openssh", 0))),
            (
                json!({"prefer": ["editor", "openssh"]}),
                "ssh",
                Some(("openssh", 0)),
            ),
            (json!({"prefer": ["host", "openssh"]}), "ssh", Some(("the PC", 0))),
            (
                json!({"prefer": ["openssh"], "commands": {"SSH": "git"}}),
                "ssh",
                Some(("git", 0)),
            ),
            (json!({"commands": {"git": "none"}}), "git", Some(("nobody", 0))),
            (json!({"commands": {"git": "host"}}), "git", Some(("the PC", 0))),
            // Turned off although no application offers it.
            (json!({"commands": {"curl": "none"}}), "curl", Some(("nobody", 0))),
            // Comes with the editor, which depends on it.
            (json!({}), "node", Some(("runtime", 0))),
            (json!({}), "other", None),
        ] {
            assert_eq!(
                answer(&both, choices.clone(), command),
                expected.map(|(target, undecided)| (target.to_string(), undecided)),
                "{command} with {choices}"
            );
        }
    }

    #[test]
    fn an_application_that_is_not_installed_answers_nothing() {
        let (manifests, profile) = (manifests(), profile(&["git"], json!({})));
        assert!(bindings::<CommandName>(&profile, &manifests, |_| false).is_empty());
    }

    #[test]
    fn choices_that_name_nothing_are_reported() {
        let manifests = manifests();
        let profile = profile(
            &["git"],
            json!({"prefer": ["host", "openssh"], "commands": {
                "git": "git", "ssh": "openssh", "code": "git", "curl": "none"
            }}),
        );
        let used = manifests.with_dependencies(&profile.apps);

        let problems = profile.wiring.problems(&manifests, &used);

        assert_eq!(problems.len(), 3, "{problems:?}");
        for (problem, named) in problems
            .iter()
            .zip(["use.prefer", "'git' for 'code'", "'openssh' for 'ssh'"])
        {
            assert!(problem.contains(named), "{problem}");
        }
    }

    #[test]
    fn links_and_files_are_offered_and_chosen_like_commands() {
        let entry = |opens: Value| {
            json!({
                "name": "N", "target_dir": "D", "executable": "n.exe", "provides": {"opens": opens},
                "version_check": {"type": "github_release", "repo": "o/r"}, "package": {"type": "zip"}
            })
        };
        let manifests: AppManifests = serde_json::from_value(json!({"apps": {
            "browser": entry(json!(["HTTPS", ".html", ".pdf"])),
            "reader": entry(json!([".PDF"]))
        }}))
        .expect("apps");
        let profile = profile(
            &["browser", "reader"],
            json!({"opens": {".Pdf": "reader", "mailto": "host", "https": "reader"}}),
        );

        let targets: Vec<(&str, Target<'_>)> = bindings::<OpenTarget>(&profile, &manifests, |_| true)
            .into_iter()
            .map(|(target, binding)| (target.as_str(), binding.target))
            .collect();

        assert_eq!(
            targets,
            [
                (".html", Target::App("browser")),
                (".pdf", Target::App("reader")),
                ("https", Target::App("reader")),
                ("mailto", Target::Host),
            ]
        );
        let used = manifests.with_dependencies(&profile.apps);
        assert_eq!(
            profile.wiring.problems(&manifests, &used),
            ["'reader' for 'https' in 'use.opens' does not offer this"]
        );
    }

    #[test]
    fn what_is_neither_a_link_nor_a_file_type_does_not_load() {
        for target in ["", ".", "c", "file", "https:", "pdf/x", ".a b", ".exe", "1a"] {
            assert!(
                OpenTarget::try_from(target.to_string()).is_err(),
                "'{target}' was accepted"
            );
        }
    }

    #[test]
    fn a_command_that_could_not_work_does_not_load() {
        for (commands, cause) in [
            (json!({"git.exe": "git.exe"}), "without '.exe'"),
            (json!({r"..\git": "git.exe"}), "not the name of a command"),
            (json!({"code.cmd": "bin/code.cmd"}), "without '.exe'"),
            (json!({"code": "bin/code"}), "neither an .exe file"),
            (json!({"git": "../git.exe"}), "must stay inside"),
        ] {
            let error = serde_json::from_value::<Provides>(json!({"commands": commands}))
                .expect_err("a mistake")
                .to_string();
            assert!(error.contains(cause), "{error}");
        }
    }
}
