//! The profiles of a portable root: `.ppm/profiles.json`.
//!
//! Applications are installed once under `Apps/`. A profile names the ones it uses, and each
//! profile has a user profile and saved state of its own under `Profiles/<id>/`.

use std::borrow::Borrow;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use portable_profile::color_of;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::core::app_list::{AppList, replace_json};
use crate::core::config::{AppManifests, is_valid_app_id};
use crate::core::layout::PortableLayout;
use crate::core::registered::with_registered_links;
use crate::core::relpath::RelativePath;
use crate::core::wiring::{CommandName, Offer, OpenTarget, Target, Use, bindings};

/// The profile used where `profiles.json` names no other.
pub const DEFAULT_PROFILE: &str = "default";

/// The name of a profile, which is also the name of its folder.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ProfileId(String);

impl ProfileId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl ProfileId {
    // Why 32: enough to recognize the name, and it leaves room for the paths below the folder.
    const DERIVED_LENGTH: usize = 32;

    /// The id for a new profile the user calls `name`, one that `is_free`.
    ///
    /// # Ex
    /// `At work` -> `at-work`, or `at-work-2` where that is taken; `কাজ` -> `profile`
    pub fn for_name(name: &str, is_free: impl Fn(&Self) -> bool) -> Self {
        let words: Vec<String> = name
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|word| !word.is_empty())
            .map(str::to_ascii_lowercase)
            .collect();
        let mut base = words.join("-");
        base.truncate(Self::DERIVED_LENGTH);
        if base.is_empty() {
            base = "profile".to_string();
        }
        std::iter::once(base.clone())
            .chain((2_u32..).map(|number| format!("{base}-{number}")))
            // Ex: `con` cannot name a folder, `con-2` can.
            .filter_map(|id| Self::try_from(id).ok())
            .find(is_free)
            .expect("invariant: there are more numbers than profiles")
    }
}

impl TryFrom<String> for ProfileId {
    type Error = anyhow::Error;

    fn try_from(id: String) -> Result<Self> {
        if !is_valid_app_id(&id) || !is_own_file_name(&id) {
            bail!(
                "Profile id '{id}' cannot name a folder: use ASCII letters, digits, '.', '_' and '-', and no \
                 name Windows reserves"
            );
        }
        Ok(Self(id))
    }
}

/// Whether Windows takes `name` as the name of a file and changes nothing about it.
///
/// # Ex
/// `work` -> true; `..`, `work.` (the dot is dropped), `NUL` (a device) -> false
fn is_own_file_name(name: &str) -> bool {
    std::path::absolute(name).is_ok_and(|path| path.file_name().is_some_and(|found| found == name))
}

impl From<ProfileId> for String {
    fn from(id: ProfileId) -> Self {
        id.0
    }
}

impl Borrow<str> for ProfileId {
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for ProfileId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// In the published schema an id is a plain string; the rule is enforced when the file is read.
impl JsonSchema for ProfileId {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        String::schema_name()
    }

    fn inline_schema() -> bool {
        true
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        String::json_schema(generator)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Profiles {
    #[serde(rename = "$schema", skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
    /// The profile applications are started and installed in. `default` when absent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default: Option<ProfileId>,
    pub profiles: BTreeMap<ProfileId, Profile>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    /// The name shown for the profile. Its id when absent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The mark on the taskbar buttons of the profile's applications. The portable badge when
    /// absent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub badge: Option<Badge>,
    /// The applications the profile uses, by id. What they depend on comes along by itself.
    pub apps: Vec<String>,
    /// Variables for every application of the profile. They count before an application's own
    /// `env`. The templates `{root}`, `{profile}` (the profile's folder), `{home}` and `{arch}`
    /// expand.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    /// Who answers when an application of the profile asks for a command. Needed only where the
    /// applications do not decide it by themselves.
    #[serde(default, rename = "use", skip_serializing_if = "Use::is_empty")]
    pub wiring: Use,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(
    untagged,
    expecting = "a badge is either { \"color\": \"#rrggbb\", \"label\": \"1 or 2 characters, optional\" } or \
                 { \"icon\": \"relative/path.ico\" }"
)]
pub enum Badge {
    Color(ColorBadge),
    Icon(IconBadge),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ColorBadge {
    pub color: BadgeColor,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<BadgeLabel>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IconBadge {
    /// An `.ico` or `.png` file, relative to the portable root.
    pub icon: RelativePath,
}

/// A colour as `#rrggbb`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(try_from = "String", into = "String")]
pub struct BadgeColor(#[schemars(regex(pattern = r"^#[0-9a-fA-F]{6}$"))] String);

impl TryFrom<String> for BadgeColor {
    type Error = anyhow::Error;

    fn try_from(text: String) -> Result<Self> {
        if text.strip_prefix('#').and_then(color_of).is_none() {
            bail!("'{text}' is not a colour of the form #rrggbb");
        }
        Ok(Self(text))
    }
}

impl BadgeColor {
    /// The colour as `0xrrggbb`.
    pub fn as_number(&self) -> u32 {
        let [red, green, blue] = self.rgb();
        u32::from_be_bytes([0, red, green, blue])
    }

    fn rgb(&self) -> [u8; 3] {
        color_of(&self.0[1..]).expect("invariant: checked when the colour was read")
    }
}

impl From<BadgeColor> for String {
    fn from(color: BadgeColor) -> Self {
        color.0
    }
}

/// The one or two characters a badge has room for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(try_from = "String", into = "String")]
pub struct BadgeLabel(#[schemars(length(min = 1, max = 2))] String);

impl TryFrom<String> for BadgeLabel {
    type Error = anyhow::Error;

    fn try_from(text: String) -> Result<Self> {
        if !(1..=2).contains(&text.chars().count()) || text.chars().any(char::is_control) {
            bail!("The badge label '{text}' must have 1 or 2 characters");
        }
        Ok(Self(text))
    }
}

impl From<BadgeLabel> for String {
    fn from(label: BadgeLabel) -> Self {
        label.0
    }
}

impl Profile {
    /// What the user calls the profile, whose id is `id`.
    pub fn shown_name<'a>(&'a self, id: &'a ProfileId) -> &'a str {
        self.name.as_deref().unwrap_or(id.as_str())
    }

    pub fn uses(&self, app_id: &str) -> bool {
        self.apps.iter().any(|enabled| enabled == app_id)
    }
}

impl Profiles {
    /// One profile, `default`, that uses `apps`.
    pub fn with_default(apps: Vec<String>) -> Self {
        let id = ProfileId(DEFAULT_PROFILE.to_string());
        let profile = Profile {
            apps,
            ..Profile::default()
        };
        Self {
            schema: Some("./profiles.schema.json".to_string()),
            default: None,
            profiles: BTreeMap::from([(id, profile)]),
        }
    }

    pub fn read(root: &Path) -> Result<Self> {
        let path = PortableLayout::new(root).profiles();
        let content =
            fs::read_to_string(&path).with_context(|| format!("Failed to read '{}'", path.display()))?;
        let invalid = || format!("Invalid profiles '{}'", path.display());
        let profiles: Self = serde_json::from_str(&content).with_context(invalid)?;
        profiles.check().with_context(invalid)?;
        Ok(profiles)
    }

    pub fn write(&self, root: &Path) -> Result<()> {
        replace_json(&PortableLayout::new(root).profiles(), self)
    }

    /// The profile applications are started and installed in.
    pub fn default_profile(&self) -> (&ProfileId, &Profile) {
        self.profiles
            .get_key_value(self.default_id())
            .expect("invariant: the default profile was checked when the file was read")
    }

    /// The profile named `id`, or the default one.
    pub fn select(&self, id: Option<&str>) -> Result<(&ProfileId, &Profile)> {
        match id {
            None => Ok(self.default_profile()),
            Some(id) => self.profiles.get_key_value(id).ok_or_else(|| {
                let known: Vec<&str> = self.profiles.keys().map(ProfileId::as_str).collect();
                anyhow!(
                    "No profile '{id}' in .ppm/profiles.json. There {}: {}",
                    if known.len() == 1 { "is" } else { "are" },
                    known.join(", ")
                )
            }),
        }
    }

    pub fn select_mut(&mut self, id: Option<&str>) -> Result<&mut Profile> {
        let id = self.select(id)?.0.clone();
        Ok(self
            .profiles
            .get_mut(&id)
            .expect("invariant: the profile was just found"))
    }

    fn default_id(&self) -> &str {
        self.default.as_ref().map_or(DEFAULT_PROFILE, ProfileId::as_str)
    }

    fn check(&self) -> Result<()> {
        if !self.profiles.contains_key(self.default_id()) {
            bail!("The default profile '{}' is not defined", self.default_id());
        }
        // Windows compares file names without case, so two such profiles would share a folder.
        let mut folders = BTreeMap::new();
        for id in self.profiles.keys() {
            if let Some(other) = folders.insert(id.as_str().to_lowercase(), id) {
                bail!("The profiles '{other}' and '{id}' would use the same folder");
            }
        }
        Ok(())
    }

    /// The ids of the profiles that use `app_id`.
    pub fn users_of(&self, app_id: &str) -> impl Iterator<Item = &ProfileId> {
        self.profiles
            .iter()
            .filter(move |(_, profile)| profile.uses(app_id))
            .map(|(id, _)| id)
    }

    /// What is wrong with the profiles, given the applications there are.
    pub fn problems(&self, list: &AppList, layout: &PortableLayout<'_>) -> Result<Vec<String>> {
        self.with_their_applications(list, layout, |id, profile, manifests| {
            let apps = profile
                .apps
                .iter()
                .filter_map(move |app_id| Some(format!("Profile '{id}': {}", app_problem(list, app_id)?)));
            let icon = profile.badge.as_ref().and_then(Badge::problem);
            let used = manifests.with_dependencies(&profile.apps);
            let choices = profile.wiring.problems(manifests, &used);
            apps.chain(
                icon.into_iter()
                    .chain(choices)
                    .map(move |problem| format!("Profile '{id}': {problem}")),
            )
            .collect()
        })
    }

    /// Everything `say` has to say about each profile, given the applications as they are in it.
    fn with_their_applications(
        &self,
        list: &AppList,
        layout: &PortableLayout<'_>,
        say: impl Fn(&ProfileId, &Profile, &AppManifests) -> Vec<String>,
    ) -> Result<Vec<String>> {
        let mut said = Vec::new();
        for (id, profile) in &self.profiles {
            let manifests = with_registered_links(list.manifests.clone(), &layout.profile(id.as_str()))?;
            said.extend(say(id, profile, &manifests));
        }
        Ok(said)
    }

    /// What several applications of a profile offer without the profile choosing one. It works, but
    /// maybe not as the user expects.
    pub fn undecided(&self, list: &AppList, layout: &PortableLayout<'_>) -> Result<Vec<String>> {
        self.with_their_applications(list, layout, |id, profile, manifests| {
            let commands = undecided_in::<CommandName>(profile, manifests);
            let opens = undecided_in::<OpenTarget>(profile, manifests);
            commands
                .into_iter()
                .chain(opens)
                .map(move |hint| format!("Profile '{id}': {hint}"))
                .collect()
        })
    }
}

fn app_problem(list: &AppList, app_id: &str) -> Option<String> {
    match list.manifests.apps.get(app_id) {
        Some(app) if app.executable.is_some() => None,
        Some(_) => Some(format!(
            "'{app_id}' cannot be started and comes along with what depends on it; take it out of 'apps'"
        )),
        // An entry this `ppm` is too old to understand exists all the same.
        None if list.withheld.contains_key(app_id) => None,
        None => Some(format!("no application '{app_id}' in the catalog or apps.json")),
    }
}

impl Badge {
    /// The badge as the engine draws it.
    pub fn resolve(&self, root: &Path) -> portable_profile::Badge {
        match self {
            Self::Color(ColorBadge { color, label }) => portable_profile::Badge::Disc {
                color: color.rgb(),
                label: label.clone().map(String::from).unwrap_or_default(),
            },
            Self::Icon(IconBadge { icon }) => portable_profile::Badge::Icon(root.join(icon.as_path())),
        }
    }

    fn problem(&self) -> Option<String> {
        let Self::Icon(IconBadge { icon }) = self else {
            return None;
        };
        let is_supported = icon.as_path().extension().is_some_and(|extension| {
            extension.eq_ignore_ascii_case("ico") || extension.eq_ignore_ascii_case("png")
        });
        (!is_supported).then(|| format!("the badge's icon '{icon}' is not an .ico or .png file"))
    }
}

fn undecided_in<T: Offer>(profile: &Profile, manifests: &AppManifests) -> Vec<String> {
    bindings::<T>(profile, manifests, |_| true)
        .into_iter()
        .filter(|(_, binding)| !binding.undecided().is_empty())
        .filter_map(|(offer, binding)| {
            let Target::App(winner) = binding.target else {
                return None;
            };
            Some(format!(
                "{} all offer '{}', and '{winner}' is used. Put the one you want into \"use\": {{ \"prefer\": [...] }}",
                binding.undecided().join(", "),
                offer.as_str()
            ))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn read(content: &serde_json::Value) -> Result<Profiles> {
        let root = tempfile::tempdir().expect("root");
        let path = PortableLayout::new(root.path()).profiles();
        fs::create_dir_all(path.parent().expect(".ppm")).expect(".ppm");
        fs::write(&path, content.to_string()).expect("profiles.json");
        Profiles::read(root.path())
    }

    #[test]
    fn a_new_profile_gets_an_id_from_its_name_that_is_free_and_can_name_a_folder() {
        let id = |name: &str, taken: &[&str]| {
            ProfileId::for_name(name, |id| !taken.contains(&id.as_str())).to_string()
        };
        assert_eq!(id("At work!", &[]), "at-work");
        assert_eq!(id("At work", &["at-work", "at-work-2"]), "at-work-3");
        assert_eq!(id("কাজ", &[]), "profile");
        assert_eq!(id("..", &[]), "profile");
        assert_eq!(id("NUL", &[]), "nul-2", "Windows reserves the name");
    }

    #[test]
    fn the_documented_form_is_read_and_the_named_default_is_used() {
        let profiles = read(&json!({
            "$schema": "./profiles.schema.json",
            "default": "work",
            "profiles": {
                "work": {
                    "name": "Work",
                    "badge": {"color": "#2563eb", "label": "W"},
                    "apps": ["vscode"],
                    "env": {"GIT_AUTHOR_EMAIL": "me@company.com"}
                },
                "personal": {"badge": {"icon": "icons/home.ico"}, "apps": []}
            }
        }))
        .expect("the documented form");

        let (id, profile) = profiles.default_profile();
        assert_eq!(
            (id.as_str(), profile.apps.as_slice()),
            ("work", &["vscode".to_string()][..])
        );
        assert_eq!(profiles.select(None).expect("default").0.as_str(), "work");
        assert_eq!(
            profiles.select(Some("personal")).expect("named").0.as_str(),
            "personal"
        );
        let error = profiles.select(Some("absent")).expect_err("no such profile");
        assert!(
            error.to_string().ends_with("There are: personal, work"),
            "{error}"
        );
    }

    #[test]
    fn a_mistake_is_refused_with_its_cause() {
        let one = |profile: serde_json::Value| json!({"profiles": {"default": profile}});
        for (content, cause) in [
            (json!({"profiles": {}}), "'default' is not defined"),
            (
                json!({"default": "work", "profiles": {"default": {"apps": []}}}),
                "'work' is not defined",
            ),
            (one(json!({"apps": [], "colour": "red"})), "unknown field"),
            (one(json!({"apps": [], "badge": {"color": "blue"}})), "#rrggbb"),
            (
                one(json!({"apps": [], "badge": {"color": "#2563eb", "label": "abc"}})),
                "1 or 2 characters",
            ),
            (
                one(json!({"apps": [], "badge": {"icon": "../outside.ico"}})),
                "relative/path.ico",
            ),
            (
                json!({"profiles": {"default": {"apps": []}, "Work": {"apps": []}, "work": {"apps": []}}}),
                "same folder",
            ),
        ] {
            let error = format!("{:#}", read(&content).expect_err("a mistake"));
            assert!(error.contains(cause), "{content}: {error}");
        }
    }

    /// The id is joined onto `Profiles/`: `..` would make the portable root itself the profile.
    #[test]
    fn an_id_that_is_not_a_plain_folder_name_is_refused() {
        for valid in ["work", "client-a", "v1.2"] {
            assert!(ProfileId::try_from(valid.to_string()).is_ok(), "{valid}");
        }
        for invalid in ["", ".", "..", "work.", "a/b", r"a\b", "NUL", "a b"] {
            assert!(ProfileId::try_from(invalid.to_string()).is_err(), "{invalid:?}");
        }
    }

    #[test]
    fn unknown_and_unstartable_applications_are_named() {
        let entry = |extra: serde_json::Value| {
            let mut entry = json!({
                "name": "N", "target_dir": "D",
                "version_check": {"type": "github_release", "repo": "o/r"}, "package": {"type": "zip"}
            });
            entry
                .as_object_mut()
                .expect("object")
                .extend(extra.as_object().expect("object").clone());
            entry
        };
        let list = AppList::from(
            serde_json::from_value::<crate::core::config::AppManifests>(json!({"apps": {
                "app": entry(json!({"executable": "app.exe"})), "runtime": entry(json!({}))
            }}))
            .expect("apps"),
        );
        let profiles = read(&json!({"profiles": {"default": {
            "badge": {"icon": "badge.svg"}, "apps": ["app", "runtime", "typo"]
        }}}))
        .expect("profiles");

        let root = tempfile::tempdir().expect("a root without a started application");
        let problems = profiles
            .problems(&list, &PortableLayout::new(root.path()))
            .expect("the profiles are read");

        assert_eq!(problems.len(), 3, "{problems:?}");
        for (problem, named) in problems.iter().zip(["'runtime'", "'typo'", "badge.svg"]) {
            assert!(problem.contains(named), "{problem}");
        }
    }

    #[test]
    fn tracked_schema_is_fresh_against_the_type_model() {
        let tracked: serde_json::Value =
            serde_json::from_str(include_str!("../../../../manifests/profiles.schema.json"))
                .expect("invariant: the tracked schema is JSON");
        assert_eq!(
            schemars::schema_for!(Profiles).to_value(),
            tracked,
            "manifests/profiles.schema.json is stale: regenerate it by running `ppm schema` at the repo root"
        );
    }
}
