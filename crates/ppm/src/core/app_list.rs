//! The applications a portable root knows: the catalog's and the user's own, as one list.
//!
//! `.ppm/catalog.json` is the last catalog this root received and is replaced as a whole;
//! `.ppm/apps.json` is the user's and never overwritten. Where both define an id, the user's
//! entry counts.

use anyhow::{Context, Result, bail};
use semver::Version;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io::Write;
use std::path::Path;

use crate::core::config::{AppDefinition, AppManifests, is_valid_app_id};
use crate::core::layout::PortableLayout;

/// Everything the root's two lists define.
#[derive(Debug, Clone)]
pub struct AppList {
    /// Every application that can be opened and uninstalled. Each dependency is defined too.
    pub manifests: AppManifests,
    /// Applications that cannot be installed or updated, by id. One that this `ppm` never
    /// understood is not in `manifests`.
    pub withheld: BTreeMap<String, Withheld>,
}

/// An application of the catalog that cannot be installed or updated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Withheld {
    pub name: String,
    pub description: Option<String>,
    pub reason: WithheldReason,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WithheldReason {
    /// The catalog dropped it.
    NoLongerOffered,
    /// The catalog describes it in a way this `ppm` does not know. The version is the one the
    /// entry asks for, where it names one.
    NeedsNewerPpm(Option<Version>),
}

impl fmt::Display for WithheldReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoLongerOffered => f.write_str("is no longer in the catalog"),
            Self::NeedsNewerPpm(Some(version)) => write!(f, "needs ppm {version} or newer"),
            Self::NeedsNewerPpm(None) => f.write_str("needs a newer ppm"),
        }
    }
}

impl AppList {
    /// Reads the root's lists. Fails when the root is not set up.
    pub fn read(root: &Path) -> Result<Self> {
        let layout = PortableLayout::new(root);
        let own = layout.own_apps();
        if !own.is_file() {
            bail!(
                "'{}' does not exist. Run 'ppm init' to set this folder up.",
                own.display()
            );
        }
        let own_apps = AppManifests::load_from_file(&own)?;
        let catalog = HeldCatalog::read(root)?.unwrap_or_default();
        Self::merge(catalog, own_apps).with_context(|| format!("Invalid manifest '{}'", own.display()))
    }

    fn merge(catalog: HeldCatalog, own: AppManifests) -> Result<Self> {
        let Understood {
            apps: mut defined,
            mut withheld,
        } = catalog.understood();

        let own_ids: BTreeSet<String> = own.apps.keys().cloned().collect();
        withheld.retain(|id, _| !own_ids.contains(id));
        defined.extend(own.apps);
        withhold_without_dependencies(&mut defined, &mut withheld, &own_ids);

        let manifests = AppManifests {
            schema: own.schema,
            apps: defined,
        };
        manifests.check_references()?;
        Ok(Self { manifests, withheld })
    }

    /// What can be installed: nothing withheld, and nothing that needs something withheld.
    pub fn offered(&self) -> AppManifests {
        let mut offered = self.manifests.clone();
        offered.apps.retain(|id, _| !self.withheld.contains_key(id));
        while let Some(id) = first_without_dependency(&offered.apps) {
            offered.apps.remove(&id);
        }
        offered
    }

    /// Fails when `app_id` cannot be installed or updated, saying why.
    pub fn check_offered(&self, app_id: &str) -> Result<()> {
        match self.withheld.get(app_id) {
            Some(withheld) => bail!("{} {}", withheld.name, withheld.reason),
            None => Ok(()),
        }
    }

    /// The applications worth showing: all but those the catalog dropped and the root does not
    /// hold.
    pub fn listed(&self, root: &Path) -> impl Iterator<Item = (&String, &AppDefinition)> {
        self.manifests.apps.iter().filter(move |(id, app)| {
            let is_dropped = self
                .withheld
                .get(*id)
                .is_some_and(|withheld| withheld.reason == WithheldReason::NoLongerOffered);
            !is_dropped || app.is_installed_any_arch(root)
        })
    }

    /// The withheld applications this `ppm` never understood, so that nothing but their name is
    /// known.
    pub fn unknown(&self) -> impl Iterator<Item = (&String, &Withheld)> {
        self.withheld
            .iter()
            .filter(|(id, _)| !self.manifests.apps.contains_key(*id))
    }
}

/// A list without withheld applications, as `apps.json` alone gives one.
impl From<AppManifests> for AppList {
    fn from(manifests: AppManifests) -> Self {
        Self {
            manifests,
            withheld: BTreeMap::new(),
        }
    }
}

fn first_without_dependency(apps: &BTreeMap<String, AppDefinition>) -> Option<String> {
    apps.iter()
        .find(|(_, app)| missing_dependency(app, apps).is_some())
        .map(|(id, _)| id.clone())
}

fn missing_dependency<'a>(
    app: &'a AppDefinition,
    apps: &BTreeMap<String, AppDefinition>,
) -> Option<&'a String> {
    app.dependencies
        .iter()
        .flatten()
        .find(|dependency| !apps.contains_key(*dependency))
}

/// Takes the catalog's applications whose dependency is not defined out of `defined`: the catalog
/// defines every dependency, so this `ppm` did not understand that one. The user's own entries
/// stay, for the reference check to name the mistake.
fn withhold_without_dependencies(
    defined: &mut BTreeMap<String, AppDefinition>,
    withheld: &mut BTreeMap<String, Withheld>,
    own: &BTreeSet<String>,
) {
    loop {
        let found = defined.iter().find_map(|(id, app)| {
            let dependency = missing_dependency(app, defined)?;
            (!own.contains(id)).then(|| (id.clone(), dependency.clone()))
        });
        let Some((id, dependency)) = found else {
            return;
        };
        let app = defined.remove(&id).expect("invariant: the id was just found");
        let reason = withheld
            .get(&dependency)
            .map_or(WithheldReason::NeedsNewerPpm(None), |other| other.reason.clone());
        withheld.insert(
            id,
            Withheld {
                name: app.name,
                description: app.description,
                reason,
            },
        );
    }
}

/// The catalog as `.ppm/catalog.json` keeps it.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct HeldCatalog {
    /// When the catalog was published, in Unix seconds. A later catalog has a larger one.
    pub published: u64,
    /// The entries as published. Each is read on its own, so one that this `ppm` does not
    /// understand leaves the others usable, and a newer `ppm` in the same root understands it.
    pub apps: BTreeMap<String, Value>,
    /// The last understood definition of every application that is no longer in `apps` or no
    /// longer understood there: what is installed can still be opened and uninstalled.
    pub kept: BTreeMap<String, Value>,
}

/// The part of a held catalog this `ppm` can use.
struct Understood {
    apps: BTreeMap<String, AppDefinition>,
    withheld: BTreeMap<String, Withheld>,
}

impl HeldCatalog {
    /// The root's catalog, or `None` when it has not received one yet.
    pub fn read(root: &Path) -> Result<Option<Self>> {
        let path = PortableLayout::new(root).catalog();
        let content = match fs::read(&path) {
            Ok(content) => content,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error).with_context(|| format!("Failed to read '{}'", path.display())),
        };
        serde_json::from_slice(&content).map(Some).with_context(|| {
            format!(
                "'{}' is damaged. Delete it and run 'ppm init' to download it again",
                path.display()
            )
        })
    }

    pub fn write(&self, root: &Path) -> Result<()> {
        replace_json(&PortableLayout::new(root).catalog(), self)
    }

    /// The catalog that follows this one with `apps`, keeping what would otherwise be lost.
    pub fn succeeded_by(&self, published: u64, apps: BTreeMap<String, Value>) -> Self {
        let mut kept = self.kept.clone();
        kept.extend(
            self.apps
                .iter()
                .filter(|(id, entry)| read_entry(id, entry).is_ok())
                .map(|(id, entry)| (id.clone(), entry.clone())),
        );
        kept.retain(|id, _| apps.get(id).is_none_or(|entry| read_entry(id, entry).is_err()));
        Self {
            published,
            apps,
            kept,
        }
    }

    /// Whether this `ppm` can use the catalog's own entry for `id`.
    pub fn offers(&self, id: &str) -> bool {
        self.apps
            .get(id)
            .is_some_and(|entry| read_entry(id, entry).is_ok())
    }

    fn understood(&self) -> Understood {
        let mut apps = BTreeMap::new();
        let mut withheld = BTreeMap::new();
        for (id, entry) in &self.apps {
            if !is_valid_app_id(id) {
                tracing::warn!("The catalog's entry '{id}' has an id this ppm does not accept");
                continue;
            }
            match read_entry(id, entry) {
                Ok(app) => {
                    apps.insert(id.clone(), app);
                }
                Err(reason) => {
                    withheld.insert(id.clone(), Withheld::describing(id, entry, reason));
                }
            }
        }
        for (id, entry) in &self.kept {
            if apps.contains_key(id) {
                continue;
            }
            // Read once before it was kept, so it fails only after an incompatible change of ppm.
            match serde_json::from_value::<AppDefinition>(entry.clone()) {
                Ok(app) => {
                    withheld
                        .entry(id.clone())
                        .or_insert_with(|| Withheld::describing(id, entry, WithheldReason::NoLongerOffered));
                    apps.insert(id.clone(), app);
                }
                Err(error) => tracing::warn!("The kept entry '{id}' could not be read: {error}"),
            }
        }
        Understood { apps, withheld }
    }
}

impl Withheld {
    fn describing(id: &str, entry: &Value, reason: WithheldReason) -> Self {
        let text = |field: &str| entry.get(field).and_then(Value::as_str).map(str::to_string);
        Self {
            name: text("name").unwrap_or_else(|| id.to_string()),
            description: text("description"),
            reason,
        }
    }
}

/// Reads one entry of the catalog, or says why this `ppm` cannot use it.
///
/// # Why `requires_ppm` is looked at first
/// An entry that needs a newer `ppm` may hold fields this one rejects, and the version to get is
/// more use than the name of the field.
fn read_entry(id: &str, entry: &Value) -> Result<AppDefinition, WithheldReason> {
    let required = entry
        .get("requires_ppm")
        .and_then(Value::as_str)
        .and_then(|version| Version::parse(version).ok());
    if let Some(required) = required
        && required > own_version()
    {
        return Err(WithheldReason::NeedsNewerPpm(Some(required)));
    }
    serde_json::from_value(entry.clone()).map_err(|error| {
        tracing::debug!("The catalog's entry '{id}' is not understood: {error}");
        WithheldReason::NeedsNewerPpm(None)
    })
}

fn own_version() -> Version {
    Version::parse(env!("CARGO_PKG_VERSION")).expect("invariant: Cargo accepts only semantic versions")
}

/// Writes `value` to `path` in one step, so that a reader or an interruption never meets half of
/// it.
pub fn replace_json(path: &Path, value: &impl Serialize) -> Result<()> {
    let mut content = serde_json::to_vec_pretty(value)?;
    content.push(b'\n');
    replace_file(path, &content)
}

/// Replaces the content of `path` in one step.
///
/// # Why not `persist`
/// It fails while another process reads the file. The standard library's rename does not.
pub(crate) fn replace_file(path: &Path, content: &[u8]) -> Result<()> {
    let directory = path.parent().expect("invariant: the file lies in a folder");
    let replace = || -> std::io::Result<()> {
        let mut file = tempfile::NamedTempFile::new_in(directory)?;
        file.write_all(content)?;
        fs::rename(file.into_temp_path(), path)
    };
    replace().with_context(|| format!("Failed to write '{}'", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn entry(name: &str, extra: Value) -> Value {
        let mut entry = json!({
            "name": name, "target_dir": name, "executable": "app.exe",
            "version_check": {"type": "github_release", "repo": "o/r"}, "package": {"type": "zip"}
        });
        entry
            .as_object_mut()
            .expect("object")
            .extend(extra.as_object().expect("object").clone());
        entry
    }

    fn entries(value: Value) -> BTreeMap<String, Value> {
        serde_json::from_value(value).expect("a map of entries")
    }

    fn first(apps: Value) -> HeldCatalog {
        HeldCatalog::default().succeeded_by(1, entries(apps))
    }

    fn own(apps: Value) -> AppManifests {
        serde_json::from_value(json!({ "apps": apps })).expect("own apps")
    }

    fn ids(list: &AppManifests) -> Vec<&str> {
        list.apps.keys().map(String::as_str).collect()
    }

    #[test]
    fn the_users_entry_counts_where_both_define_an_id() {
        let catalog = first(json!({"a": entry("Catalog A", json!({})), "b": entry("B", json!({}))}));

        let list = AppList::merge(
            catalog,
            own(json!({"a": entry("My A", json!({})), "c": entry("C", json!({}))})),
        )
        .expect("merge");

        assert_eq!(ids(&list.manifests), ["a", "b", "c"]);
        assert_eq!(list.manifests.apps["a"].name, "My A");
    }

    #[test]
    fn an_entry_for_a_newer_ppm_is_named_and_leaves_the_others_usable() {
        let catalog = first(json!({
            "ok": entry("Ok", json!({})),
            "future": entry("Future", json!({"requires_ppm": "999.1.0", "sandbox": "strict"})),
            "odd": entry("Odd", json!({"unheard_of": true})),
            "user": entry("User", json!({"dependencies": ["future"]})),
            "past": entry("Past", json!({"requires_ppm": "0.1.0"}))
        }));

        let list = AppList::merge(catalog, own(json!({}))).expect("merge");

        assert_eq!(ids(&list.manifests), ["ok", "past"]);
        let reasons: Vec<String> = list
            .unknown()
            .map(|(id, withheld)| format!("{id}: {} {}", withheld.name, withheld.reason))
            .collect();
        assert_eq!(
            reasons,
            [
                "future: Future needs ppm 999.1.0 or newer",
                "odd: Odd needs a newer ppm",
                // It cannot run without the engine this ppm does not understand.
                "user: User needs ppm 999.1.0 or newer",
            ]
        );
    }

    #[test]
    fn a_dropped_application_stays_defined_but_is_not_offered() {
        let root = tempfile::tempdir().expect("root");
        let catalog = first(json!({"gone": entry("Gone", json!({})), "stays": entry("Stays", json!({}))}))
            .succeeded_by(2, entries(json!({"stays": entry("Stays", json!({}))})))
            .succeeded_by(3, entries(json!({"stays": entry("Stays", json!({}))})));

        let list = AppList::merge(
            catalog.clone(),
            own(json!({"mine": entry("Mine", json!({"dependencies": ["gone"]}))})),
        )
        .expect("a dropped dependency does not break the user's list");

        assert_eq!(ids(&list.manifests), ["gone", "mine", "stays"]);
        assert_eq!(ids(&list.offered()), ["stays"]);
        assert_eq!(
            list.check_offered("gone").expect_err("not offered").to_string(),
            "Gone is no longer in the catalog"
        );
        let listed = || {
            list.listed(root.path())
                .map(|(id, _)| id.as_str())
                .collect::<Vec<_>>()
        };
        assert_eq!(listed(), ["mine", "stays"]);
        let directory = root.path().join("Apps/x64/Gone");
        fs::create_dir_all(&directory).expect("app folder");
        fs::write(directory.join("app.exe"), b"MZ").expect("executable");
        assert_eq!(listed(), ["gone", "mine", "stays"]);

        // Back in the catalog, it is an application like any other.
        let returned = catalog.succeeded_by(4, entries(json!({"gone": entry("Gone", json!({}))})));
        let list = AppList::merge(returned, own(json!({}))).expect("merge");
        assert!(list.check_offered("gone").is_ok());
    }

    #[test]
    fn an_entry_that_moves_beyond_this_ppm_keeps_its_last_understood_definition() {
        let newer = json!({"requires_ppm": "999.0.0", "executable": "new.exe"});
        let catalog = first(json!({"a": entry("A", json!({}))}))
            .succeeded_by(2, entries(json!({"a": entry("A", newer)})));

        let list = AppList::merge(catalog, own(json!({}))).expect("merge");

        assert_eq!(
            list.manifests.apps["a"]
                .executable
                .as_ref()
                .map(|path| path.as_str()),
            Some("app.exe")
        );
        assert_eq!(
            list.check_offered("a").expect_err("not offered").to_string(),
            "A needs ppm 999.0.0 or newer"
        );
        assert_eq!(list.unknown().count(), 0);
    }

    #[test]
    fn an_undefined_dependency_of_the_users_own_entry_is_an_error() {
        let error = AppList::merge(
            first(json!({})),
            own(json!({"mine": entry("Mine", json!({"dependencies": ["typo"]}))})),
        )
        .expect_err("undefined dependency");
        assert!(error.to_string().contains("'typo'"), "{error}");
    }
}
