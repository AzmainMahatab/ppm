use crate::core::arch::CpuArch;
use crate::core::relpath::RelativePath;
use crate::core::wiring::{Provides, is_reserved_id};
use anyhow::Context;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

/// A string field that can be defined either as a single template string (with `{arch}`)
/// or as an explicit per-architecture mapping (e.g. `{"x64": "...", "arm64": "..."}`).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(untagged)]
pub enum ArchString {
    Single(String),
    PerArch(BTreeMap<String, String>),
}

impl ArchString {
    /// Resolves the string value for a specific CPU architecture.
    pub fn resolve(&self, arch: CpuArch) -> Option<String> {
        match self {
            Self::Single(s) => Some(s.replace("{arch}", arch.as_str())),
            Self::PerArch(map) => map.get(arch.as_str()).map(|s| s.replace("{arch}", arch.as_str())),
        }
    }
}

impl From<String> for ArchString {
    fn from(s: String) -> Self {
        Self::Single(s)
    }
}

impl From<&str> for ArchString {
    fn from(s: &str) -> Self {
        Self::Single(s.to_string())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AppManifests {
    #[serde(rename = "$schema", skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
    // Why: `install all`, `list`, `check`, launcher generation and `global_env` collection all
    //      iterate this map; an ordered map makes their output and install order reproducible
    //      across runs instead of following a randomized hash seed.
    pub apps: BTreeMap<String, AppDefinition>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AppDefinition {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub homepage: Option<String>,
    /// The oldest `ppm` that can use a catalog entry: an older one offers it only as needing
    /// that version. Has no effect in a user's own `apps.json`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requires_ppm: Option<semver::Version>,
    pub target_dir: RelativePath,
    /// The program that is started, inside `target_dir`. A runtime that only other applications
    /// use has none: it cannot be started and comes along with what depends on it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub executable: Option<RelativePath>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub supported_arch: Option<Vec<CpuArch>>,
    /// Arguments passed before the user's own. The `{root}`, `{profile}`, `{home}` and `{arch}`
    /// templates expand as they do in `env`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_args: Option<Vec<String>>,
    /// Start the application as administrator: Windows asks the user each time. Without it an
    /// application runs as an ordinary user, also when it demands more or `ppm` itself has more.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub administrator: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dependencies: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub env: Option<BTreeMap<String, String>>,
    /// Environment for every application of a profile that uses this entry, itself or through a
    /// dependency. Shared runtimes (engines/SDKs) own their variables here, so one block
    /// provisions the whole profile without per-app opt-in lists.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub global_env: Option<BTreeMap<String, String>>,
    /// What the other applications of a profile find in this one.
    #[serde(default, skip_serializing_if = "Provides::is_empty")]
    pub provides: Provides,
    pub version_check: VersionCheckConfig,
    pub package: PackageConfig,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub post_install: Option<PostInstallConfig>,
}

impl AppDefinition {
    /// Returns the target directory for a specific CPU architecture: `<root>/Apps/<arch>/<target_dir>`
    pub fn app_dir_for_arch(&self, root: &Path, arch: CpuArch) -> PathBuf {
        root.join("Apps").join(arch.as_str()).join(&self.target_dir)
    }

    /// Returns the full executable path for a specific CPU architecture: `<root>/Apps/<arch>/<target_dir>/<executable>`,
    /// or `None` for an entry that cannot be started.
    pub fn executable_for_arch(&self, root: &Path, arch: CpuArch) -> Option<PathBuf> {
        let executable = self.executable.as_ref()?;
        Some(self.app_dir_for_arch(root, arch).join(executable))
    }

    /// Checks if this application explicitly supports the requested architecture.
    pub fn is_supported_on_arch(&self, arch: CpuArch) -> bool {
        if let Some(supported) = &self.supported_arch {
            supported.contains(&arch)
        } else {
            true
        }
    }

    /// The build to install on a `host`: its own where the application has one, else the x64
    /// build, which Windows runs on ARM64 too. `None` when neither exists.
    pub fn best_arch_for(&self, host: CpuArch) -> Option<CpuArch> {
        [host, CpuArch::X64]
            .into_iter()
            .find(|&arch| self.is_supported_on_arch(arch) && arch.runs_on(host))
    }

    /// The build that opens on a `host`: the one installed, its own first.
    pub fn installed_arch_for(&self, root: &Path, host: CpuArch) -> Option<CpuArch> {
        [host, CpuArch::X64]
            .into_iter()
            .find(|&arch| arch.runs_on(host) && self.is_installed_for_arch(root, arch))
    }

    /// Whether the entry is a runtime that other applications use, not an application to open.
    ///
    /// Why `global_env` counts too: a folder from `ppm` 0.3 is moved into a profile with the catalog it
    /// holds, where runtimes have an `executable`. Taken for an application, a runtime would be listed
    /// in the profile, which the next catalog makes invalid.
    pub fn is_runtime(&self) -> bool {
        self.executable.is_none() || self.global_env.is_some()
    }

    /// Checks if the application is installed for a specific CPU architecture.
    ///
    /// Why the folder answers for an entry without an executable: an install moves the complete
    /// folder into place in one step, so it is there only when everything in it is.
    pub fn is_installed_for_arch(&self, root: &Path, arch: CpuArch) -> bool {
        match self.executable_for_arch(root, arch) {
            Some(executable) => executable.is_file(),
            None => self.app_dir_for_arch(root, arch).is_dir(),
        }
    }

    /// Checks if the application is installed on any supported CPU architecture.
    pub fn is_installed_any_arch(&self, root: &Path) -> bool {
        CpuArch::all()
            .iter()
            .any(|&arch| self.is_installed_for_arch(root, arch))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
// Why each variant wraps its own struct: serde ignores `deny_unknown_fields` on an internally
//      tagged enum, so with inline variant fields a typo such as `"asset_patern"` was dropped
//      without a word. serde removes the `type` tag before deserializing a newtype variant's
//      content, so a struct that denies unknown fields rejects the typo instead.
#[serde(tag = "type", rename_all = "snake_case")]
pub enum VersionCheckConfig {
    ElectronManifest(ElectronManifestCheck),
    #[serde(rename = "github_release", alias = "git_hub_release")]
    GitHubRelease(GitHubReleaseCheck),
    JsonApi(JsonApiCheck),
    RegexUrl(RegexUrlCheck),
}

/// An electron-builder `latest.yml` update manifest.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ElectronManifestCheck {
    pub url: ArchString,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url_template: Option<ArchString>,
}

/// The latest release of a GitHub repository.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GitHubReleaseCheck {
    pub repo: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asset_pattern: Option<ArchString>,
}

/// A JSON document queried with ppm's path-and-predicate syntax.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct JsonApiCheck {
    pub url: ArchString,
    pub version_key: ArchString,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url_key: Option<ArchString>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url_template: Option<ArchString>,
}

/// A page scraped with a regular expression whose first group is the version.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RegexUrlCheck {
    pub url: ArchString,
    pub regex: ArchString,
    pub url_template: ArchString,
}

/// The archive format a package is distributed in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PackageKind {
    #[serde(rename = "nsis_7z")]
    Nsis7z,
    #[serde(rename = "7z", alias = "seven_z")]
    SevenZ,
    Zip,
    Cab,
    Msi,
    Tar,
    Binary,
}

/// How an installed package is unpacked.
///
/// # Why a struct with a `type` discriminant instead of one enum variant per format
/// Six of the seven formats carried an identical `extract_subpath` field, so the internally
/// tagged enum repeated the same four-line serde attribute block six times. Worse, serde
/// silently ignores `deny_unknown_fields` for internally tagged enums, so a typo inside a
/// `package` block was dropped without a word. A plain struct keeps the JSON shape
/// byte-for-byte identical and makes the strictness real instead of advertised.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PackageConfig {
    #[serde(rename = "type")]
    pub kind: PackageKind,
    /// Subdirectory of the extracted payload to install. Not meaningful for `binary`, which
    /// has no archive to descend into.
    #[serde(
        default,
        rename = "extract_subpath",
        alias = "subpath",
        skip_serializing_if = "Option::is_none"
    )]
    pub extract_subpath: Option<RelativePath>,
    /// The 7-Zip archive inside the extracted payload that holds the application, whatever its
    /// extension says. `extract_subpath` then names a folder inside that archive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inner_archive: Option<RelativePath>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PostInstallConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remove_files: Option<Vec<RelativePath>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remove_dirs: Option<Vec<RelativePath>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub create_dirs: Option<Vec<RelativePath>>,
}

impl AppManifests {
    pub fn load_from_file(path: &Path) -> anyhow::Result<Self> {
        let content = fs::read_to_string(path)
            .with_context(|| format!("Failed to read manifest '{}'", path.display()))?;
        serde_json::from_str(&content)
            .with_context(|| format!("Failed to parse manifest '{}'", path.display()))
    }

    /// Checks what the type model alone cannot: that every app id is safe as a launcher name and
    /// that every dependency names a defined application. Path fields need no check here: a
    /// [`RelativePath`] that leaves its base directory fails to deserialize at all.
    pub fn check_references(&self) -> anyhow::Result<()> {
        for (app_id, app) in &self.apps {
            if !is_valid_app_id(app_id) {
                anyhow::bail!("App id '{app_id}' may only use ASCII letters, digits, '.', '_' and '-'");
            }

            if is_reserved_id(app_id) {
                anyhow::bail!(
                    "App id '{app_id}' has a meaning of its own in a profile's 'use'; choose another"
                );
            }

            if !app.provides.opens.is_empty() && app.executable.is_none() {
                anyhow::bail!("App '{app_id}' says what it opens, but has no 'executable' to open it with");
            }

            for dependency in app.dependencies.iter().flatten() {
                if !self.apps.contains_key(dependency) {
                    anyhow::bail!(
                        "App '{app_id}' depends on '{dependency}', which neither apps.json nor the catalog defines"
                    );
                }
            }
        }
        Ok(())
    }

    /// `app_ids` and everything they depend on, directly or not.
    pub fn with_dependencies<'a>(
        &'a self,
        app_ids: impl IntoIterator<Item = &'a String>,
    ) -> BTreeSet<&'a str> {
        let mut found = BTreeSet::new();
        let mut open: Vec<&String> = app_ids.into_iter().collect();
        while let Some(id) = open.pop() {
            if found.insert(id.as_str())
                && let Some(app) = self.apps.get(id)
            {
                open.extend(app.dependencies.iter().flatten());
            }
        }
        found
    }
}

/// Whether `id` is usable as an app id.
///
/// # Why so narrow
/// The id becomes a file name in the root (`<id>.bat`) and text inside that batch script, where
/// characters such as `&`, `|`, `%` or `"` are commands rather than text. Restricting ids to
/// characters with no meaning to cmd.exe or the file system keeps both uses safe by construction.
pub(crate) fn is_valid_app_id(id: &str) -> bool {
    !id.is_empty()
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_fields_are_rejected_at_every_level() {
        let rejected = [
            ("top level", r#"{"apps": {},"stray": 1}"#),
            (
                "app entry",
                r#"{"apps": {"a": {"name": "A","target_dir": "t","executable": "a.exe","version_check": {"type": "github_release","repo": "o/r"},"package": {"type": "binary"},"bogus": 1}}}"#,
            ),
            (
                "package",
                r#"{"apps": {"a": {"name": "A","target_dir": "t","executable": "a.exe","version_check": {"type": "github_release","repo": "o/r"},"package": {"type": "binary","bogus": 1}}}}"#,
            ),
            // Regression: serde ignores deny_unknown_fields on an internally tagged enum, so a
            // typo inside version_check was silently dropped until each variant became a struct.
            (
                "version_check variant",
                r#"{"apps": {"a": {"name": "A","target_dir": "t","executable": "a.exe","version_check": {"type": "github_release","repo": "o/r","asset_patern": "x"},"package": {"type": "binary"}}}}"#,
            ),
        ];
        for (level, json) in rejected {
            let err = serde_json::from_str::<AppManifests>(json)
                .expect_err("deny_unknown_fields must reject unknown fields");
            assert!(
                err.to_string().contains("unknown field"),
                "strictness must reject unknown field at {level}: {err}"
            );
        }
    }

    /// A manifest app built from a valid base with `overrides` merged over it.
    fn app_manifest(overrides: serde_json::Value) -> serde_json::Value {
        let mut def = serde_json::json!({
            "name": "A",
            "target_dir": "A",
            "executable": "a.exe",
            "version_check": {"type": "github_release", "repo": "o/r"},
            "package": {"type": "zip"}
        });
        def.as_object_mut()
            .expect("invariant: literal object")
            .extend(overrides.as_object().expect("invariant: literal object").clone());
        serde_json::json!({ "apps": { "a": def } })
    }

    /// Regression: manifest paths were joined unchecked, so `..` or an absolute path wrote or
    /// deleted outside the installation. Every such field is now a `RelativePath`, which cannot
    /// be deserialized from an escaping path at all.
    #[test]
    fn a_manifest_path_that_escapes_its_base_does_not_load() {
        for broken in [
            serde_json::json!({"target_dir": "../Outside"}),
            serde_json::json!({"executable": r"C:\Windows\notepad.exe"}),
            serde_json::json!({"package": {"type": "zip", "extract_subpath": "../x"}}),
            serde_json::json!({"post_install": {"remove_dirs": [r"..\.."]}}),
            serde_json::json!({"post_install": {"remove_files": [r"\\server\share\x"]}}),
        ] {
            let error = serde_json::from_value::<AppManifests>(app_manifest(broken.clone()))
                .expect_err("an escaping path must not deserialize");
            assert!(
                error.to_string().contains("must stay inside"),
                "{broken}: {error}"
            );
        }
    }

    #[test]
    fn an_undefined_dependency_is_rejected() {
        let load = |overrides| -> AppManifests {
            serde_json::from_value(app_manifest(overrides)).expect("invariant: shape is schema-valid")
        };
        assert!(load(serde_json::json!({})).check_references().is_ok());
        assert!(
            load(serde_json::json!({"dependencies": ["ghost"]}))
                .check_references()
                .is_err()
        );
    }

    #[test]
    fn a_runtime_without_an_executable_is_installed_when_its_folder_is_there() {
        let root = tempfile::tempdir().expect("root");
        let mut manifest = app_manifest(serde_json::json!({}));
        manifest["apps"]["a"]
            .as_object_mut()
            .expect("entry")
            .remove("executable");
        let manifests: AppManifests = serde_json::from_value(manifest).expect("executable is optional");
        let runtime = &manifests.apps["a"];

        assert!(!runtime.is_installed_any_arch(root.path()));
        fs::create_dir_all(root.path().join("Apps/x64/A")).expect("folder");
        assert!(runtime.is_installed_for_arch(root.path(), CpuArch::X64));
        assert_eq!(runtime.executable_for_arch(root.path(), CpuArch::X64), None);
    }

    /// An app id is written into a batch script; one carrying cmd.exe syntax would run commands.
    #[test]
    fn app_ids_that_would_inject_into_a_launcher_are_rejected() {
        for valid in ["webview2", "antigravity-manager", "tool_1.2"] {
            assert!(is_valid_app_id(valid), "{valid}");
        }
        for invalid in ["", "a&calc", "a b", "100%", "x|y", r"..\x", "café"] {
            assert!(!is_valid_app_id(invalid), "{invalid:?}");
        }
    }

    #[test]
    fn tracked_schema_is_fresh_against_the_type_model() {
        let generated = schemars::schema_for!(AppManifests).to_value();
        // Compared as JSON: the order of keys follows a serde_json feature that other crates of
        // the workspace may turn on.
        let tracked: serde_json::Value =
            serde_json::from_str(include_str!("../../../../manifests/apps.schema.json"))
                .expect("invariant: the tracked schema is JSON");
        assert_eq!(
            generated, tracked,
            "manifests/apps.schema.json is stale: regenerate it by running `ppm init` at the repo root"
        );
    }

    #[test]
    fn test_app_manifests_json_roundtrip() {
        let manifest_json = r#"{
            "$schema": "./apps.schema.json",
            "apps": {
                "demo-app": {
                    "name": "Demo Application",
                    "target_dir": "DemoApp",
                    "executable": "demo.exe",
                    "version_check": {
                        "type": "github_release",
                        "repo": "owner/repo"
                    },
                    "package": {
                        "type": "zip"
                    },
                    "description": "A demo application for testing"
                }
            }
        }"#;

        let parsed: AppManifests =
            serde_json::from_str(manifest_json).expect("Should parse valid manifest JSON");
        assert_eq!(parsed.schema, Some("./apps.schema.json".to_string()));
        assert!(parsed.apps.contains_key("demo-app"));

        let demo = &parsed.apps["demo-app"];
        assert_eq!(demo.name, "Demo Application");
        assert_eq!(demo.target_dir.as_str(), "DemoApp");
        let exe = demo.executable_for_arch(Path::new("C:\\Root"), crate::core::arch::CpuArch::X64);
        assert_eq!(exe, Some(PathBuf::from("C:\\Root\\Apps\\x64\\DemoApp\\demo.exe")));

        // Round-trip test
        let serialized = serde_json::to_string_pretty(&parsed).expect("Should serialize back to JSON");
        let reloaded: AppManifests =
            serde_json::from_str(&serialized).expect("Should reload serialized JSON");
        assert_eq!(reloaded.schema, parsed.schema);
    }
}
