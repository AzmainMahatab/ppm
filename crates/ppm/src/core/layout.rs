//! The single owner of the portable layout's on-disk locations.
//!
//! # Why this exists
//! `.ppm/apps.json` and the pair of schema targets were each spelled out independently in the CLI context, the runner and the
//! initializer. The copies drifted: `ppm schema` wrote both schema targets unconditionally
//! while `ppm init` guarded the second one, so regenerating the schema in a deployed root -
//! which has no `manifests/` directory - failed. Layout is a contract (SPEC §1, §4); it belongs
//! in one place.

use portable_profile::ProfileFolder;
use std::path::{Path, PathBuf};

/// The on-disk locations the portable layout defines, all resolved from one root.
#[derive(Debug, Clone, Copy)]
pub struct PortableLayout<'a> {
    root: &'a Path,
}

impl<'a> PortableLayout<'a> {
    pub fn new(root: &'a Path) -> Self {
        PortableLayout { root }
    }

    pub fn root(&self) -> &Path {
        self.root
    }

    /// `<root>/.ppm` - the engine's runtime directory.
    pub fn ppm_dir(&self) -> PathBuf {
        self.root.join(".ppm")
    }

    /// `<root>/.ppm/lib` - holds one folder of engine builds per 64-bit machine.
    pub fn engine_lib_dir(&self) -> PathBuf {
        self.ppm_dir().join("lib")
    }

    /// The applications the user added or changed. Never overwritten.
    pub fn own_apps(&self) -> PathBuf {
        self.ppm_dir().join("apps.json")
    }

    /// The application catalog as last received.
    pub fn catalog(&self) -> PathBuf {
        self.ppm_dir().join("catalog.json")
    }

    /// The profiles and the applications each one uses.
    pub fn profiles(&self) -> PathBuf {
        self.ppm_dir().join("profiles.json")
    }

    /// `<root>/Profiles/<id>` - what the applications of one profile save.
    pub fn profile(&self, id: &str) -> ProfileFolder {
        ProfileFolder::new(self.profiles_dir().join(id))
    }

    /// `<root>/Profiles` - the folders of all profiles.
    pub fn profiles_dir(&self) -> PathBuf {
        self.root.join("Profiles")
    }

    /// `<root>/.ppm/system` - where a root kept its state before there were profiles.
    pub fn single_profile_state(&self) -> PathBuf {
        self.ppm_dir().join("system")
    }

    /// Whether this directory already carries a portable environment (SPEC §1, step 2).
    pub fn carries_portable_environment(&self) -> bool {
        self.own_apps().is_file()
    }

    /// Every location the generated JSON Schema `file_name` is published to.
    ///
    /// A target whose parent directory does not exist is not a target: a deployed root has no
    /// `manifests/` directory, and writing there would fail rather than mean anything.
    pub fn schema_targets(&self, file_name: &str) -> Vec<PathBuf> {
        [
            self.ppm_dir().join(file_name),
            self.root.join("manifests").join(file_name),
        ]
        .into_iter()
        .filter(|target| target.parent().is_some_and(Path::is_dir))
        .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression: `ppm schema` wrote both targets unconditionally, so it failed in a deployed
    /// root that has no `manifests/` directory.
    #[test]
    fn schema_targets_skip_directories_that_do_not_exist() {
        let dir = tempfile::tempdir().expect("tempdir");
        let layout = PortableLayout::new(dir.path());

        assert!(
            layout.schema_targets("apps.schema.json").is_empty(),
            "neither parent directory exists yet"
        );

        std::fs::create_dir_all(layout.ppm_dir()).unwrap();
        assert_eq!(
            layout.schema_targets("apps.schema.json"),
            vec![layout.ppm_dir().join("apps.schema.json")],
            "a deployed root publishes only the .ppm copy"
        );

        std::fs::create_dir_all(dir.path().join("manifests")).unwrap();
        assert_eq!(
            layout.schema_targets("apps.schema.json").len(),
            2,
            "a source checkout publishes both copies"
        );
    }
}
