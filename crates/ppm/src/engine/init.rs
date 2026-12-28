use crate::core::app_list::replace_json;
use crate::core::assets::ENGINE_FILES;
use crate::core::layout::PortableLayout;
use crate::core::profiles::Profiles;
use crate::core::schema::write_schema_artifacts;
use crate::engine::profiles;
use anyhow::{Context, bail};
use portable_profile::PortableProfile;
use std::fs;
use std::path::{Path, PathBuf};

pub fn init_environment(root: &Path) -> anyhow::Result<()> {
    scaffold_directories(root)?;
    ensure_own_apps(root)?;
    // Why before the engines: it refuses while an application of an older root runs, whose children
    //     could not start with engines that ask for a profile.
    profiles::prepare(root)?;
    deploy_engines(root)?;
    scaffold_default_profile(root)?;
    regenerate_schema(root)?;

    Ok(())
}

fn scaffold_directories(root: &Path) -> anyhow::Result<()> {
    let ppm_dir = root.join(".ppm");

    let directories = [
        ppm_dir.join("lib"),
        ppm_dir.join("cache"),
        ppm_dir.join("logs"),
        root.join("Apps").join("x64"),
        root.join("Apps").join("arm64"),
    ];

    create_directories(&directories)
}

fn scaffold_default_profile(root: &Path) -> anyhow::Result<()> {
    let profiles = Profiles::read(root)?;
    let folder = PortableLayout::new(root).profile(profiles.default_profile().0.as_str());
    create_directories(&PortableProfile::new(&folder.home()).folders())
}

fn create_directories(directories: &[PathBuf]) -> anyhow::Result<()> {
    for directory in directories {
        fs::create_dir_all(directory)
            .with_context(|| format!("Failed to scaffold directory '{}'", directory.display()))?;
    }
    Ok(())
}

// Intention: Unconditionally deploy a fresh copy of every engine build into its machine folder.
// Why: A previously extracted 0-byte or stale DLL must never survive an `init`; the embedded
//      artifacts are rebuilt by Cargo on every redirector change and always reflect ground truth.
pub(crate) fn deploy_engines(root: &Path) -> anyhow::Result<()> {
    let lib_dir = PortableLayout::new(root).engine_lib_dir();
    for engine in ENGINE_FILES {
        if engine.bytes.is_empty() {
            bail!(
                "Embedded {}/{} is empty; the build did not capture a valid redirector artifact",
                engine.folder,
                engine.file_name
            );
        }
        let folder = lib_dir.join(engine.folder.as_str());
        fs::create_dir_all(&folder).with_context(|| format!("Failed to create '{}'", folder.display()))?;
        let dll_path = folder.join(engine.file_name);
        fs::write(&dll_path, engine.bytes)
            .with_context(|| format!("Failed to deploy '{}'", dll_path.display()))?;
        tracing::info!("✓ Deployed .ppm/lib/{}/{}", engine.folder, engine.file_name);
    }
    remove_single_build_engine(&lib_dir)
}

/// Removes the engine an earlier `ppm` deployed as `.ppm/lib/redirector.dll`, before engines
/// were split per machine. Nothing loads it any more, and leaving it would suggest otherwise.
fn remove_single_build_engine(lib_dir: &Path) -> anyhow::Result<()> {
    let superseded = lib_dir.join("redirector.dll");
    match fs::remove_file(&superseded) {
        Ok(()) => {
            tracing::info!("✓ Removed the superseded .ppm/lib/redirector.dll");
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("Failed to remove '{}'", superseded.display())),
    }
}

/// Creates the user's own, still empty list. One that exists is the user's and stays as it is.
fn ensure_own_apps(root: &Path) -> anyhow::Result<()> {
    let own_apps = PortableLayout::new(root).own_apps();
    if !own_apps.exists() {
        let empty = serde_json::json!({ "$schema": "./apps.schema.json", "apps": {} });
        replace_json(&own_apps, &empty)?;
        tracing::info!("✓ Initialized .ppm/apps.json (your own applications)");
    }
    Ok(())
}

// Intention: Always regenerate schema artifacts so they can never drift from the code-defined model.
fn regenerate_schema(root: &Path) -> anyhow::Result<()> {
    write_schema_artifacts(root)?;
    tracing::info!("✓ Regenerated apps.schema.json and profiles.schema.json");

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::app_list::AppList;

    #[test]
    fn init_scaffolds_directories_deploys_engine_and_seeds_config() {
        let root = tempfile::tempdir().expect("tempdir");

        init_environment(root.path()).unwrap();

        for dir in [
            ".ppm/lib",
            ".ppm/cache",
            ".ppm/logs",
            "Apps/x64",
            "Apps/arm64",
            "Profiles/default/Home/AppData/Local/Temp",
            "Profiles/default/Home/AppData/Roaming",
            "Profiles/default/Home/AppData/WebViewData",
            "Profiles/default/Home/Documents",
        ] {
            assert!(
                root.path().join(dir).is_dir(),
                "missing scaffolded directory: {dir}"
            );
        }

        for engine in ENGINE_FILES {
            let path = root
                .path()
                .join(".ppm/lib")
                .join(engine.folder.as_str())
                .join(engine.file_name);
            assert_eq!(std::fs::read(&path).unwrap(), engine.bytes, "{}", path.display());
        }
        let list = AppList::read(root.path()).unwrap();
        assert!(
            list.manifests.apps.is_empty(),
            "the applications come from the catalog"
        );
        assert!(root.path().join(".ppm/apps.schema.json").is_file());
        assert!(root.path().join(".ppm/profiles.schema.json").is_file());
        assert!(!root.path().join("Home").exists() && !root.path().join(".ppm/system").exists());
    }

    #[test]
    fn init_removes_the_superseded_single_build_engine() {
        let root = tempfile::tempdir().expect("tempdir");
        let superseded = root.path().join(".ppm/lib/redirector.dll");
        std::fs::create_dir_all(superseded.parent().unwrap()).unwrap();
        std::fs::write(&superseded, b"MZ old engine").unwrap();

        init_environment(root.path()).unwrap();

        assert!(!superseded.exists());
    }

    #[test]
    fn reinit_never_clobbers_a_user_authored_manifest() {
        let root = tempfile::tempdir().expect("tempdir");
        init_environment(root.path()).unwrap();

        let user_manifest = r#"{"apps": {}}"#;
        std::fs::write(root.path().join(".ppm/apps.json"), user_manifest).unwrap();

        init_environment(root.path()).unwrap();

        assert_eq!(
            std::fs::read_to_string(root.path().join(".ppm/apps.json")).unwrap(),
            user_manifest
        );
    }
}
