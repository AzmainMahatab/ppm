//! Keeps a root's profiles in line with what is installed, and moves a root from before there were
//! profiles over to them.

use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

use crate::core::app_list::AppList;
use crate::core::config::AppManifests;
use crate::core::layout::PortableLayout;
use crate::core::profiles::{Badge, DEFAULT_PROFILE, Profile, ProfileId, Profiles};
use crate::core::wiring::Use;
use crate::engine::init::deploy_engines;
use crate::engine::running::RunningApps;

/// Makes sure the root has profiles. A root without any gets the profile `default`, with the state
/// it kept for its one profile and the applications it holds.
pub fn prepare(root: &Path) -> Result<()> {
    let layout = PortableLayout::new(root);
    let is_prepared = || layout.profiles().is_file() && !layout.single_profile_state().is_dir();
    if is_prepared() {
        return Ok(());
    }
    let _lock = lock(root)?;
    // Another ppm may have done it while this one waited.
    if is_prepared() {
        return Ok(());
    }
    move_single_profile(root)?;
    if !layout.profiles().is_file() {
        let manifests = AppList::read(root)?.manifests;
        Profiles::with_default(installed_apps(root, &manifests)).write(root)?;
        tracing::info!("✓ Initialized .ppm/profiles.json");
    }
    Ok(())
}

/// Adds those of `app_ids` that are installed and can be started to `profile`, or the default one.
pub fn enable_installed<'a>(
    root: &Path,
    manifests: &AppManifests,
    profile: Option<&str>,
    app_ids: impl Iterator<Item = &'a String>,
) -> Result<()> {
    prepare(root)?;
    let _lock = lock(root)?;
    let mut profiles = Profiles::read(root)?;
    let apps = &mut profiles.select_mut(profile)?.apps;
    let before = apps.len();
    for app_id in app_ids {
        let is_startable = manifests
            .apps
            .get(app_id)
            .is_some_and(|app| app.executable.is_some() && app.is_installed_any_arch(root));
        if is_startable && !apps.contains(app_id) {
            apps.push(app_id.clone());
        }
    }
    match apps.len() == before {
        true => Ok(()),
        false => profiles.write(root),
    }
}

/// Takes an application out of the profile `chosen`, or out of every one.
pub fn disable(root: &Path, chosen: Option<&str>, app_id: &str) -> Result<()> {
    prepare(root)?;
    let _lock = lock(root)?;
    let mut profiles = Profiles::read(root)?;
    let mut is_changed = false;
    for (id, profile) in &mut profiles.profiles {
        if chosen.is_some_and(|chosen| chosen != id.as_str()) {
            continue;
        }
        let before = profile.apps.len();
        profile.apps.retain(|enabled| enabled != app_id);
        is_changed |= profile.apps.len() != before;
    }
    match is_changed {
        true => profiles.write(root),
        false => Ok(()),
    }
}

/// What the user sets for a profile. The applications are named as changes, so that one the user
/// was not shown stays as it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileEdit {
    pub name: String,
    pub badge: Option<Badge>,
    pub added: Vec<String>,
    pub removed: Vec<String>,
    /// Makes it the default one. `false` leaves the default as it is.
    pub is_default: bool,
}

/// Changes the profile `id`, or creates one, and returns its id.
pub fn save(root: &Path, id: Option<&ProfileId>, edit: &ProfileEdit) -> Result<ProfileId> {
    prepare(root)?;
    let _lock = lock(root)?;
    let mut profiles = Profiles::read(root)?;
    let id = match id {
        Some(id) => profiles.select(Some(id.as_str()))?.0.clone(),
        None => new_id(root, &profiles, &edit.name),
    };
    let profile: &mut Profile = profiles.profiles.entry(id.clone()).or_default();
    // The id is shown where there is no name, so such a profile keeps having none.
    profile.name = (edit.name != id.as_str()).then(|| edit.name.clone());
    profile.badge = edit.badge.clone();
    profile.apps.retain(|app_id| !edit.removed.contains(app_id));
    for app_id in &edit.added {
        if !profile.uses(app_id) {
            profile.apps.push(app_id.clone());
        }
    }
    if edit.is_default {
        profiles.default = Some(id.clone());
    }
    profiles.write(root)?;
    Ok(id)
}

/// Sets who answers when an application of the profile `id` asks for a command, or opens a link or file.
pub fn set_choices(root: &Path, id: &ProfileId, choices: &Use) -> Result<()> {
    prepare(root)?;
    let _lock = lock(root)?;
    let mut profiles = Profiles::read(root)?;
    profiles.select_mut(Some(id.as_str()))?.wiring = choices.clone();
    profiles.write(root)
}

/// A folder left from an earlier profile counts as taken: its files are not the new one's.
fn new_id(root: &Path, profiles: &Profiles, name: &str) -> ProfileId {
    let layout = PortableLayout::new(root);
    ProfileId::for_name(name, |id| {
        let is_used = profiles
            .profiles
            .keys()
            .any(|used| used.as_str().eq_ignore_ascii_case(id.as_str()));
        !is_used && !layout.profiles_dir().join(id.as_str()).exists()
    })
}

/// Held while the profiles are changed. Windows releases it when the program ends.
fn lock(root: &Path) -> Result<File> {
    let path = PortableLayout::new(root).ppm_dir().join("profiles.lock");
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
        .and_then(|file| file.lock().map(|()| file))
        .with_context(|| format!("Failed to lock '{}'", path.display()))
}

fn installed_apps(root: &Path, manifests: &AppManifests) -> Vec<String> {
    manifests
        .apps
        .iter()
        .filter(|(_, app)| !app.is_runtime() && app.is_installed_any_arch(root))
        .map(|(id, _)| id.clone())
        .collect()
}

/// Moves the state of a root from before there were profiles into the default one.
///
/// # Why in this order
/// The engines come first: an old one would write to the old places. `.ppm/system` goes last,
/// because it is what tells such a root, so an interrupted move is taken up again.
fn move_single_profile(root: &Path) -> Result<()> {
    let layout = PortableLayout::new(root);
    let state = layout.single_profile_state();
    if !state.is_dir() {
        return Ok(());
    }
    let manifests = AppList::read(root)?.manifests;
    let running = RunningApps::read(root, &manifests)?;
    if !running.is_empty() {
        let names: Vec<&str> = running.ids().map(|id| manifests.apps[id].name.as_str()).collect();
        bail!(
            "This version of ppm keeps settings and files in 'Profiles', and has to move them there once. \
             Close these applications first: {}",
            names.join(", ")
        );
    }

    let id = match layout.profiles().is_file() {
        true => Profiles::read(root)?.default_profile().0.to_string(),
        false => DEFAULT_PROFILE.to_string(),
    };
    let profile = layout.profile(&id);
    deploy_engines(root)?;
    move_folder(&root.join("Home"), &profile.home())?;
    move_folder(&state, &profile.system())?;
    tracing::info!("✓ Moved the applications' settings and files to Profiles/{id}");
    Ok(())
}

fn move_folder(from: &Path, to: &Path) -> Result<()> {
    if !from.is_dir() {
        return Ok(());
    }
    if to.exists() {
        // What an older ppm set up again beside the moved folder holds nothing to keep.
        if !holds_files(from)? {
            return fs::remove_dir_all(from)
                .with_context(|| format!("Failed to remove the empty '{}'", from.display()));
        }
        bail!(
            "Both '{}' and '{}' hold files, most likely because an older ppm was used here as well. Keep the \
             one you need: move the other out of this folder",
            from.display(),
            to.display()
        );
    }
    let parent = to.parent().expect("invariant: a profile's folder has a parent");
    fs::create_dir_all(parent).with_context(|| format!("Failed to create '{}'", parent.display()))?;
    fs::rename(from, to).with_context(|| {
        format!(
            "Failed to move '{}' to '{}' - a file in it is most likely still open",
            from.display(),
            to.display()
        )
    })
}

fn holds_files(folder: &Path) -> Result<bool> {
    let mut folders: Vec<PathBuf> = vec![folder.to_path_buf()];
    while let Some(folder) = folders.pop() {
        let unreadable = || format!("Failed to read '{}'", folder.display());
        for entry in fs::read_dir(&folder).with_context(unreadable)? {
            let entry = entry.with_context(unreadable)?;
            match entry.file_type().with_context(unreadable)?.is_dir() {
                true => folders.push(entry.path()),
                false => return Ok(true),
            }
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::arch::CpuArch;
    use serde_json::json;

    /// A root as 0.3 left it: no profiles, one `Home`, and the state in `.ppm/system`.
    fn single_profile_root() -> tempfile::TempDir {
        let root = tempfile::tempdir().expect("root");
        let entry = |name: &str, extra: serde_json::Value| {
            let mut entry = json!({
                "name": name, "target_dir": name, "executable": "app.exe",
                "version_check": {"type": "github_release", "repo": "o/r"}, "package": {"type": "zip"}
            });
            entry
                .as_object_mut()
                .expect("object")
                .extend(extra.as_object().expect("object").clone());
            entry
        };
        let apps = json!({"apps": {
            "editor": entry("Editor", json!({"dependencies": ["runtime"]})),
            "absent": entry("Absent", json!({})),
            "runtime": entry("Runtime", json!({"global_env": {"RUNTIME": "{root}"}}))
        }});
        for (path, content) in [
            (".ppm/apps.json", apps.to_string().as_str()),
            (".ppm/system/registry.jsonl", "journal"),
            ("Home/Documents/letter.txt", "letter"),
            ("Apps/x64/Editor/app.exe", "MZ"),
            ("Apps/x64/Runtime/app.exe", "MZ"),
        ] {
            write(root.path(), path, content);
        }
        root
    }

    fn write(root: &Path, path: &str, content: &str) {
        let path = root.join(path);
        fs::create_dir_all(path.parent().expect("parent")).expect("folder");
        fs::write(path, content).expect("file");
    }

    fn default_apps(root: &Path) -> Vec<String> {
        Profiles::read(root)
            .expect("profiles")
            .default_profile()
            .1
            .apps
            .clone()
    }

    fn text(root: &Path, path: &str) -> String {
        fs::read_to_string(root.join(path)).unwrap_or_else(|error| panic!("{path}: {error}"))
    }

    #[test]
    fn a_root_with_one_profile_moves_into_the_default_one() {
        let root = single_profile_root();
        let root = root.path();

        prepare(root).expect("the move");

        assert_eq!(text(root, "Profiles/default/Home/Documents/letter.txt"), "letter");
        assert_eq!(text(root, "Profiles/default/system/registry.jsonl"), "journal");
        assert!(!root.join("Home").exists() && !root.join(".ppm/system").exists());
        assert_eq!(
            default_apps(root),
            ["editor"],
            "only what is installed, without runtimes"
        );
        // An engine from before the move would write to the old places.
        let engine = root
            .join(".ppm/lib")
            .join(CpuArch::current().as_str())
            .join(injection::ENGINE_DLL_64);
        assert!(engine.is_file());

        // A folder the user calls `Home` later on is theirs.
        write(root, "Home/photo.jpg", "photo");
        prepare(root).expect("nothing to do");
        assert_eq!(text(root, "Home/photo.jpg"), "photo");
    }

    #[test]
    fn an_interrupted_move_is_taken_up_again() {
        let root = single_profile_root();
        let root = root.path();
        fs::create_dir_all(root.join("Profiles/default")).expect("profile");
        fs::rename(root.join("Home"), root.join("Profiles/default/Home")).expect("half of the move");

        prepare(root).expect("the rest of the move");

        assert_eq!(text(root, "Profiles/default/Home/Documents/letter.txt"), "letter");
        assert_eq!(text(root, "Profiles/default/system/registry.jsonl"), "journal");
    }

    #[test]
    fn profiles_the_user_wrote_first_receive_the_state_in_their_default() {
        let root = single_profile_root();
        let root = root.path();
        let own = r#"{"default": "work", "profiles": {"work": {"apps": ["editor"]}}}"#;
        write(root, ".ppm/profiles.json", own);

        prepare(root).expect("the move");

        assert_eq!(text(root, "Profiles/work/system/registry.jsonl"), "journal");
        assert_eq!(text(root, ".ppm/profiles.json"), own);
    }

    /// An older `ppm` used on the moved root sets its folders up again.
    #[test]
    fn state_in_both_places_is_never_merged_or_lost() {
        let root = single_profile_root();
        let root = root.path();
        prepare(root).expect("the move");

        fs::create_dir_all(root.join(".ppm/system")).expect("empty state");
        prepare(root).expect("empty folders hold nothing");
        assert!(!root.join(".ppm/system").exists());

        write(root, ".ppm/system/registry.jsonl", "newer");
        let error = prepare(root).expect_err("two states");
        assert!(error.to_string().contains("hold files"), "{error:#}");
        assert_eq!(text(root, ".ppm/system/registry.jsonl"), "newer");
        assert_eq!(text(root, "Profiles/default/system/registry.jsonl"), "journal");
    }

    #[test]
    fn nothing_moves_while_an_application_runs() {
        let root = single_profile_root();
        let root = root.path();
        let system = PathBuf::from(std::env::var_os("SystemRoot").expect("SystemRoot")).join("System32");
        let editor = root.join("Apps/x64/Editor/app.exe");
        fs::copy(system.join("PING.EXE"), &editor).expect("copy ping");
        let mut process = std::process::Command::new(&editor)
            .args(["-n", "60", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("start the copy");

        let refused = prepare(root);
        process.kill().expect("stop the copy");
        process.wait().expect("the copy ends");

        let error = refused.expect_err("an application is open");
        assert!(error.to_string().contains("Editor"), "{error:#}");
        assert_eq!(text(root, "Home/Documents/letter.txt"), "letter");
        assert_eq!(text(root, ".ppm/system/registry.jsonl"), "journal");
    }

    #[test]
    fn applications_are_enabled_and_disabled_in_the_profiles_asked_for() {
        let root = single_profile_root();
        let root = root.path();
        write(
            root,
            ".ppm/profiles.json",
            r#"{"profiles": {"default": {"apps": []}, "other": {"apps": ["editor"]}}}"#,
        );
        let mut manifests = AppList::read(root).expect("apps").manifests;
        manifests.apps.get_mut("runtime").expect("runtime").executable = None;
        let ids: Vec<String> = manifests.apps.keys().cloned().collect();

        enable_installed(root, &manifests, None, ids.iter()).expect("enable");
        assert_eq!(
            default_apps(root),
            ["editor"],
            "not what is absent or cannot be started"
        );

        let users = |root| {
            let profiles = Profiles::read(root).expect("profiles");
            let users: Vec<String> = profiles.users_of("editor").map(ToString::to_string).collect();
            users
        };
        disable(root, Some("other"), "editor").expect("disable in one");
        assert_eq!(users(root), ["default"]);
        enable_installed(root, &manifests, Some("other"), ids.iter()).expect("enable in one");
        assert_eq!(users(root), ["default", "other"]);
        disable(root, None, "editor").expect("disable");
        assert!(users(root).is_empty());
    }

    #[test]
    fn a_profile_is_created_and_changed_without_losing_what_was_not_asked_about() {
        let root = single_profile_root();
        let root = root.path();
        write(
            root,
            ".ppm/profiles.json",
            r#"{"profiles": {"default": {"apps": ["elsewhere", "editor"], "env": {"A": "1"}}}}"#,
        );
        write(root, "Profiles/work/Home/old.txt", "of an earlier profile");
        let edit = |name: &str, added: &[&str], removed: &[&str], is_default| ProfileEdit {
            name: name.to_string(),
            badge: None,
            added: added.iter().map(ToString::to_string).collect(),
            removed: removed.iter().map(ToString::to_string).collect(),
            is_default,
        };

        let work = save(root, None, &edit("Work", &["editor"], &[], true)).expect("create");
        let default = ProfileId::try_from("default".to_string()).expect("id");
        save(root, Some(&default), &edit("default", &[], &["editor"], false)).expect("change");

        assert_eq!(
            work.as_str(),
            "work-2",
            "the folder 'work' holds another profile's files"
        );
        let written: serde_json::Value =
            serde_json::from_str(&text(root, ".ppm/profiles.json")).expect("JSON");
        assert_eq!(
            written,
            serde_json::json!({ "default": "work-2", "profiles": {
                "default": {"apps": ["elsewhere"], "env": {"A": "1"}},
                "work-2": {"name": "Work", "apps": ["editor"]}
            }})
        );
    }
}
