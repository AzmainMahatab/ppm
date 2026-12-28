use std::path::Path;

use ppm::core::arch::ArchTarget;
use ppm::engine::launcher;
use ppm::package::removal;

use ppm::core::app_list::AppList;

pub(crate) fn run(root: &Path, app: &str, profile: Option<&str>, arch: ArchTarget) -> anyhow::Result<()> {
    let manifests = AppList::read(root)?.manifests;
    match profile {
        Some(profile) => removal::remove_from_profile(root, &manifests, profile, app)?,
        None => removal::uninstall(root, &manifests, app, &arch.resolve()).map(drop)?,
    }
    launcher::remove_stale_launchers(root, &manifests)?;
    Ok(())
}
