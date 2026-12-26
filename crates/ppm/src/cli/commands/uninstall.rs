use std::path::Path;

use ppm::core::arch::ArchTarget;
use ppm::engine::launcher;
use ppm::package::removal;

use ppm::core::app_list::AppList;

pub(crate) fn run(root: &Path, app: &str, arch: ArchTarget) -> anyhow::Result<()> {
    let manifests = AppList::read(root)?.manifests;
    removal::uninstall(root, &manifests, app, &arch.resolve())?;

    let app_def = manifests
        .apps
        .get(app)
        .expect("invariant: uninstall succeeded, so the app is defined");
    if !app_def.is_installed_any_arch(root) && launcher::remove_launcher(root, app)? {
        tracing::info!("✓ Removed launcher {app}.bat");
    }
    Ok(())
}
