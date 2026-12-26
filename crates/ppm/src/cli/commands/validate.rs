use std::path::Path;

use ppm::core::app_list::AppList;
use ppm::package::install::{EVERY_APP, resolve_install_order};

pub(crate) fn run(root: &Path) -> anyhow::Result<()> {
    let manifests = AppList::read(root)?.manifests;
    // Loading already checks paths and dependency references; ordering every app is what
    // surfaces a dependency cycle, which would otherwise only fail at install time.
    resolve_install_order(&manifests, EVERY_APP)?;
    tracing::info!(
        "✓ Manifest is valid! Configured applications ({}):",
        manifests.apps.len()
    );
    for (id, app) in manifests.apps {
        tracing::info!("• {} ({}) -> {}", app.name, id, app.executable);
    }
    Ok(())
}
