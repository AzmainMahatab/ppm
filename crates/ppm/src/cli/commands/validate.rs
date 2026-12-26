use std::path::Path;

use ppm::core::root::load_manifest;
use ppm::package::install::resolve_install_order;

pub(crate) fn run(root: &Path) -> anyhow::Result<()> {
    let manifests = load_manifest(root)?;
    // Loading already checks paths and dependency references; ordering every app is what
    // surfaces a dependency cycle, which would otherwise only fail at install time.
    resolve_install_order(&manifests, "all")?;
    tracing::info!(
        "✓ Manifest is valid! Configured applications ({}):",
        manifests.apps.len()
    );
    for (id, app) in manifests.apps {
        tracing::info!("• {} ({}) -> {}", app.name, id, app.executable);
    }
    Ok(())
}
