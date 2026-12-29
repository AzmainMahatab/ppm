use std::path::Path;

use ppm::core::app_list::AppList;
use ppm::core::layout::PortableLayout;
use ppm::core::profiles::Profiles;
use ppm::package::install::{EVERY_APP, resolve_install_order};

pub(crate) fn run(root: &Path) -> anyhow::Result<()> {
    let list = AppList::read(root)?;
    // Loading already checks paths and dependency references; ordering every app is what
    // surfaces a dependency cycle, which would otherwise only fail at install time.
    resolve_install_order(&list.manifests, EVERY_APP)?;
    // A root that no application was started in yet may have no profiles.
    let layout = PortableLayout::new(root);
    if layout.profiles().is_file() {
        let profiles = Profiles::read(root)?;
        let problems = profiles.problems(&list, &layout)?;
        if !problems.is_empty() {
            anyhow::bail!("Invalid .ppm/profiles.json:\n  - {}", problems.join("\n  - "));
        }
        for hint in profiles.undecided(&list, &layout)? {
            tracing::warn!("{hint}");
        }
    }
    let manifests = list.manifests;
    tracing::info!(
        "✓ Manifest is valid! Configured applications ({}):",
        manifests.apps.len()
    );
    for (id, app) in manifests.apps {
        match app.executable {
            Some(executable) => tracing::info!("• {} ({id}) -> {executable}", app.name),
            None => tracing::info!("• {} ({id}), used by other applications", app.name),
        }
    }
    Ok(())
}
