use std::path::Path;

use ppm::engine;

use ppm::core::app_list::AppList;

pub(crate) fn run(root: &Path, app: &str, profile: Option<&str>) -> anyhow::Result<()> {
    engine::profiles::prepare(root)?;
    let manifests = AppList::read(root)?.manifests;

    if app == "all" {
        if profile.is_some() {
            anyhow::bail!("'ppm link' writes the launchers of every profile; name an application to use -p");
        }
        let generated = engine::launcher::generate_launchers(root, &manifests)?;
        tracing::info!("⚡ Generated root launchers:");
        for g in generated {
            tracing::info!("✓ {}", g);
        }
        return Ok(());
    }

    let Some(app_def) = manifests.apps.get(app) else {
        anyhow::bail!("No application '{app}' in the catalog or apps.json");
    };
    if app_def.executable.is_none() {
        anyhow::bail!("'{app}' cannot be started: it only comes along with the applications that need it");
    }
    let file_name = engine::launcher::write_launcher(root, profile, app, app_def)?;
    tracing::info!("✓ Generated root launcher: {file_name}");
    Ok(())
}
