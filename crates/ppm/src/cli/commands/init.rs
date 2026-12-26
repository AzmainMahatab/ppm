use std::path::Path;

use ppm::engine;
use ppm::package::catalog::{self, CatalogSource};
use ppm::package::http::HttpClients;

pub(crate) fn run(root: &Path) -> anyhow::Result<()> {
    tracing::info!("⚡ Initializing Portable Environment in '{}'...", root.display());
    engine::init::init_environment(root)?;
    // Without a connection the folder is set up all the same; the next install or check asks again.
    let clients = HttpClients::from_environment()?;
    catalog::refresh_or_keep(&clients, root, &CatalogSource::official());
    tracing::info!("✓ Portable environment initialized successfully!");
    Ok(())
}
