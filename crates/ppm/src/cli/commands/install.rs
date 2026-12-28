use std::path::Path;

use ppm::core::arch::{ArchTarget, CpuArch};
use ppm::package::http::HttpClients;

use crate::cli::progress::ConsoleProgress;
use ppm::core::app_list::AppList;
use ppm::package::catalog::{self, CatalogSource};
use ppm::package::install::{InstallRequest, ReinstallPolicy, install};

pub(crate) fn run(
    root: &Path,
    app: &str,
    arch: Option<ArchTarget>,
    profile: Option<&str>,
    force: bool,
) -> anyhow::Result<()> {
    let target_archs = arch
        .map(|a| a.resolve())
        .unwrap_or_else(|| vec![CpuArch::current()]);

    // Installing something already present is a refresh, not a re-download: an application whose
    // installed version already matches the latest release is left alone unless asked otherwise.
    let policy = match force {
        true => ReinstallPolicy::Always,
        false => ReinstallPolicy::SkipWhenCurrent,
    };

    let clients = HttpClients::from_environment()?;
    catalog::refresh_or_keep(&clients, root, &CatalogSource::official());
    let list = AppList::read(root)?;
    install(
        &clients,
        root,
        &list,
        &InstallRequest {
            app,
            archs: &target_archs,
            profile,
            policy,
        },
        &ConsoleProgress::default(),
    )?;

    tracing::info!("✓ All requested installations completed successfully!");
    Ok(())
}
