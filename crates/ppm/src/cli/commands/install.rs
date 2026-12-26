use std::path::Path;

use ppm::core::arch::{ArchTarget, CpuArch};
use ppm::package::http::HttpClients;

use crate::cli::progress::ConsoleProgress;
use ppm::core::app_list::AppList;
use ppm::package::catalog::{self, CatalogSource};
use ppm::package::install::{ReinstallPolicy, install_plan, run_install_cycle};

pub(crate) fn run(root: &Path, app: &str, arch: Option<ArchTarget>, force: bool) -> anyhow::Result<()> {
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
    let plan = install_plan(&list, app, &target_archs)?;
    run_install_cycle(
        &clients,
        root,
        &list.manifests,
        &plan,
        policy,
        &ConsoleProgress::default(),
    )?;

    tracing::info!("✓ All requested installations completed successfully!");
    Ok(())
}
