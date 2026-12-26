//! Looking for newer releases of what is installed.

use std::collections::BTreeMap;
use std::path::Path;
use std::thread;

use anyhow::Result;
use gpui_kit::SharedString;
use ppm::core::arch::CpuArch;
use ppm::core::config::{AppDefinition, AppManifests};
use ppm::package::http::HttpClients;
use ppm::package::version::{check_remote_version, detect_local_version};

/// What a check found.
#[derive(Debug, Default)]
pub(crate) struct UpdateCheck {
    /// The newer version of each application that has one, by id.
    pub(crate) available: BTreeMap<SharedString, SharedString>,
    /// Why some applications could not be checked.
    pub(crate) failures: Vec<String>,
}

// Why 8: each check waits for a web server, not for the processor, and a handful at a time keeps
//      the whole check to a few seconds without opening a connection per application at once.
const CHECKS_AT_ONCE: usize = 8;

/// Asks for the latest release of every installed application. Blocks.
pub(crate) fn check(root: &Path, manifests: &AppManifests, host: CpuArch) -> Result<UpdateCheck> {
    let clients = HttpClients::from_environment()?;
    let installed: Vec<(&String, &AppDefinition, CpuArch)> = manifests
        .apps
        .iter()
        .filter_map(|(id, app)| Some((id, app, app.installed_arch_for(root, host)?)))
        .collect();

    let mut check = UpdateCheck::default();
    for group in installed.chunks(CHECKS_AT_ONCE) {
        let releases = thread::scope(|scope| {
            let requests: Vec<_> = group
                .iter()
                .map(|(_, app, arch)| {
                    let clients = &clients;
                    scope.spawn(move || check_remote_version(clients, &app.version_check, *arch))
                })
                .collect();
            requests
                .into_iter()
                .map(|request| {
                    request
                        .join()
                        .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
                })
                .collect::<Vec<_>>()
        });
        for ((id, app, arch), release) in group.iter().zip(releases) {
            match release {
                Ok(release) if detect_local_version(root, app, *arch).as_ref() != Some(&release.version) => {
                    check
                        .available
                        .insert(SharedString::from((*id).clone()), release.version.into());
                }
                Ok(_) => {}
                Err(error) => {
                    tracing::warn!("Could not check '{id}' for updates: {error:#}");
                    check.failures.push(format!("{}: {error:#}", app.name));
                }
            }
        }
    }
    Ok(check)
}
