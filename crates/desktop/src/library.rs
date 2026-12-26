//! What the portable root offers and holds, read in one go and shown until the next read.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::Result;
use gpui_kit::{RenderImage, SharedString};
use ppm::core::arch::CpuArch;
use ppm::core::config::{AppDefinition, AppManifests};
use ppm::core::layout::PortableLayout;
use ppm::package::version::detect_local_version;

use crate::icons::IconCache;

pub(crate) struct Library {
    pub(crate) manifests: Arc<AppManifests>,
    /// Sorted by name.
    pub(crate) apps: Vec<App>,
}

#[derive(Clone)]
pub(crate) struct App {
    pub(crate) id: SharedString,
    pub(crate) name: SharedString,
    pub(crate) description: SharedString,
    pub(crate) homepage: Option<SharedString>,
    /// A part other applications need, such as a browser engine: installed with the first of them
    /// and never opened on its own.
    pub(crate) is_component: bool,
    /// Whether a build exists that runs on this computer.
    pub(crate) is_available: bool,
    pub(crate) installed: Option<Installed>,
}

#[derive(Clone)]
pub(crate) struct Installed {
    pub(crate) version: Option<SharedString>,
    pub(crate) directory: PathBuf,
    pub(crate) icon: Option<Arc<RenderImage>>,
}

impl Library {
    /// Reads the root, or returns `None` when it is not set up yet.
    pub(crate) fn read(
        root: &Path,
        host: CpuArch,
        icons: &mut IconCache,
        icon_size: u32,
    ) -> Result<Option<Self>> {
        let Some(source) = PortableLayout::new(root).manifest_source() else {
            return Ok(None);
        };
        let manifests = AppManifests::load_from_file(&source)?;
        let mut apps: Vec<App> = manifests
            .apps
            .iter()
            .map(|(id, app)| App::read(root, host, id, app, icons, icon_size))
            .collect();
        apps.sort_by_key(|app| app.name.to_lowercase());
        Ok(Some(Self {
            manifests: Arc::new(manifests),
            apps,
        }))
    }

    pub(crate) fn app(&self, id: &str) -> Option<&App> {
        self.apps.iter().find(|app| app.id == id)
    }
}

impl App {
    fn read(
        root: &Path,
        host: CpuArch,
        id: &str,
        app: &AppDefinition,
        icons: &mut IconCache,
        icon_size: u32,
    ) -> Self {
        let installed = app.installed_arch_for(root, host).map(|arch| Installed {
            version: detect_local_version(root, app, arch).map(SharedString::from),
            directory: app.app_dir_for_arch(root, arch),
            icon: icons.icon(&app.executable_for_arch(root, arch), icon_size),
        });
        Self {
            id: SharedString::from(id.to_string()),
            name: SharedString::from(app.name.clone()),
            description: SharedString::from(app.description.clone().unwrap_or_default()),
            homepage: app.homepage.clone().map(SharedString::from),
            is_component: app.global_env.is_some(),
            is_available: app.best_arch_for(host).is_some(),
            installed,
        }
    }

    /// Whether the user searching for `query` means this application.
    pub(crate) fn matches(&self, query: &str) -> bool {
        let query = query.trim().to_lowercase();
        [&self.name, &self.description]
            .iter()
            .any(|text| text.to_lowercase().contains(&query))
    }
}
