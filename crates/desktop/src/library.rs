//! What the portable root offers and holds, read in one go and shown until the next read.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::Result;
use gpui_kit::{RenderImage, SharedString};
use ppm::core::app_list::{AppList, Withheld, WithheldReason};
use ppm::core::arch::CpuArch;
use ppm::core::config::AppDefinition;
use ppm::core::layout::PortableLayout;
use ppm::core::profiles::{ProfileId, Profiles};
use ppm::package::version::detect_local_version;

use crate::icons::IconCache;

pub(crate) struct Library {
    pub(crate) list: Arc<AppList>,
    /// The profile applications are opened in. A root from before profiles has none yet.
    pub(crate) profile: Option<ProfileId>,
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
    /// Why it can be neither installed nor updated, in a word or two.
    pub(crate) withheld: Option<SharedString>,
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
        if !PortableLayout::new(root).carries_portable_environment() {
            return Ok(None);
        }
        let list = AppList::read(root)?;
        let has_profiles = PortableLayout::new(root).profiles().is_file();
        let profiles = has_profiles.then(|| Profiles::read(root)).transpose()?;
        let mut apps: Vec<App> = list
            .listed(root)
            .map(|(id, app)| App {
                withheld: list.withheld.get(id).map(withheld_label),
                ..App::read(root, host, id, app, icons, icon_size)
            })
            .chain(list.unknown().map(|(id, withheld)| App::unknown(id, withheld)))
            .collect();
        apps.sort_by_key(|app| app.name.to_lowercase());
        Ok(Some(Self {
            list: Arc::new(list),
            profile: profiles.map(|profiles| profiles.default_profile().0.clone()),
            apps,
        }))
    }

    pub(crate) fn app(&self, id: &str) -> Option<&App> {
        self.apps.iter().find(|app| app.id == id)
    }
}

fn withheld_label(withheld: &Withheld) -> SharedString {
    match &withheld.reason {
        WithheldReason::NoLongerOffered => "No more updates".into(),
        WithheldReason::NeedsNewerPpm(Some(version)) => format!("Needs ppm {version}").into(),
        WithheldReason::NeedsNewerPpm(None) => "Needs a newer ppm".into(),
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
            icon: app
                .executable_for_arch(root, arch)
                .and_then(|executable| icons.icon(&executable, icon_size)),
        });
        Self {
            id: SharedString::from(id.to_string()),
            name: SharedString::from(app.name.clone()),
            description: SharedString::from(app.description.clone().unwrap_or_default()),
            homepage: app.homepage.clone().map(SharedString::from),
            is_component: app.is_runtime(),
            is_available: app.best_arch_for(host).is_some(),
            withheld: None,
            installed,
        }
    }

    /// An application this program cannot do anything with.
    fn unknown(id: &str, withheld: &Withheld) -> Self {
        Self {
            id: SharedString::from(id.to_string()),
            name: SharedString::from(withheld.name.clone()),
            description: SharedString::from(withheld.description.clone().unwrap_or_default()),
            homepage: None,
            is_component: false,
            is_available: true,
            withheld: Some(withheld_label(withheld)),
            installed: None,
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
