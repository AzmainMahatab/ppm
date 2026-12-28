use std::path::Path;

use comfy_table::presets::UTF8_FULL;
use comfy_table::{Cell, Color, Table};
use ppm::core::arch::ArchTarget;
use ppm::package;

use ppm::core::app_list::AppList;
use ppm::core::layout::PortableLayout;
use ppm::core::profiles::Profiles;
use ppm::engine::running::RunningApps;

pub(crate) fn run(root: &Path, profile: Option<&str>, arch: ArchTarget) -> anyhow::Result<()> {
    let target_archs = arch.resolve();
    let list = AppList::read(root)?;
    let users = Users::read(root, &list, profile)?;

    let mut table = Table::new();
    table
        .load_style(UTF8_FULL.with_rounded_corners())
        .set_header(vec![
            "App ID",
            "Name",
            "Arch",
            "Version",
            "Target Directory",
            "Executable Path",
            "Dependencies",
            "Profiles",
            "Installed",
        ]);

    for (app_id, app_def) in list.listed(root).filter(|(app_id, _)| users.are_shown(app_id)) {
        for &target_arch in &target_archs {
            if !app_def.is_supported_on_arch(target_arch) {
                let deps_str = app_def
                    .dependencies
                    .as_ref()
                    .map(|d| d.join(", "))
                    .unwrap_or_else(|| "-".to_string());

                table.add_row(vec![
                    Cell::new(app_id),
                    Cell::new(&app_def.name),
                    Cell::new(target_arch.as_str()).fg(Color::DarkGrey),
                    Cell::new("-").fg(Color::DarkGrey),
                    Cell::new(&app_def.target_dir).fg(Color::DarkGrey),
                    Cell::new("-").fg(Color::DarkGrey),
                    Cell::new(deps_str).fg(Color::DarkGrey),
                    Cell::new(users.of(app_id)).fg(Color::DarkGrey),
                    Cell::new("UNSUPPORTED").fg(Color::DarkGrey),
                ]);
                continue;
            }

            let local_v = package::version::detect_local_version(root, app_def, target_arch);
            let is_installed = app_def.is_installed_for_arch(root, target_arch);
            let installed_cell = if is_installed {
                Cell::new("YES").fg(Color::Green)
            } else {
                Cell::new("NO").fg(Color::Red)
            };

            let version_str = match (local_v, is_installed) {
                (Some(v), _) => v,
                (None, true) => "Unversioned".to_string(),
                (None, false) => "-".to_string(),
            };

            let deps_str = app_def
                .dependencies
                .as_ref()
                .map(|d| d.join(", "))
                .unwrap_or_else(|| "-".to_string());

            let rel_exe_path = app_def.executable.as_ref().map_or_else(
                || "-".to_string(),
                |executable| {
                    format!(
                        "Apps/{}/{}/{executable}",
                        target_arch.as_str(),
                        app_def.target_dir
                    )
                },
            );

            table.add_row(vec![
                Cell::new(app_id),
                Cell::new(&app_def.name),
                Cell::new(target_arch.as_str()).fg(Color::Magenta),
                Cell::new(version_str),
                Cell::new(&app_def.target_dir),
                Cell::new(rel_exe_path),
                Cell::new(deps_str),
                Cell::new(users.of(app_id)),
                installed_cell,
            ]);
        }
    }

    for (app_id, withheld) in list.unknown().filter(|(app_id, _)| users.are_shown(app_id)) {
        let mut row = vec![Cell::new(app_id), Cell::new(&withheld.name)];
        row.resize(8, Cell::new("-").fg(Color::DarkGrey));
        row.push(Cell::new(super::withheld_status(&withheld.reason)).fg(Color::Yellow));
        table.add_row(row);
    }

    // Why stdout: the table is the command's data output, meant to be piped or redirected.
    println!("{table}");
    Ok(())
}

/// Which profiles use an application.
struct Users<'a> {
    /// `None` in a root in which no application was started yet.
    profiles: Option<Profiles>,
    running: RunningApps,
    /// The one profile to show.
    only: Option<&'a str>,
}

impl<'a> Users<'a> {
    fn read(root: &Path, list: &AppList, only: Option<&'a str>) -> anyhow::Result<Self> {
        let has_profiles = PortableLayout::new(root).profiles().is_file();
        let profiles = has_profiles.then(|| Profiles::read(root)).transpose()?;
        match &profiles {
            Some(profiles) => profiles.select(only).map(drop)?,
            None if only.is_some() => anyhow::bail!("This folder has no profiles yet. Run 'ppm init' first"),
            None => {}
        }
        Ok(Self {
            running: RunningApps::read(root, &list.manifests)?,
            profiles,
            only,
        })
    }

    fn are_shown(&self, app_id: &str) -> bool {
        self.only.is_none_or(|only| {
            self.profiles
                .iter()
                .flat_map(|profiles| profiles.users_of(app_id))
                .any(|user| user.as_str() == only)
        })
    }

    /// Ex: `personal, work (running)`
    fn of(&self, app_id: &str) -> String {
        let users: Vec<String> = self
            .profiles
            .iter()
            .flat_map(|profiles| profiles.users_of(app_id))
            .map(|user| match self.running.is_running_in(app_id, user.as_str()) {
                true => format!("{user} (running)"),
                false => user.to_string(),
            })
            .collect();
        match users.is_empty() {
            true => "-".to_string(),
            false => users.join(", "),
        }
    }
}
