use std::path::Path;
use std::process::ExitCode;

use ppm::engine::launcher::LaunchStyle;
use ppm::engine::runner::run_app;

/// Launches the application and returns its exit code, which `ppm` itself exits with.
pub(crate) fn run(
    root: &Path,
    profile: Option<&str>,
    app: &str,
    args: &[String],
    detached: bool,
) -> anyhow::Result<ExitCode> {
    let style = match detached {
        true => LaunchStyle::Detached,
        false => LaunchStyle::Attached,
    };
    run_app(root, profile, app, args, style)
}
