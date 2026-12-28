pub(crate) mod commands;
pub(crate) mod logging;
pub(crate) mod progress;

use clap::{Parser, Subcommand};
use std::path::Path;
use std::process::ExitCode;

use ppm::core::arch::ArchTarget;

#[derive(Parser)]
// `version` with no value takes CARGO_PKG_VERSION, so `ppm --version` can never drift from
// the crate version the way the previous hard-coded literal did.
#[command(
    name = "ppm",
    about = "Portable Windows package manager and runner — keeps apps and their state in one folder, off the host PC",
    version
)]
pub(crate) struct Cli {
    // Why not `global = true`: `ppm run <app> <args...>` hands every argument after the app to
    // the application, and a global `-v` would be taken from that list. Verbosity is therefore
    // given before the subcommand: `ppm -v install all`.
    /// Show debug messages on the console
    #[arg(short, long, conflicts_with = "quiet")]
    verbose: bool,

    /// Show only warnings and errors on the console
    #[arg(short, long)]
    quiet: bool,

    #[command(subcommand)]
    pub(crate) command: Commands,
}

impl Cli {
    pub(crate) fn verbosity(&self) -> logging::ConsoleVerbosity {
        match (self.verbose, self.quiet) {
            (true, _) => logging::ConsoleVerbosity::Verbose,
            (_, true) => logging::ConsoleVerbosity::Quiet,
            _ => logging::ConsoleVerbosity::Normal,
        }
    }
}

#[derive(Subcommand)]
pub(crate) enum Commands {
    /// Initialize the portable environment and scaffold directories
    Init,

    /// Launch an application, keeping its state in this folder
    #[command(disable_help_flag = true)]
    Run {
        /// Profile to start it in (defaults to the default of profiles.json)
        #[arg(short, long)]
        profile: Option<String>,

        // How a `ppm` started as administrator for a windowed application is told that its own
        // console is hidden and not meant for the application.
        #[arg(long, hide = true)]
        detached: bool,

        /// Application identifier from apps.json or raw executable path
        app: String,

        /// Additional arguments passed directly to the application
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },

    /// Check for online updates across configured applications
    Check {
        /// Target CPU architecture (x64, arm64, or all)
        #[arg(short, long, default_value = "all")]
        arch: ArchTarget,
    },

    /// Install one or all configured applications, dependencies first.
    ///
    /// An application already installed at the latest version is left alone; pass `--force` to
    /// reinstall it regardless.
    Install {
        /// Application identifier to install, or 'all'
        app: String,

        /// Target CPU architecture (defaults to current host architecture)
        #[arg(short, long)]
        arch: Option<ArchTarget>,

        /// Profile to install it for (defaults to the default of profiles.json)
        #[arg(short, long)]
        profile: Option<String>,

        /// Reinstall even when the installed version is already current
        #[arg(short, long)]
        force: bool,
    },

    /// Update installed applications to the latest online release (never installs new ones)
    #[command(group(clap::ArgGroup::new("target").required(true).args(["app", "all"])))]
    Update {
        /// Installed application to update
        app: Option<String>,

        /// Update every installed application
        #[arg(long)]
        all: bool,

        /// Target CPU architecture (defaults to current host architecture)
        #[arg(short, long)]
        arch: Option<ArchTarget>,
    },

    /// Generate or refresh 1-click .bat launchers in the root directory
    #[command(alias = "create-launchers")]
    Link {
        /// Specific application identifier, or 'all' for every application of every profile
        #[arg(default_value = "all")]
        app: String,

        /// Profile the application's launcher starts it in (defaults to the default of
        /// profiles.json)
        #[arg(short, long, requires = "app")]
        profile: Option<String>,
    },

    /// List all configured applications and their dynamic installation status
    List {
        /// Show only the applications of this profile
        #[arg(short, long)]
        profile: Option<String>,

        /// Target CPU architecture (x64, arm64, or all)
        #[arg(short, long, default_value = "all")]
        arch: ArchTarget,
    },

    /// Generate or update the JSON schemas (apps.schema.json, profiles.schema.json)
    Schema,

    /// Validate apps.json and profiles.json
    Validate,

    /// Remove an installed application (and its launcher once no copy remains)
    Uninstall {
        /// Application identifier to remove
        app: String,

        /// Take it out of this profile only; the program is removed once no profile uses it
        #[arg(short, long, conflicts_with = "arch")]
        profile: Option<String>,

        /// Architecture to remove (x64, arm64, or all)
        #[arg(short, long, default_value = "all")]
        arch: ArchTarget,
    },

    /// Empty the download cache and remove debris left by interrupted installs
    Clean,
}

/// Executes the parsed command against the resolved portable root and returns the process exit
/// code: the launched application's own code for `run`, zero for every other command.
pub(crate) fn execute(command: &Commands, root: &Path) -> anyhow::Result<ExitCode> {
    match command {
        Commands::Run {
            profile,
            app,
            args,
            detached,
        } => return commands::run::run(root, profile.as_deref(), app, args, *detached),
        Commands::Init => commands::init::run(root),
        Commands::Check { arch } => commands::check::run(root, *arch),
        Commands::Install {
            app,
            arch,
            profile,
            force,
        } => commands::install::run(root, app, *arch, profile.as_deref(), *force),
        Commands::Update { app, all: _, arch } => commands::update::run(root, app.as_deref(), *arch),
        Commands::Link { app, profile } => commands::link::run(root, app, profile.as_deref()),
        Commands::List { profile, arch } => commands::list::run(root, profile.as_deref(), *arch),
        Commands::Schema => commands::schema::run(root),
        Commands::Validate => commands::validate::run(root),
        Commands::Uninstall { app, profile, arch } => {
            commands::uninstall::run(root, app, profile.as_deref(), *arch)
        }
        Commands::Clean => commands::clean::run(root),
    }?;
    Ok(ExitCode::SUCCESS)
}
