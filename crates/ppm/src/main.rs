//! ppm — Portable Package Manager & Virtualization Runner (CLI entry point).
//!
//! Command implementations live in `cli/commands/`, the console's progress bars in
//! `cli/progress.rs` and its log sinks in `cli/logging.rs`. Everything a command does beyond
//! talking to the console is the library's.

mod cli;

use std::process::ExitCode;

use clap::Parser;

fn main() -> ExitCode {
    let cli = cli::Cli::parse();
    let root = ppm::core::root::resolve_root();

    // Held until `main` returns: dropping it flushes the file sink's buffered lines.
    let _log_guard = match cli::logging::init(&root, cli.verbosity()) {
        Ok(guard) => guard,
        Err(error) => {
            // Why a direct write: the logger itself failed to start, so there is no sink to
            // route this through.
            eprintln!("error: {error:#}");
            return ExitCode::FAILURE;
        }
    };

    cli::execute(&cli.command, &root).unwrap_or_else(|error| {
        tracing::error!("{error:#}");
        ExitCode::FAILURE
    })
}
