//! ppm — Portable Package Manager & Virtualization Runner (CLI entry point).
//!
//! Command implementations live in `cli/commands/`, shared install machinery in
//! `cli/pipeline.rs`, root/manifest resolution in `cli/context.rs`, and log sinks in
//! `cli/logging.rs`.

mod cli;

use std::process::ExitCode;

use clap::Parser;

fn main() -> ExitCode {
    let cli = cli::Cli::parse();
    let root = cli::context::resolve_root();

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
