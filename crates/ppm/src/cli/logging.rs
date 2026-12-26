//! Where the CLI's messages go: a console sink on stderr and, inside a portable root, a rotating
//! file sink under `.ppm/logs/`.
//!
//! # Why stderr for the console
//! `list` and `check` print tables on stdout - that is the command's data and may be piped or
//! redirected. Progress and diagnostics are not data, so they stay out of that stream.

use anyhow::{Context, Result};
use std::fmt;
use std::path::Path;
use tracing::{Event, Level, Subscriber};
use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::Layer;
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::{FmtContext, FormatEvent, FormatFields};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::util::SubscriberInitExt;

use ppm::core::log_file::LogFile;

/// How much the console shows, chosen by `--quiet` / `--verbose`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConsoleVerbosity {
    Quiet,
    Normal,
    Verbose,
}

impl ConsoleVerbosity {
    fn level(self) -> Level {
        match self {
            Self::Quiet => Level::WARN,
            Self::Normal => Level::INFO,
            Self::Verbose => Level::DEBUG,
        }
    }
}

/// Installs the global subscriber. The returned guard flushes the file sink when dropped, so the
/// caller holds it until the process is about to exit.
///
/// The file sink is attached only inside a portable root.
pub(crate) fn init(root: &Path, verbosity: ConsoleVerbosity) -> Result<Option<WorkerGuard>> {
    let console = tracing_subscriber::fmt::layer()
        .with_writer(std::io::stderr)
        .event_format(ConsoleFormat)
        .with_filter(tracing_subscriber::filter::LevelFilter::from_level(
            verbosity.level(),
        ));

    let (file, guard) = match LogFile::open(root, "ppm")? {
        Some(log) => {
            let layer = tracing_subscriber::fmt::layer()
                .with_writer(log.writer)
                .with_ansi(false)
                .with_target(false)
                .with_filter(log.filter);
            (Some(layer), Some(log.guard))
        }
        None => (None, None),
    };

    tracing_subscriber::registry()
        .with(console)
        .with(file)
        .try_init()
        .context("Failed to install the logger")?;
    Ok(guard)
}

/// Console lines read like the CLI's own output: an informational message is printed as is,
/// anything else carries its level.
///
/// # Ex
/// `info!("Found version 1.2")` -> `Found version 1.2`; `warn!("cache kept")` -> `warn: cache kept`
struct ConsoleFormat;

impl<S, N> FormatEvent<S, N> for ConsoleFormat
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> fmt::Result {
        let level = *event.metadata().level();
        if level != Level::INFO {
            write!(writer, "{}: ", level.as_str().to_ascii_lowercase())?;
        }
        ctx.field_format().format_fields(writer.by_ref(), event)?;
        writeln!(writer)
    }
}
