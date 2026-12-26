//! The rotating log file under `.ppm/logs`. Each program installs its own logger; this only
//! prepares the file it writes to, so that every program's log rotates and filters alike.

use std::path::Path;

use anyhow::{Context, Result};
use tracing_appender::non_blocking::{NonBlocking, WorkerGuard};
use tracing_appender::rolling::{RollingFileAppender, Rotation};
use tracing_subscriber::EnvFilter;

use crate::core::layout::PortableLayout;

/// Environment variable holding the `tracing` filter for the log file. The injected engine reads
/// the same variable for `redirector.log`, so one setting raises or lowers every file.
const FILE_FILTER_VAR: &str = "PPM_LOG";
const DEFAULT_FILE_FILTER: &str = "info";

// Why: one file per day, a week of history - enough to cover the run before "it broke yesterday"
//      while keeping the portable volume's log directory bounded. Raise it if support requests
//      routinely need older runs.
const RETAINED_LOG_FILES: usize = 7;

pub struct LogFile {
    pub writer: NonBlocking,
    pub filter: EnvFilter,
    /// Flushes the file when dropped: hold it until the process is about to exit.
    pub guard: WorkerGuard,
}

impl LogFile {
    /// Opens today's `<program>.<date>.log`, or returns `None` when `root` carries no `.ppm`
    /// directory: a program run outside a portable root must not create one by logging.
    pub fn open(root: &Path, program: &str) -> Result<Option<Self>> {
        let ppm_dir = PortableLayout::new(root).ppm_dir();
        if !ppm_dir.is_dir() {
            return Ok(None);
        }
        // Why create it first: the appender prunes old files by listing the directory as it
        // opens, and reports a missing one on stderr itself rather than through an error.
        let logs_dir = ppm_dir.join("logs");
        std::fs::create_dir_all(&logs_dir)
            .with_context(|| format!("Failed to create '{}'", logs_dir.display()))?;
        let appender = RollingFileAppender::builder()
            .rotation(Rotation::DAILY)
            .filename_prefix(program)
            .filename_suffix("log")
            .max_log_files(RETAINED_LOG_FILES)
            .build(&logs_dir)
            .context("Failed to open the log file under .ppm/logs")?;
        let (writer, guard) = tracing_appender::non_blocking(appender);
        Ok(Some(Self {
            writer,
            filter: file_filter()?,
            guard,
        }))
    }
}

/// `PPM_LOG` when set, the documented default when absent. A value that is set but malformed is
/// an error rather than a silent fallback to the default.
fn file_filter() -> Result<EnvFilter> {
    match std::env::var(FILE_FILTER_VAR) {
        Ok(directive) => EnvFilter::try_new(&directive)
            .with_context(|| format!("{FILE_FILTER_VAR}='{directive}' is not a valid log filter")),
        Err(std::env::VarError::NotPresent) => Ok(EnvFilter::new(DEFAULT_FILE_FILTER)),
        Err(error) => Err(error).with_context(|| format!("{FILE_FILTER_VAR} is not valid Unicode")),
    }
}
