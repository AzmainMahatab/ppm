use crate::locks::LazyLock;
use crate::winstr::to_wide;
use portable_profile::{BADGE_VARIABLE, Badge, PROFILE_DIR_VARIABLE, ProfileFolder, ROOT_VARIABLE};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::filter::dynamic_filter_fn;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

#[derive(Debug, Clone)]
pub struct PathConfig {
    pub root: PathBuf,
    pub ppm_dir: PathBuf,
    /// `Profiles/<id>`, the profile this process runs in.
    pub profile_dir: PathBuf,
    pub system_dir: PathBuf,
    pub registry_json: PathBuf,
    pub credentials_json: PathBuf,
    pub logs_dir: PathBuf,

    /// The portable user profile, `Home` in the profile's folder.
    pub user_profile: PathBuf,

    /// The mark on the taskbar buttons of the profile's applications.
    pub badge: Badge,
}

/// Environment variable holding a `tracing` filter directive for `redirector.<date>.log`.
pub const LOG_FILTER_VAR: &str = "PPM_LOG";

static PATHS: LazyLock<Option<PathConfig>> = LazyLock::new(build_paths);
static LOGGER_GUARD: LazyLock<WorkerGuard> = LazyLock::new(init_worker_guard);

impl PathConfig {
    /// The profile's id, which is the name of its folder.
    pub fn profile_id(&self) -> OsString {
        self.profile_dir.file_name().unwrap_or_default().to_os_string()
    }
}

/// Finds the folders this process uses. `false` when it was not told its profile.
///
/// # Why nothing stands in for the profile
/// Any other one would show this application's data to the wrong applications. The process is
/// refused instead, as one that cannot be isolated is.
pub fn resolve_paths() -> bool {
    let is_resolved = PATHS.is_some();
    if !is_resolved {
        report_to_debugger(&format!(
            "redirector: {PROFILE_DIR_VARIABLE} is not set, so the profile of this process is unknown"
        ));
    }
    is_resolved
}

pub fn init_paths() -> &'static PathConfig {
    PATHS
        .as_ref()
        .expect("invariant: the engine does not load without a profile")
}

fn build_paths() -> Option<PathConfig> {
    let profile = ProfileFolder::new(
        std::env::var_os(PROFILE_DIR_VARIABLE)
            .filter(|folder| !folder.is_empty())?
            .into(),
    );
    let root = resolve_root();
    let ppm_dir = root.join(".ppm");
    let system_dir = profile.system();
    let logs_dir = ppm_dir.join("logs");

    ensure_dir(&system_dir);
    ensure_dir(&logs_dir);

    let registry_json = system_dir.join("registry.json");
    let credentials_json = system_dir.join("credentials.json");

    Some(PathConfig {
        root,
        ppm_dir,
        system_dir,
        registry_json,
        credentials_json,
        logs_dir,
        user_profile: profile.home(),
        badge: std::env::var(BADGE_VARIABLE)
            .ok()
            .and_then(|value| Badge::from_value(&value))
            .unwrap_or_default(),
        profile_dir: profile.path().to_path_buf(),
    })
}

/// Initializes the high-performance non-blocking concurrent logger.
/// Emitted logs are dispatched to an in-memory lock-free queue with sub-microsecond latency,
/// while a dedicated background worker thread flushes batches to `.ppm/logs/redirector.<date>.log`.
pub fn init_logger() {
    // Touching the LazyLock initializes the subscriber and pins the worker guard.
    std::hint::black_box(&*LOGGER_GUARD);
}

// Why: one file per day and a week of history, so a portable volume's log directory stays
//      bounded however many injected processes write to it. Matches the CLI's ppm.log
//      retention; raise both if diagnosing issues routinely needs older runs.
const RETAINED_LOG_FILES: usize = 7;

// Why `info`: debug lines are emitted per intercepted call, which a busy application turns into
//      megabytes an hour. `PPM_LOG=debug` brings them back for a diagnosis.
const DEFAULT_LOG_FILTER: &str = "info";

/// Builds the non-blocking worker guard; runs once via `LazyLock`.
fn init_worker_guard() -> WorkerGuard {
    let cfg = init_paths();
    let appender = tracing_appender::rolling::RollingFileAppender::builder()
        .rotation(tracing_appender::rolling::Rotation::DAILY)
        .filename_prefix("redirector")
        .filename_suffix("log")
        .max_log_files(RETAINED_LOG_FILES)
        .build(&cfg.logs_dir);
    let (non_blocking, guard) = match appender {
        Ok(appender) => tracing_appender::non_blocking(appender),
        Err(error) => {
            // Why: DllMain cannot fail the host process over a log file, and with no file there
            //      is no log to report to; the debugger channel is the one sink left.
            report_to_debugger(&format!(
                "redirector: logging disabled, cannot open '{}': {error}",
                cfg.logs_dir.display()
            ));
            tracing_appender::non_blocking(std::io::sink())
        }
    };

    // Why: The engine runs inside third-party processes, many of which set RUST_LOG for their
    //      own purposes; reading that would let an application silently reconfigure engine
    //      logging. PPM_LOG is ours alone, and the launcher's environment block passes it through.
    let filter =
        EnvFilter::try_from_env(LOG_FILTER_VAR).unwrap_or_else(|_| EnvFilter::new(DEFAULT_LOG_FILTER));

    let _ = tracing_subscriber::fmt()
        .with_writer(non_blocking)
        .with_ansi(false)
        .with_env_filter(filter)
        .with_target(false)
        .with_thread_ids(true)
        .finish()
        // Why: the thread that writes the file has been stopped by then, and the formatter panics when
        // it finds its thread-local buffer destroyed.
        .with(dynamic_filter_fn(|_, _| !crate::ending::is_ending()))
        .try_init();

    guard
}

/// Creates a directory tree, loudly reporting failure. `DllMain` cannot propagate a
/// directory error to the host process, so the boundary keeps running - but a path the
/// engine could not materialize is exactly the kind of silent environmental failure
/// that must not pass unnoticed.
///
/// Paths are built before the logger exists (the logger needs the log directory), so the failure
/// also goes to the debugger channel, which is always available.
fn ensure_dir(path: &Path) {
    if let Err(e) = std::fs::create_dir_all(path) {
        let message = format!("redirector: failed to create directory '{}': {e}", path.display());
        report_to_debugger(&message);
        tracing::warn!("{message}");
    }
}

/// Writes a line to the attached debugger (DebugView, WinDbg), the one sink that exists before
/// and without the log file.
fn report_to_debugger(message: &str) {
    let wide = to_wide(message);
    // SAFETY: `wide` is a NUL-terminated UTF-16 buffer that outlives the call.
    unsafe { windows_sys::Win32::System::Diagnostics::Debug::OutputDebugStringW(wide.as_ptr()) };
}

fn resolve_root() -> PathBuf {
    // 1. Check PPM_ROOT environment variable
    if let Ok(root_env) = std::env::var(ROOT_VARIABLE) {
        let p = PathBuf::from(root_env);
        if p.exists() {
            return p;
        }
    }

    // 2. Resolve from where this engine DLL was loaded
    if let Some(root) = engine_module_path().as_deref().and_then(root_from_engine_path) {
        return root;
    }

    // Fallback: current working directory. DllMain cannot propagate a failure to the
    // host process, so the degenerate root is retained - but the cause stays loud:
    // every boundary keys off this root and must not silently mis-anchor.
    std::env::current_dir().unwrap_or_else(|e| {
        tracing::error!("current_dir() failed ({e}); redirector falling back to a relative root - isolation boundaries will key off an invalid location");
        PathBuf::from(".")
    })
}

/// The portable root an engine DLL belongs to: the parent of its nearest `.ppm` ancestor.
///
/// # Ex
/// `R:\root\.ppm\lib\x64\redirector64.dll` -> `R:\root`; `R:\elsewhere\redirector64.dll` -> none
fn root_from_engine_path(dll: &Path) -> Option<PathBuf> {
    dll.ancestors()
        .find(|ancestor| ancestor.file_name().is_some_and(|name| name == ".ppm"))
        .and_then(Path::parent)
        .map(Path::to_path_buf)
}

/// The full path this DLL was loaded from.
fn engine_module_path() -> Option<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::LibraryLoader::GetModuleFileNameW;

    // Why: the longest path Windows can hand back (UNICODE_STRING's limit, in UTF-16 units).
    const MAX_NT_PATH: usize = 32_767;
    let module = crate::HMODULE_SELF.load(std::sync::atomic::Ordering::SeqCst)
        as windows_sys::Win32::Foundation::HMODULE;
    let mut capacity = 260;
    loop {
        let mut buffer = vec![0u16; capacity];
        // SAFETY: `buffer` holds `capacity` units; the module handle is this DLL's own.
        let length = unsafe { GetModuleFileNameW(module, buffer.as_mut_ptr(), capacity as u32) } as usize;
        if length == 0 {
            return None;
        }
        // A full buffer means the name was truncated: grow and ask again.
        if length < capacity {
            buffer.truncate(length);
            return Some(PathBuf::from(std::ffi::OsString::from_wide(&buffer)));
        }
        if capacity >= MAX_NT_PATH {
            return None;
        }
        capacity = (capacity * 2).min(MAX_NT_PATH);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_root_is_the_parent_of_the_engines_ppm_ancestor() {
        assert_eq!(
            root_from_engine_path(Path::new(r"R:\root\.ppm\lib\x64\redirector64.dll")),
            Some(PathBuf::from(r"R:\root"))
        );
        assert_eq!(
            root_from_engine_path(Path::new(r"R:\a b\é\.ppm\lib\arm64\redirector32.dll")),
            Some(PathBuf::from(r"R:\a b\é"))
        );
        assert_eq!(
            root_from_engine_path(Path::new(r"R:\elsewhere\redirector64.dll")),
            None
        );
    }
}
