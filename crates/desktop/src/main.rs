//! `ppm-desktop.exe`: the window for ppm.
//!
//! What it does to applications is the `ppm` library's work, shared with `ppm.exe`; this crate
//! shows it. `library` reads what the root holds, `jobs` and `updates` run the slow work on
//! background threads, and `main_window` draws and reacts.

#![windows_subsystem = "windows"]

mod icons;
mod jobs;
mod library;
mod main_window;
mod theme;
mod updates;

use std::path::Path;
use std::sync::Arc;

use anyhow::{Context as _, Result};
use gpui_kit::component::TitleBar;
use gpui_kit::{AppContext as _, Bounds, SharedString, WindowBounds, WindowOptions, px, size};
use ppm::core::log_file::LogFile;
use ppm::core::root::resolve_root;
use ppm::package::catalog::CatalogSource;
use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, Layer};

use crate::main_window::MainWindow;

const NAME: &str = "ppm";

fn main() {
    report_panics();
    let root: Arc<Path> = resolve_root().into();
    let _log = init_logging(&root).unwrap_or_else(|error| {
        show_error(&format!("{error:#}"));
        None
    });

    gpui_kit::application()
        .with_assets(gpui_kit::assets::Assets)
        .run(move |cx| {
            gpui_kit::init(cx);
            theme::init(cx);
            main_window::bind_keys(cx);
            cx.on_window_closed(|cx, _| {
                if cx.windows().is_empty() {
                    cx.quit();
                }
            })
            .detach();

            let options = WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(Bounds::centered(
                    None,
                    size(px(920.), px(640.)),
                    cx,
                ))),
                window_min_size: Some(size(px(560.), px(420.))),
                ..TitleBar::window_options()
            };
            let opened = gpui_kit::open_window(options, cx, move |window, cx| {
                window.set_window_title(&SharedString::from(NAME));
                cx.new(|cx| MainWindow::new(root, CatalogSource::official(), window, cx))
            });
            cx.spawn(async move |cx| {
                // Without a window nothing would show that the program is still there.
                if let Err(error) = opened.await {
                    tracing::error!("The window did not open: {error:#}");
                    show_error(&format!("The window could not be opened.\n\n{error:#}"));
                    cx.update(|cx| cx.quit());
                }
            })
            .detach();
        });
}

/// Installs the logger. The returned guard flushes the file when dropped. Outside a portable root
/// there is nowhere to log to, and the messages are dropped.
fn init_logging(root: &Path) -> Result<Option<WorkerGuard>> {
    let Some(log) = LogFile::open(root, "desktop")? else {
        return Ok(None);
    };
    // Why the extra directive: the graphics libraries report at `info` what only their own
    //      developers can use.
    let quiet = EnvFilter::new("info,gpui=warn,gpui_platform_windows=warn,wgpu=warn,naga=warn");
    let file = tracing_subscriber::fmt::layer()
        .with_writer(log.writer)
        .with_ansi(false)
        .with_target(false)
        .with_filter(log.filter);
    tracing_subscriber::registry()
        .with(quiet)
        .with(file)
        .try_init()
        .context("Failed to install the logger")?;
    Ok(Some(log.guard))
}

/// A program without a console has nowhere to print why it stopped, so a dialog says it.
fn report_panics() {
    std::panic::set_hook(Box::new(|panic| {
        tracing::error!("{panic}");
        show_error(&format!("ppm stopped because of an internal error.\n\n{panic}"));
    }));
}

fn show_error(message: &str) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MB_OK, MessageBoxW};

    let wide = |text: &str| text.encode_utf16().chain([0]).collect::<Vec<u16>>();
    let (message, title) = (wide(message), wide(NAME));
    // SAFETY: both strings are NUL-terminated and outlive the call.
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            message.as_ptr(),
            title.as_ptr(),
            MB_OK | MB_ICONERROR,
        )
    };
}
