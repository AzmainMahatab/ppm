//! Lets `ppm` tell which profile a process runs in.

use portable_profile::Namespace;
use windows_sys::Win32::System::Threading::CreateEventW;

use crate::paths::init_paths;
use crate::winstr::to_wide;

/// Creates the kernel object `ppm` looks for beside a process of an application.
///
/// # Why a kernel object
/// Windows removes it when the process ends, however that happens; a file would stay behind after a
/// crash. The handle is never closed for the same reason.
pub fn announce() {
    let paths = init_paths();
    let namespace = Namespace::new(&paths.root, &paths.profile_id().to_string_lossy());
    let marker = to_wide(&namespace.running_marker(std::process::id()));
    // SAFETY: the name is NUL-terminated and outlives the call; the other arguments are defaults.
    let event = unsafe { CreateEventW(std::ptr::null(), 1, 0, marker.as_ptr()) };
    if event.is_null() {
        // A sandboxed process may not create named objects. The one that started it has.
        tracing::debug!(
            "This process is not marked as running: {}",
            std::io::Error::last_os_error()
        );
    }
}
