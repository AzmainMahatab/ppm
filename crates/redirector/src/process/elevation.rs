//! Keeps a program an application starts as administrator from running without the engine.
//!
//! The shell's `runas` verb has a Windows service start the program, where the engine cannot follow.
//! An application without administrator rights is told that the user declined, an answer every
//! caller of the verb has to expect. See ADR-012.

use windows_sys::Win32::Foundation::{ERROR_CANCELLED, HINSTANCE, SetLastError};
use windows_sys::Win32::UI::Shell::SE_ERR_ACCESSDENIED;

use crate::startup::runs_as_administrator;

/// Whether the shell's `verb` starts a program with rights this application does not have. One that
/// has them gets the program as its own child from the shell itself.
pub(super) fn is_refused(verb: &str) -> bool {
    verb.eq_ignore_ascii_case("runas") && !runs_as_administrator()
}

/// Reports what the shell reports when the user answers Windows' question with no.
pub(super) fn refuse(api: &str, program: &str) -> HINSTANCE {
    tracing::warn!(
        "{api}: '{program}' was not started as administrator; an application gets those rights with \
         \"administrator\": true in its entry"
    );
    // SAFETY: only sets this thread's last error.
    unsafe { SetLastError(ERROR_CANCELLED) };
    SE_ERR_ACCESSDENIED as usize as HINSTANCE
}
