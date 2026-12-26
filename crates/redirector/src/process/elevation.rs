//! Keeps a program an application starts as administrator from running without the engine.
//!
//! The shell's `runas` verb has a Windows service start the program, where the engine cannot follow.
//! An application without administrator rights is told that the user declined, an answer every
//! caller of the verb has to expect. See ADR-012.

use std::ffi::c_void;
use std::sync::atomic::AtomicPtr;

use windows_sys::Win32::Foundation::{ERROR_CANCELLED, HINSTANCE, HWND, SetLastError};
use windows_sys::Win32::UI::Shell::{SE_ERR_ACCESSDENIED, SHELLEXECUTEINFOA, SHELLEXECUTEINFOW};
use windows_sys::core::{BOOL, PCSTR, PCWSTR, w};

use crate::detour::{hook_export, load_trampoline};
use crate::startup::runs_as_administrator;
use crate::winstr::{ansi_to_string, wide_to_string};

type FnShellExecuteExW = unsafe extern "system" fn(*mut SHELLEXECUTEINFOW) -> BOOL;
type FnShellExecuteExA = unsafe extern "system" fn(*mut SHELLEXECUTEINFOA) -> BOOL;
type FnShellExecuteW = unsafe extern "system" fn(HWND, PCWSTR, PCWSTR, PCWSTR, PCWSTR, i32) -> HINSTANCE;
type FnShellExecuteA = unsafe extern "system" fn(HWND, PCSTR, PCSTR, PCSTR, PCSTR, i32) -> HINSTANCE;

static REAL_SHELL_EXECUTE_EX_W: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static REAL_SHELL_EXECUTE_EX_A: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static REAL_SHELL_EXECUTE_W: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static REAL_SHELL_EXECUTE_A: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());

fn asks_for_administrator(verb: &str) -> bool {
    verb.eq_ignore_ascii_case("runas")
}

/// Reports what the shell reports when the user answers Windows' question with no.
fn refuse(api: &str, program: &str) -> HINSTANCE {
    tracing::warn!(
        "{api}: '{program}' was not started as administrator; an application gets those rights with \
         \"administrator\": true in its entry"
    );
    // SAFETY: only sets this thread's last error.
    unsafe { SetLastError(ERROR_CANCELLED) };
    SE_ERR_ACCESSDENIED as usize as HINSTANCE
}

unsafe extern "system" fn hook_shell_execute_ex_w(info: *mut SHELLEXECUTEINFOW) -> BOOL {
    // SAFETY: `info` is the caller's, under ShellExecuteExW's own contract: null or a structure whose
    // strings are null or NUL-terminated.
    unsafe {
        if let Some(request) = info.as_mut()
            && asks_for_administrator(&wide_to_string(request.lpVerb))
        {
            request.hInstApp = refuse("ShellExecuteExW", &wide_to_string(request.lpFile));
            return 0;
        }
        let real: FnShellExecuteExW = std::mem::transmute(load_trampoline(&REAL_SHELL_EXECUTE_EX_W));
        real(info)
    }
}

unsafe extern "system" fn hook_shell_execute_ex_a(info: *mut SHELLEXECUTEINFOA) -> BOOL {
    // SAFETY: as in `hook_shell_execute_ex_w`.
    unsafe {
        if let Some(request) = info.as_mut()
            && asks_for_administrator(&ansi_to_string(request.lpVerb))
        {
            request.hInstApp = refuse("ShellExecuteExA", &ansi_to_string(request.lpFile));
            return 0;
        }
        let real: FnShellExecuteExA = std::mem::transmute(load_trampoline(&REAL_SHELL_EXECUTE_EX_A));
        real(info)
    }
}

unsafe extern "system" fn hook_shell_execute_w(
    window: HWND,
    verb: PCWSTR,
    file: PCWSTR,
    parameters: PCWSTR,
    directory: PCWSTR,
    show: i32,
) -> HINSTANCE {
    // SAFETY: the strings are the caller's, null or NUL-terminated.
    unsafe {
        if asks_for_administrator(&wide_to_string(verb)) {
            return refuse("ShellExecuteW", &wide_to_string(file));
        }
        let real: FnShellExecuteW = std::mem::transmute(load_trampoline(&REAL_SHELL_EXECUTE_W));
        real(window, verb, file, parameters, directory, show)
    }
}

unsafe extern "system" fn hook_shell_execute_a(
    window: HWND,
    verb: PCSTR,
    file: PCSTR,
    parameters: PCSTR,
    directory: PCSTR,
    show: i32,
) -> HINSTANCE {
    // SAFETY: the strings are the caller's, null or NUL-terminated.
    unsafe {
        if asks_for_administrator(&ansi_to_string(verb)) {
            return refuse("ShellExecuteA", &ansi_to_string(file));
        }
        let real: FnShellExecuteA = std::mem::transmute(load_trampoline(&REAL_SHELL_EXECUTE_A));
        real(window, verb, file, parameters, directory, show)
    }
}

pub(super) fn init_hooks() {
    // An application that has the rights gets the program as its own child from the shell itself.
    if runs_as_administrator() {
        return;
    }
    let shell32 = crate::host_modules::loaded(w!("shell32.dll"));
    let hooks: [(&str, &AtomicPtr<c_void>, *mut c_void); 4] = [
        (
            "ShellExecuteExW",
            &REAL_SHELL_EXECUTE_EX_W,
            hook_shell_execute_ex_w as *mut c_void,
        ),
        (
            "ShellExecuteExA",
            &REAL_SHELL_EXECUTE_EX_A,
            hook_shell_execute_ex_a as *mut c_void,
        ),
        (
            "ShellExecuteW",
            &REAL_SHELL_EXECUTE_W,
            hook_shell_execute_w as *mut c_void,
        ),
        (
            "ShellExecuteA",
            &REAL_SHELL_EXECUTE_A,
            hook_shell_execute_a as *mut c_void,
        ),
    ];
    for (api, slot, hook) in hooks {
        hook_export(shell32, api, slot, hook);
    }
}
