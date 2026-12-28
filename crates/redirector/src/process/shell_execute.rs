//! The shell's functions that open something, in all four forms.

use std::ffi::c_void;
use std::sync::atomic::AtomicPtr;

use windows_sys::Win32::Foundation::{ERROR_NO_ASSOCIATION, HINSTANCE, HWND, SetLastError};
use windows_sys::Win32::UI::Shell::{
    SE_ERR_NOASSOC, SEE_MASK_CLASSKEY, SEE_MASK_IDLIST, SEE_MASK_INVOKEIDLIST, SHELLEXECUTEINFOA,
    SHELLEXECUTEINFOW,
};
use windows_sys::core::{BOOL, PCSTR, PCWSTR, w};

use super::elevation;
use super::open::{self, Opening, Start};
use crate::detour::{hook_export, load_trampoline};
use crate::winstr::{ansi_to_string, to_wide, wide_to_string};

type FnShellExecuteExW = unsafe extern "system" fn(*mut SHELLEXECUTEINFOW) -> BOOL;
type FnShellExecuteExA = unsafe extern "system" fn(*mut SHELLEXECUTEINFOA) -> BOOL;
type FnShellExecuteW = unsafe extern "system" fn(HWND, PCWSTR, PCWSTR, PCWSTR, PCWSTR, i32) -> HINSTANCE;
type FnShellExecuteA = unsafe extern "system" fn(HWND, PCSTR, PCSTR, PCSTR, PCSTR, i32) -> HINSTANCE;

static REAL_SHELL_EXECUTE_EX_W: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static REAL_SHELL_EXECUTE_EX_A: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static REAL_SHELL_EXECUTE_W: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static REAL_SHELL_EXECUTE_A: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());

/// Reports what the shell reports for something no program is registered for.
fn refuse_to_open() -> HINSTANCE {
    // SAFETY: only sets this thread's last error.
    unsafe { SetLastError(ERROR_NO_ASSOCIATION) };
    SE_ERR_NOASSOC as usize as HINSTANCE
}

/// Whether the request names what to open by `lpFile`, and leaves the program to the shell. An
/// application can also name the class or an item of the shell itself.
fn names_only_a_file(mask: u32, has_item: bool) -> bool {
    mask & SEE_MASK_CLASSKEY == 0 && (mask & SEE_MASK_IDLIST == 0 || !has_item)
}

unsafe extern "system" fn hook_shell_execute_ex_w(info: *mut SHELLEXECUTEINFOW) -> BOOL {
    // SAFETY: `info` is the caller's, under ShellExecuteExW's own contract: null or a structure whose
    // strings are null or NUL-terminated.
    unsafe {
        let real: FnShellExecuteExW = std::mem::transmute(load_trampoline(&REAL_SHELL_EXECUTE_EX_W));
        let Some(request) = info.as_mut() else {
            return real(info);
        };
        let (verb, file) = (wide_to_string(request.lpVerb), wide_to_string(request.lpFile));
        if elevation::is_refused(&verb) {
            request.hInstApp = elevation::refuse("ShellExecuteExW", &file);
            return 0;
        }
        if !names_only_a_file(request.fMask, !request.lpIDList.is_null()) {
            return real(info);
        }
        match open::decide(&verb, &file, &wide_to_string(request.lpDirectory)) {
            Opening::AsAsked => real(info),
            Opening::Refused => {
                request.hInstApp = refuse_to_open();
                0
            }
            Opening::Start(start) => start_instead(request, &start, real),
        }
    }
}

/// Starts `start` with everything else `request` asks for, and leaves the answer in `request`.
///
/// # Safety
/// `request` must be valid for ShellExecuteExW, which `real` is.
unsafe fn start_instead(request: &mut SHELLEXECUTEINFOW, start: &Start, real: FnShellExecuteExW) -> BOOL {
    let (program, parameters) = (to_wide(&start.program), to_wide(&start.parameters));
    let asked = (
        request.fMask,
        request.lpVerb,
        request.lpFile,
        request.lpParameters,
    );
    request.fMask &= !SEE_MASK_INVOKEIDLIST;
    request.lpVerb = std::ptr::null();
    request.lpFile = program.as_ptr();
    request.lpParameters = parameters.as_ptr();
    // SAFETY: per the contract; the two strings outlive the call, and the caller gets its own back.
    let result = unsafe { real(request) };
    (
        request.fMask,
        request.lpVerb,
        request.lpFile,
        request.lpParameters,
    ) = asked;
    result
}

unsafe extern "system" fn hook_shell_execute_ex_a(info: *mut SHELLEXECUTEINFOA) -> BOOL {
    // SAFETY: as in `hook_shell_execute_ex_w`.
    unsafe {
        let real: FnShellExecuteExA = std::mem::transmute(load_trampoline(&REAL_SHELL_EXECUTE_EX_A));
        let Some(request) = info.as_mut() else {
            return real(info);
        };
        let (verb, file) = (ansi_to_string(request.lpVerb), ansi_to_string(request.lpFile));
        if elevation::is_refused(&verb) {
            request.hInstApp = elevation::refuse("ShellExecuteExA", &file);
            return 0;
        }
        if !names_only_a_file(request.fMask, !request.lpIDList.is_null()) {
            return real(info);
        }
        let directory = ansi_to_string(request.lpDirectory);
        match open::decide(&verb, &file, &directory) {
            Opening::AsAsked => real(info),
            Opening::Refused => {
                request.hInstApp = refuse_to_open();
                0
            }
            // The program's path may have characters the ANSI code page lacks.
            Opening::Start(start) => {
                let directory = to_wide(&directory);
                // Both forms have the same layout and differ only in what their strings point to.
                let mut wide: SHELLEXECUTEINFOW = info.cast::<SHELLEXECUTEINFOW>().read();
                wide.lpDirectory = match request.lpDirectory.is_null() {
                    true => std::ptr::null(),
                    false => directory.as_ptr(),
                };
                let real: FnShellExecuteExW = std::mem::transmute(load_trampoline(&REAL_SHELL_EXECUTE_EX_W));
                let result = start_instead(&mut wide, &start, real);
                request.hInstApp = wide.hInstApp;
                request.hProcess = wide.hProcess;
                result
            }
        }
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
        let real: FnShellExecuteW = std::mem::transmute(load_trampoline(&REAL_SHELL_EXECUTE_W));
        let (asked_verb, asked_file) = (wide_to_string(verb), wide_to_string(file));
        if elevation::is_refused(&asked_verb) {
            return elevation::refuse("ShellExecuteW", &asked_file);
        }
        match open::decide(&asked_verb, &asked_file, &wide_to_string(directory)) {
            Opening::AsAsked => real(window, verb, file, parameters, directory, show),
            Opening::Refused => refuse_to_open(),
            Opening::Start(start) => start_simply(window, &start, directory, show),
        }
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
        let real: FnShellExecuteA = std::mem::transmute(load_trampoline(&REAL_SHELL_EXECUTE_A));
        let (asked_verb, asked_file) = (ansi_to_string(verb), ansi_to_string(file));
        if elevation::is_refused(&asked_verb) {
            return elevation::refuse("ShellExecuteA", &asked_file);
        }
        let asked_directory = ansi_to_string(directory);
        match open::decide(&asked_verb, &asked_file, &asked_directory) {
            Opening::AsAsked => real(window, verb, file, parameters, directory, show),
            Opening::Refused => refuse_to_open(),
            Opening::Start(start) => {
                let wide = to_wide(&asked_directory);
                let directory = match directory.is_null() {
                    true => std::ptr::null(),
                    false => wide.as_ptr(),
                };
                start_simply(window, &start, directory, show)
            }
        }
    }
}

/// # Safety
/// `directory` must be null or a NUL-terminated string.
unsafe fn start_simply(window: HWND, start: &Start, directory: PCWSTR, show: i32) -> HINSTANCE {
    let (program, parameters) = (to_wide(&start.program), to_wide(&start.parameters));
    // SAFETY: per the contract, and the two strings outlive the call.
    unsafe {
        let real: FnShellExecuteW = std::mem::transmute(load_trampoline(&REAL_SHELL_EXECUTE_W));
        real(
            window,
            std::ptr::null(),
            program.as_ptr(),
            parameters.as_ptr(),
            directory,
            show,
        )
    }
}

pub(super) fn init_hooks() {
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
