//! An application that opens links and files, and one that is opened with them.

use std::ffi::CString;

use windows_sys::Win32::Foundation::{WAIT_OBJECT_0, WIN32_ERROR};
use windows_sys::Win32::System::Threading::{GetExitCodeProcess, INFINITE, WaitForSingleObject};
use windows_sys::Win32::UI::Shell::{
    ASSOCF_NONE, ASSOCSTR_COMMAND, AssocQueryStringW, SEE_MASK_FLAG_NO_UI, SEE_MASK_NOCLOSEPROCESS,
    SHELLEXECUTEINFOA, SHELLEXECUTEINFOW, ShellExecuteA, ShellExecuteExA, ShellExecuteExW, ShellExecuteW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;
use windows_sys::core::{s, w};

use crate::support::to_wide;

/// The exit code of an application that was opened with something.
const OPENED: i32 = 7;

/// Writes the application's name and `arguments` to `file`, in one step.
pub(crate) fn note(file: &str, arguments: &[String]) -> std::io::Result<i32> {
    let name = std::env::var("PPM_APP_NAME").unwrap_or_default();
    let unfinished = format!("{file}.new");
    std::fs::write(&unfinished, format!("{name} {arguments:?}"))?;
    std::fs::rename(unfinished, file)?;
    Ok(OPENED)
}

/// Opens `target` with the shell's `function`. Returns the exit code of the program that was
/// started, 0 where the function does not tell which one that is, or the error.
pub(crate) fn open(function: &str, target: &str) -> Result<i32, String> {
    let wide = to_wide(target);
    let ansi = CString::new(target).map_err(|error| error.to_string())?;
    let failed = || Err(format!("error {}", last_error()));
    // SAFETY: zeroed structures are valid initial states; every string is NUL-terminated and lives
    // until the calls have returned; a process handle the shell returns is live.
    unsafe {
        let process = match function {
            "ShellExecuteW" | "ShellExecuteA" => {
                let (window, none) = (std::ptr::null_mut(), std::ptr::null());
                let instance = match function {
                    "ShellExecuteW" => ShellExecuteW(
                        window,
                        std::ptr::null(),
                        wide.as_ptr(),
                        std::ptr::null(),
                        std::ptr::null(),
                        SW_HIDE,
                    ),
                    _ => ShellExecuteA(window, s!("open"), ansi.as_ptr().cast(), none, none, SW_HIDE),
                };
                // "If the function succeeds, it returns a value greater than 32", and no handle.
                return if instance as usize > 32 { Ok(0) } else { failed() };
            }
            "ShellExecuteExW" => {
                let mut request: SHELLEXECUTEINFOW = std::mem::zeroed();
                request.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
                request.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI;
                request.lpVerb = w!("open");
                request.lpFile = wide.as_ptr();
                if ShellExecuteExW(&mut request) == 0 {
                    return failed();
                }
                // Copied, because the structure is packed on x86.
                let file = request.lpFile;
                assert_eq!(file, wide.as_ptr(), "the caller's own request came back changed");
                request.hProcess
            }
            "ShellExecuteExA" => {
                let mut request: SHELLEXECUTEINFOA = std::mem::zeroed();
                request.cbSize = size_of::<SHELLEXECUTEINFOA>() as u32;
                request.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI;
                request.lpFile = ansi.as_ptr().cast();
                if ShellExecuteExA(&mut request) == 0 {
                    return failed();
                }
                request.hProcess
            }
            other => return Err(format!("unknown shell function '{other}'")),
        };
        let mut code = 0;
        if WaitForSingleObject(process, INFINITE) != WAIT_OBJECT_0
            || GetExitCodeProcess(process, &mut code) == 0
        {
            return failed();
        }
        Ok(code.cast_signed())
    }
}

/// The command line Windows names for `target`, or the error.
pub(crate) fn command_of(target: &str) -> Result<String, String> {
    let target = to_wide(target);
    let mut length = 0;
    let mut ask = |answer: *mut u16| {
        // SAFETY: the name is NUL-terminated; `length` is the size of `answer`, which may be null.
        unsafe {
            AssocQueryStringW(
                ASSOCF_NONE,
                ASSOCSTR_COMMAND,
                target.as_ptr(),
                std::ptr::null(),
                answer,
                &mut length,
            )
        }
    };
    // `S_FALSE`: the length alone.
    let result = ask(std::ptr::null_mut());
    if result < 0 {
        return Err(format!("{result:#x}"));
    }
    const ENOUGH: usize = 4096;
    let mut answer = vec![0; ENOUGH];
    let result = ask(answer.as_mut_ptr());
    if result != 0 {
        return Err(format!("{result:#x}"));
    }
    Ok(String::from_utf16_lossy(&answer[..length as usize - 1]))
}

fn last_error() -> WIN32_ERROR {
    std::io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or_default()
        .cast_unsigned()
}
