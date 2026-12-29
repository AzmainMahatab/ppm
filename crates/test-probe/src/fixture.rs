//! The body the fixture applications share. Each is an ordinary small program of one kind (windowed,
//! demanding administrator rights) that reports how it was started.

#[path = "busy.rs"]
mod busy;

use std::ffi::CString;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Threading::{GetExitCodeProcess, INFINITE, WaitForSingleObject};
use windows_sys::Win32::UI::Shell::{
    IsUserAnAdmin, SEE_MASK_FLAG_NO_UI, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOA, SHELLEXECUTEINFOW,
    ShellExecuteA, ShellExecuteExA, ShellExecuteExW, ShellExecuteW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;
use windows_sys::core::{s, w};

/// Proves that the application's own exit code reached the caller: no failure of `ppm` ends with it.
const EXIT_CODE: i32 = 7;

/// The fixture gave up waiting for the shell.
const NOBODY_ANSWERED: i32 = 8;

/// Has the fixture start the program named next, with the remaining arguments, and wait for it.
const START: &str = "--start";

/// Has the fixture ask the shell to start a program as administrator: the name of the shell function
/// to ask, the program, its arguments. The fixture exits with the program's code or, when the shell
/// did not start it, with the error the shell left.
const ASK: &str = "--ask";

/// Has the fixture start itself many times with [`BE_BUSY`] and check how each one ends.
const END_BUSY: &str = "--end-busy";

/// Has the fixture end while its other threads use the registry.
const BE_BUSY: &str = "--be-busy";

/// Writes the report to `<program name>.txt` in the user profile, as a windowed program has no
/// console to print it to, and ends the process.
pub(crate) fn run() -> ! {
    let program = std::env::current_exe().expect("the fixture's own path");
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    match arguments.as_slice() {
        [flag] if flag == END_BUSY => std::process::exit(busy::end_many(&program)),
        [flag] if flag == BE_BUSY => busy::end(),
        _ => {}
    }
    let profile = std::env::var_os("USERPROFILE").expect("USERPROFILE");

    // SAFETY: takes no arguments and only reads this process's token.
    let administrator = unsafe { IsUserAnAdmin() } != 0;
    let report = format!(
        "administrator={administrator} engine={} arguments={}",
        has_engine(),
        arguments.join("|")
    );
    let name = program.file_stem().expect("the fixture's file name");
    std::fs::write(Path::new(&profile).join(name).with_extension("txt"), report).expect("write the report");

    if let [flag, child, rest @ ..] = arguments.as_slice()
        && flag == START
    {
        let status = Command::new(child).args(rest).status().expect("start the child");
        std::process::exit(status.code().expect("the child's exit code"));
    }
    if let [flag, function, program, rest @ ..] = arguments.as_slice()
        && flag == ASK
    {
        give_up_when_nobody_answers();
        std::process::exit(ask_for_administrator(function, program, &rest.join(" ")));
    }
    std::process::exit(EXIT_CODE)
}

/// Ends the fixture when the shell asks the user, which it does without the engine's answer: nobody
/// sits in front of a test.
fn give_up_when_nobody_answers() {
    // Above the time the shell and a program it starts take on a busy test machine.
    const PATIENCE: Duration = Duration::from_secs(20);
    std::thread::spawn(|| {
        std::thread::sleep(PATIENCE);
        eprintln!("the shell still waits for an answer from the user");
        std::process::exit(NOBODY_ANSWERED);
    });
}

fn ask_for_administrator(function: &str, program: &str, arguments: &str) -> i32 {
    let (wide_program, wide_arguments) = (wide(program), wide(arguments));
    let ansi = |text: &str| CString::new(text).expect("an argument without NUL");
    let (ansi_program, ansi_arguments) = (ansi(program), ansi(arguments));
    let (window, directory, show) = (std::ptr::null_mut(), std::ptr::null(), SW_HIDE);
    // SAFETY: zeroed structures are valid initial states; every string is NUL-terminated and lives
    // until the calls have returned; a process handle the shell returns is live.
    unsafe {
        let process = match function {
            "ShellExecuteW" | "ShellExecuteA" => {
                let instance = if function == "ShellExecuteW" {
                    let (file, parameters) = (wide_program.as_ptr(), wide_arguments.as_ptr());
                    ShellExecuteW(window, w!("runas"), file, parameters, directory, show)
                } else {
                    let (file, parameters) = (ansi_program.as_ptr().cast(), ansi_arguments.as_ptr().cast());
                    ShellExecuteA(window, s!("RunAs"), file, parameters, directory.cast(), show)
                };
                // "If the function succeeds, it returns a value greater than 32", and no handle.
                return if instance as usize > 32 { 0 } else { last_error() };
            }
            "ShellExecuteExW" => {
                let mut request: SHELLEXECUTEINFOW = std::mem::zeroed();
                request.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
                request.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI;
                request.lpVerb = w!("runas");
                request.lpFile = wide_program.as_ptr();
                request.lpParameters = wide_arguments.as_ptr();
                if ShellExecuteExW(&mut request) == 0 {
                    return last_error();
                }
                request.hProcess
            }
            "ShellExecuteExA" => {
                let mut request: SHELLEXECUTEINFOA = std::mem::zeroed();
                request.cbSize = size_of::<SHELLEXECUTEINFOA>() as u32;
                request.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI;
                request.lpVerb = s!("RunAs");
                request.lpFile = ansi_program.as_ptr().cast();
                request.lpParameters = ansi_arguments.as_ptr().cast();
                if ShellExecuteExA(&mut request) == 0 {
                    return last_error();
                }
                request.hProcess
            }
            other => panic!("unknown shell function '{other}'"),
        };
        let mut code = 0;
        assert_eq!(WaitForSingleObject(process, INFINITE), WAIT_OBJECT_0);
        assert_ne!(GetExitCodeProcess(process, &mut code), 0);
        code as i32
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn last_error() -> i32 {
    std::io::Error::last_os_error()
        .raw_os_error()
        .expect("an error of the operating system")
}

fn has_engine() -> bool {
    [w!("redirector64.dll"), w!("redirector32.dll")]
        .into_iter()
        // SAFETY: the names are NUL-terminated; the call only looks a loaded module up.
        .any(|engine| !unsafe { GetModuleHandleW(engine) }.is_null())
}
