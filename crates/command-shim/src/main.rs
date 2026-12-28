//! Stands under a command's name in a profile. It starts the program the profile chose for the name
//! and behaves as that program would: same arguments, same input and output, same exit code.
//!
//! The engine is in this process, as in every one of the profile, and puts itself into the program.

use std::error::Error;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;

use command_shim::{Action, CommandTable, TABLE_FILE};
use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;
use windows_sys::Win32::System::Environment::GetCommandLineW;
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JobObjectExtendedLimitInformation, SetInformationJobObject,
};
use windows_sys::Win32::System::Threading::{
    CREATE_SUSPENDED, CreateProcessW, GetExitCodeProcess, GetStartupInfoW, INFINITE, PROCESS_INFORMATION,
    ResumeThread, STARTUPINFOW, TerminateProcess, WaitForSingleObject,
};

/// What shells report for a command they do not find, which is what a refused one is to its caller.
const COMMAND_NOT_FOUND: i32 = 127;

fn main() {
    let code = run().unwrap_or_else(|error| {
        // Why not through a logger: this is the command's own answer to whoever called it.
        eprintln!("{error}");
        COMMAND_NOT_FOUND
    });
    std::process::exit(code);
}

fn run() -> Result<i32, Box<dyn Error>> {
    let own = std::env::current_exe()?;
    let name = own
        .file_stem()
        .ok_or("this program has no name")?
        .to_string_lossy()
        .to_lowercase();
    let table = own.with_file_name(TABLE_FILE);
    let content = std::fs::read(&table)
        .map_err(|error| format!("{name}: cannot read '{}': {error}", table.display()))?;
    let CommandTable(mut actions) = serde_json::from_slice(&content)
        .map_err(|error| format!("{name}: '{}' is damaged: {error}", table.display()))?;
    match actions.remove(&name) {
        Some(Action::Start { program, env }) => {
            for (name, value) in env {
                // SAFETY: this program has no other thread.
                unsafe { std::env::set_var(name, value) };
            }
            start(&program)
                .map_err(|error| format!("{name}: cannot start '{}': {error}", program.display()).into())
        }
        Some(Action::Refuse(reason)) => Err(format!("{name}: {reason}").into()),
        None => Err(format!("{name}: no application of this profile offers this command any more").into()),
    }
}

fn start(program: &Path) -> io::Result<i32> {
    // SAFETY: Windows keeps the NUL-terminated command line for the life of the process.
    let own_line = unsafe {
        let line = GetCommandLineW();
        let length = (0..).take_while(|&at| *line.add(at) != 0).count();
        std::slice::from_raw_parts(line, length)
    };
    let mut line: Vec<u16> = [u16::from(b'"')]
        .into_iter()
        .chain(program.as_os_str().encode_wide())
        .chain([u16::from(b'"')])
        .chain(arguments(own_line).iter().copied())
        .chain([0])
        .collect();
    let path: Vec<u16> = program.as_os_str().encode_wide().chain([0]).collect();

    let job = job_that_ends_with_this_process()?;
    // SAFETY: a zeroed STARTUPINFOW and PROCESS_INFORMATION are valid. The program is given how this
    // one was started: its window, and its input and output, with those of the C runtime.
    let (mut startup, mut info): (STARTUPINFOW, PROCESS_INFORMATION) = unsafe { std::mem::zeroed() };
    startup.cb = size_of::<STARTUPINFOW>() as u32;
    // SAFETY: `startup` is writable, and what it is filled with lives as long as this process.
    unsafe { GetStartupInfoW(&mut startup) };
    // SAFETY: both strings are NUL-terminated and outlive the call; the line is writable.
    let is_created = unsafe {
        CreateProcessW(
            path.as_ptr(),
            line.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1,
            CREATE_SUSPENDED,
            std::ptr::null(),
            std::ptr::null(),
            &startup,
            &mut info,
        )
    };
    if is_created == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a successful call hands over both handles.
    let (process, thread) = unsafe {
        (
            OwnedHandle::from_raw_handle(info.hProcess),
            OwnedHandle::from_raw_handle(info.hThread),
        )
    };
    // SAFETY: the handles are open. Suspended until it is in the job, the program cannot outlive a
    // caller that ends this process early.
    let is_started = unsafe {
        SetConsoleCtrlHandler(Some(leave_to_the_program), 1) != 0
            && AssignProcessToJobObject(job.as_raw_handle(), process.as_raw_handle()) != 0
            && ResumeThread(thread.as_raw_handle()) != u32::MAX
    };
    if !is_started {
        let cause = io::Error::last_os_error();
        // SAFETY: the process was created here and never ran.
        unsafe { TerminateProcess(process.as_raw_handle(), 1) };
        return Err(cause);
    }

    let mut code = 0;
    // SAFETY: the handle is open and `code` is writable.
    let has_ended = unsafe {
        WaitForSingleObject(process.as_raw_handle(), INFINITE) == WAIT_OBJECT_0
            && GetExitCodeProcess(process.as_raw_handle(), &mut code) != 0
    };
    match has_ended {
        true => Ok(code.cast_signed()),
        false => Err(io::Error::last_os_error()),
    }
}

/// Everything after the program's name in a command line, with the space before it.
///
/// # Why not the parsed arguments
/// Programs split their command line by rules of their own, so quoting it anew could change what
/// the program sees.
///
/// # Ex
/// `"C:\a b\git.exe" log "x y"` -> ` log "x y"`
fn arguments(line: &[u16]) -> &[u16] {
    let mut is_quoted = false;
    let end = line.iter().position(|&unit| {
        if unit == u16::from(b'"') {
            is_quoted = !is_quoted;
        }
        !is_quoted && (unit == u16::from(b' ') || unit == u16::from(b'\t'))
    });
    &line[end.unwrap_or(line.len())..]
}

/// A job whose program ends when this process does.
///
/// # Why what the program starts is left out
/// Git, for one, leaves processes running in the background on purpose.
fn job_that_ends_with_this_process() -> io::Result<OwnedHandle> {
    // SAFETY: all arguments may be null; the result is checked and then owned.
    let job = unsafe {
        let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        if job.is_null() {
            return Err(io::Error::last_os_error());
        }
        OwnedHandle::from_raw_handle(job)
    };
    // SAFETY: zero is valid for every field.
    let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    limits.BasicLimitInformation.LimitFlags =
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK;
    // SAFETY: the pointer and size describe `limits`.
    let is_set = unsafe {
        SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            (&raw const limits).cast(),
            size_of_val(&limits) as u32,
        )
    };
    match is_set {
        0 => Err(io::Error::last_os_error()),
        _ => Ok(job),
    }
}

/// Ctrl+C reaches the program too, which decides what it means; this process waits for it.
unsafe extern "system" fn leave_to_the_program(_event: u32) -> i32 {
    1
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;

    #[test]
    fn arguments_are_passed_on_as_they_were_written() {
        for (line, expected) in [
            (r#""C:\a b\git.exe" log  "x y" \"z"#, r#" log  "x y" \"z"#),
            ("git\tlog", "\tlog"),
            (r"git", ""),
            (r#"C:\"a b"\git.exe -v"#, " -v"),
        ] {
            let line: Vec<u16> = line.encode_utf16().collect();
            assert_eq!(OsString::from_wide(arguments(&line)), expected);
        }
    }
}
