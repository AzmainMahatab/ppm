//! An application that runs once, as many do: a mutex tells that it runs, and a further start hands
//! over through a pipe and ends.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::windows::io::{FromRawHandle, OwnedHandle};
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, ERROR_PIPE_CONNECTED, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_INBOUND;
use windows_sys::Win32::System::Pipes::{ConnectNamedPipe, CreateNamedPipeW, PIPE_WAIT, WaitNamedPipeW};
use windows_sys::Win32::System::Threading::CreateMutexW;
use windows_sys::core::w;

const PIPE: &str = r"\\.\pipe\LOCAL\PpmProbeOnce-pipe";
/// Longer than a start of a second instance takes on a busy machine; without it a message that
/// reaches the wrong instance would leave this one waiting forever.
const LIMIT: Duration = Duration::from_secs(60);

pub(crate) fn run(message: &str) -> io::Result<()> {
    // SAFETY: the name is NUL-terminated; the other arguments are defaults. The handle stays open
    // until the process ends, as the mutex has to.
    let mutex = unsafe { CreateMutexW(std::ptr::null(), 0, w!("PpmProbeOnce")) };
    // SAFETY: reads the calling thread's last error, which CreateMutexW just set.
    let runs_already = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
    if mutex.is_null() {
        return Err(io::Error::last_os_error());
    }
    match runs_already {
        true => hand_over(message),
        false => wait_for_another_start(),
    }
}

fn wait_for_another_start() -> io::Result<()> {
    let path: Vec<u16> = PIPE.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: the path is NUL-terminated and outlives the call.
    let pipe: HANDLE = unsafe {
        CreateNamedPipeW(
            path.as_ptr(),
            PIPE_ACCESS_INBOUND,
            PIPE_WAIT,
            2,
            0,
            0,
            0,
            std::ptr::null(),
        )
    };
    if pipe == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the handle was just created and is owned by nothing else.
    let mut received = File::from(unsafe { OwnedHandle::from_raw_handle(pipe) });
    println!("[ONCE] first");
    std::thread::spawn(|| {
        std::thread::sleep(LIMIT);
        eprintln!("[FAIL] no other start handed over");
        std::process::exit(1);
    });
    // SAFETY: a pipe of this process, used without overlapped operations.
    if unsafe { ConnectNamedPipe(pipe, std::ptr::null_mut()) } == 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(ERROR_PIPE_CONNECTED.cast_signed()) {
            return Err(error);
        }
    }
    let mut message = String::new();
    received.read_to_string(&mut message)?;
    println!("[ONCE] told {message}");
    Ok(())
}

fn hand_over(message: &str) -> io::Result<()> {
    let path: Vec<u16> = PIPE.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: the path is NUL-terminated and outlives the call.
    if unsafe { WaitNamedPipeW(path.as_ptr(), LIMIT.as_millis() as u32) } == 0 {
        return Err(io::Error::last_os_error());
    }
    OpenOptions::new()
        .write(true)
        .open(PIPE)?
        .write_all(message.as_bytes())?;
    println!("[ONCE] handed over {message}");
    Ok(())
}
