//! A process that ends while its other threads use the registry, and whose own code uses the registry
//! once more after Windows has stopped them, as libraries such as COM do.

use std::ffi::c_void;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};

use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, REG_SZ, RegCloseKey, RegCreateKeyExW, RegEnumKeyExW,
    RegOpenKeyExW, RegSetValueExW,
};
use windows_sys::Win32::System::SystemServices::DLL_PROCESS_DETACH;
use windows_sys::core::w;

use super::EXIT_CODE;

/// Why so many: a thread is stopped inside the engine only in some of them.
const PROCESSES: usize = 48;
const AT_ONCE: usize = 4;
const THREADS: usize = 4;

static IS_BUSY: AtomicBool = AtomicBool::new(false);

/// Starts this program [`PROCESSES`] times, and returns [`EXIT_CODE`] if each ended with it.
pub(super) fn end_many(program: &Path) -> i32 {
    let failures = AtomicUsize::new(0);
    let run = || {
        for _ in 0..PROCESSES / AT_ONCE {
            let status = Command::new(program).arg(super::BE_BUSY).status();
            let code = status.expect("start the busy process").code();
            if code != Some(EXIT_CODE) {
                eprintln!("a busy process ended with {code:?}");
                failures.fetch_add(1, Ordering::Relaxed);
            }
        }
    };
    std::thread::scope(|scope| {
        for _ in 0..AT_ONCE {
            scope.spawn(run);
        }
    });
    match failures.into_inner() {
        0 => EXIT_CODE,
        _ => 1,
    }
}

pub(super) fn end() -> ! {
    IS_BUSY.store(true, Ordering::Release);
    let started = Arc::new(Barrier::new(THREADS + 1));
    for _ in 0..THREADS {
        let started = Arc::clone(&started);
        std::thread::spawn(move || {
            use_registry();
            started.wait();
            loop {
                use_registry();
            }
        });
    }
    started.wait();
    std::process::exit(EXIT_CODE)
}

fn use_registry() {
    let mut key: HKEY = std::ptr::null_mut();
    let mut name = [0u16; 256];
    let mut length = name.len() as u32;
    // SAFETY: names are NUL-terminated, and every pointer is to a live local.
    unsafe {
        if RegOpenKeyExW(HKEY_CURRENT_USER, w!("Software"), 0, KEY_READ, &mut key) != ERROR_SUCCESS {
            return;
        }
        let (none, no_class) = (std::ptr::null(), std::ptr::null_mut());
        let (no_length, no_time) = (std::ptr::null_mut(), std::ptr::null_mut());
        RegEnumKeyExW(
            key,
            0,
            name.as_mut_ptr(),
            &mut length,
            none,
            no_class,
            no_length,
            no_time,
        );
        RegCloseKey(key);
    }
}

fn save_a_value() {
    let mut key: HKEY = std::ptr::null_mut();
    let path = w!(r"Software\PPMTestProbe-Busy");
    let (none, no_state) = (std::ptr::null(), std::ptr::null_mut());
    let value = [u16::from(b'1'), 0];
    // SAFETY: as in `use_registry`; the size is that of `value`.
    unsafe {
        let access = KEY_READ | KEY_WRITE;
        if RegCreateKeyExW(
            HKEY_CURRENT_USER,
            path,
            0,
            none,
            0,
            access,
            none.cast(),
            &mut key,
            no_state,
        ) != ERROR_SUCCESS
        {
            return;
        }
        RegSetValueExW(
            key,
            w!("Ended"),
            0,
            REG_SZ,
            value.as_ptr().cast(),
            size_of_val(&value) as u32,
        );
        RegCloseKey(key);
    }
}

/// Windows calls the functions listed in this section of a program like a library's entry point, so
/// this one runs when the other threads have been stopped.
#[used]
#[unsafe(link_section = ".CRT$XLC")]
static AT_THE_END: unsafe extern "system" fn(*mut c_void, u32, *mut c_void) = at_the_end;

unsafe extern "system" fn at_the_end(_module: *mut c_void, reason: u32, _reserved: *mut c_void) {
    if reason == DLL_PROCESS_DETACH && IS_BUSY.load(Ordering::Acquire) {
        use_registry();
        save_a_value();
    }
}
