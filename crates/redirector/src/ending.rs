//! What the engine may still do while its process ends.
//!
//! When an application ends, Windows stops all its threads but one, wherever they are, and then lets
//! every library clean up on the thread that is left. Libraries call hooked functions there: COM
//! closes its registry keys. A thread stopped inside a hook leaves the engine's lock held for good.

use std::ffi::c_void;
use std::sync::atomic::{AtomicPtr, AtomicU32, Ordering};

use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, TerminateProcess};

use crate::detour::{hook_export, load_trampoline};

// The bindings do not have this one.
#[cfg_attr(
    target_arch = "x86",
    link(
        name = "ntdll.dll",
        kind = "raw-dylib",
        modifiers = "+verbatim",
        import_name_type = "undecorated"
    )
)]
#[cfg_attr(
    not(target_arch = "x86"),
    link(name = "ntdll.dll", kind = "raw-dylib", modifiers = "+verbatim")
)]
unsafe extern "system" {
    /// Whether the libraries of this process are cleaning up because it ends.
    fn RtlDllShutdownInProgress() -> u8;
}

type FnRtlExitUserProcess = unsafe extern "system" fn(u32);

static REAL_RTL_EXIT_USER_PROCESS: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());

/// The code the application ends with, known once it has asked to end.
static EXIT_CODE: AtomicU32 = AtomicU32::new(0);

/// Whether this is the last thread of a process whose libraries are cleaning up.
pub(crate) fn is_ending() -> bool {
    // SAFETY: takes no arguments and only reads the loader's state.
    unsafe { RtlDllShutdownInProgress() != 0 }
}

/// Ends the process now if it is ending anyway. For a lock that is held: its owner no longer runs.
///
/// # Why not go on without the lock
/// Its owner may have been stopped halfway through a change. Windows ends the process as well when
/// one of its own critical sections is found held at this point.
pub(crate) fn end_instead_of_waiting() {
    if is_ending() {
        // SAFETY: the pseudo-handle names this process, which has no other thread.
        unsafe { TerminateProcess(GetCurrentProcess(), EXIT_CODE.load(Ordering::Acquire)) };
    }
}

unsafe extern "system" fn hook_rtl_exit_user_process(code: u32) {
    // SAFETY: the slot holds the function this hook stands before.
    let real_fn: FnRtlExitUserProcess =
        unsafe { std::mem::transmute(load_trampoline(&REAL_RTL_EXIT_USER_PROCESS)) };
    EXIT_CODE.store(code, Ordering::Release);
    // SAFETY: the caller's own argument.
    unsafe { real_fn(code) }
}

pub(crate) fn init_hooks() {
    // SAFETY: ntdll is mapped in every process.
    let ntdll = unsafe { GetModuleHandleW(windows_sys::core::w!("ntdll.dll")) };
    hook_export(
        ntdll,
        "RtlExitUserProcess",
        &REAL_RTL_EXIT_USER_PROCESS,
        hook_rtl_exit_user_process as *mut c_void,
    );
}
