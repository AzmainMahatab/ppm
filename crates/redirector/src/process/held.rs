//! Children that the application itself created suspended, checked again when it resumes them.
//!
//! # Why checking at creation is not enough
//! An application asks for a suspended child in order to change it before it runs. Firefox copies
//! the import table of its executable over the child's, to undo tampering, and so removes the
//! engine that was just added. The import table is therefore compared when the child is resumed,
//! and the engine is added again if it is gone.

use super::hooks::helper_create_process;
use crate::detour::{guard_detour, hook_export, load_trampoline};
use crate::locks::Mutex;
use injection::{ImportDirectory, import_directory, inject_suspended};
use std::cell::Cell;
use std::ffi::c_void;
use std::io;
use std::os::windows::io::{AsRawHandle, BorrowedHandle, OwnedHandle};
use std::sync::Arc;
use std::sync::atomic::{AtomicPtr, AtomicUsize, Ordering};
use windows_sys::Win32::Foundation::{HANDLE, NTSTATUS, STATUS_DLL_NOT_FOUND, WAIT_TIMEOUT};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Threading::{GetProcessIdOfThread, WaitForSingleObject};

type FnNtResumeThread = unsafe extern "system" fn(HANDLE, *mut u32) -> NTSTATUS;

static REAL_NT_RESUME_THREAD: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());

thread_local! {
    static IN_RESUME_HOOK: Cell<bool> = const { Cell::new(false) };
}

struct HeldChild {
    pid: u32,
    process: OwnedHandle,
    /// The import directory as the injection left it.
    injected: ImportDirectory,
}

static HELD: Mutex<Vec<Arc<HeldChild>>> = Mutex::new(Vec::new());

/// The length of `HELD`, read without its lock.
///
/// # Why
/// Applications suspend and resume their own threads (garbage collectors do), possibly one that
/// holds the lock. Resuming such a thread must not wait for it.
static HELD_COUNT: AtomicUsize = AtomicUsize::new(0);

/// Watches a suspended child the engine was just added to, until the application resumes it.
///
/// # Safety
/// `process` must be a live full-access handle to the suspended process `pid`.
pub(super) unsafe fn watch(process: HANDLE, pid: u32) -> io::Result<()> {
    // SAFETY: per the contract; the borrow ends with this function.
    let child = unsafe {
        HeldChild {
            pid,
            process: BorrowedHandle::borrow_raw(process).try_clone_to_owned()?,
            injected: import_directory(process)?,
        }
    };
    update(|held| {
        // Children the application discarded instead of resuming.
        held.retain(|other| other.is_alive());
        held.push(Arc::new(child));
    });
    Ok(())
}

fn update(change: impl FnOnce(&mut Vec<Arc<HeldChild>>)) {
    let mut held = HELD.lock();
    change(&mut held);
    HELD_COUNT.store(held.len(), Ordering::Release);
}

/// The held child `thread` belongs to.
fn owner_of(thread: HANDLE) -> Option<Arc<HeldChild>> {
    if HELD_COUNT.load(Ordering::Acquire) == 0 {
        return None;
    }
    // SAFETY: an invalid or under-privileged handle makes the call return 0, which no child has.
    let pid = unsafe { GetProcessIdOfThread(thread) };
    if pid == 0 || pid == std::process::id() {
        return None;
    }
    HELD.lock().iter().find(|child| child.pid == pid).cloned()
}

impl HeldChild {
    fn is_alive(&self) -> bool {
        // SAFETY: a live handle this value owns; a zero timeout only reads its state.
        unsafe { WaitForSingleObject(self.process.as_raw_handle(), 0) == WAIT_TIMEOUT }
    }

    /// Adds the engine again if the application removed it.
    fn keep_engine(&self) -> Result<(), String> {
        let process = self.process.as_raw_handle();
        // SAFETY: a live full-access handle, to a process whose memory `watch` could read.
        let found = unsafe { import_directory(process) }
            .map_err(|error| format!("cannot read its import table: {error}"))?;
        if found == self.injected {
            return Ok(());
        }
        let lib_dir = crate::paths::init_paths().ppm_dir.join("lib");
        // SAFETY: as above, and the process has not run since it was created suspended.
        unsafe { inject_suspended(process, self.pid, &lib_dir, helper_create_process()) }
            .map_err(|error| error.to_string())?;
        tracing::info!(
            "NtResumeThread [Child Injected]: child {} had lost the engine",
            self.pid
        );
        Ok(())
    }
}

unsafe extern "system" fn hook_nt_resume_thread(thread: HANDLE, previous_count: *mut u32) -> NTSTATUS {
    let real_fn: FnNtResumeThread = unsafe { std::mem::transmute(load_trampoline(&REAL_NT_RESUME_THREAD)) };
    guard_detour!(&IN_RESUME_HOOK, unsafe { real_fn(thread, previous_count) }, {
        let Some(child) = owner_of(thread) else {
            return unsafe { real_fn(thread, previous_count) };
        };
        if let Err(cause) = child.keep_engine() {
            // ADR-006: the child is not started without the engine; the application sees the
            // failure and still owns the suspended child.
            tracing::error!(
                "NtResumeThread [Injection Failed]: child {} lost the engine and {cause}; resume refused",
                child.pid
            );
            return STATUS_DLL_NOT_FOUND;
        }
        let mut suspended = 0;
        // SAFETY: the caller's thread handle and a live local.
        let status = unsafe { real_fn(thread, &mut suspended) };
        if status < 0 {
            return status;
        }
        if !previous_count.is_null() {
            // SAFETY: the caller's out-parameter.
            unsafe { *previous_count = suspended };
        }
        // A thread suspended more than once has still not run.
        if suspended <= 1 {
            update(|held| held.retain(|other| other.pid != child.pid));
        }
        status
    })
}

pub(super) fn init_hooks() {
    // SAFETY: ntdll is mapped in every process.
    let ntdll = unsafe { GetModuleHandleW(windows_sys::core::w!("ntdll.dll")) };
    hook_export(
        ntdll,
        "NtResumeThread",
        &REAL_NT_RESUME_THREAD,
        hook_nt_resume_thread as *mut c_void,
    );
}
