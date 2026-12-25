//! A child whose import table the application restores before resuming it, as Firefox does with
//! every child to undo tampering. That removes the engine, which must return.

use std::ffi::c_void;
use std::ptr;

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::Diagnostics::Debug::{ReadProcessMemory, WriteProcessMemory};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Memory::{PAGE_READWRITE, VirtualProtectEx};
use windows_sys::Win32::System::Threading::{
    CREATE_SUSPENDED, CreateProcessW, PROCESS_INFORMATION, ResumeThread, STARTUPINFOW, TerminateProcess,
};

use super::assert_child_was_virtualized;
use crate::support::to_wide;

/// The address and size of an import table, as the image headers hold them.
type ImportEntry = [u8; 8];

pub(super) fn run(command: &str) -> Result<(), String> {
    let mut command = to_wide(command);
    // SAFETY: the command line is NUL-terminated; the structures are live locals.
    unsafe {
        let mut startup: STARTUPINFOW = std::mem::zeroed();
        startup.cb = size_of::<STARTUPINFOW>() as u32;
        let mut child: PROCESS_INFORMATION = std::mem::zeroed();
        let created = CreateProcessW(
            ptr::null(),
            command.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            0,
            CREATE_SUSPENDED,
            ptr::null(),
            ptr::null(),
            &startup,
            &mut child,
        );
        if created == 0 {
            return Err(format!(
                "CreateProcessW, suspended: {}",
                std::io::Error::last_os_error()
            ));
        }
        if let Err(error) = restore_imports(child.hProcess) {
            TerminateProcess(child.hProcess, 1);
            return Err(error);
        }
        if ResumeThread(child.hThread) == u32::MAX {
            let error = std::io::Error::last_os_error();
            TerminateProcess(child.hProcess, 1);
            return Err(format!(
                "resuming the child with a restored import table: {error}"
            ));
        }
        assert_child_was_virtualized("CreateProcessW with a restored import table", &child)
    }
}

/// Copies this process's import entry over the child's.
///
/// Why this process's own is the original: the engine restores it on attach, and Windows maps an
/// executable at the same address in every process.
///
/// # Safety
/// `child` must be a full-access handle to a suspended process of this same executable.
unsafe fn restore_imports(child: HANDLE) -> Result<(), String> {
    let failed = |action: &str| format!("{action}: {}", std::io::Error::last_os_error());
    // SAFETY: the entry lies in this process's image; the child's memory is reached only through
    // calls that fail when an address is wrong.
    unsafe {
        let entry = own_import_entry();
        let mut injected: ImportEntry = [0; 8];
        if ReadProcessMemory(
            child,
            entry.cast(),
            injected.as_mut_ptr().cast(),
            injected.len(),
            ptr::null_mut(),
        ) == 0
        {
            return Err(failed("reading the child's import entry"));
        }
        if injected == *entry {
            return Err("the suspended child's import table was not changed by the engine".to_string());
        }
        let mut protection = 0;
        if VirtualProtectEx(
            child,
            entry.cast(),
            injected.len(),
            PAGE_READWRITE,
            &mut protection,
        ) == 0
        {
            return Err(failed("unprotecting the child's import entry"));
        }
        if WriteProcessMemory(child, entry.cast(), entry.cast(), injected.len(), ptr::null_mut()) == 0 {
            return Err(failed("writing the child's import entry"));
        }
        if VirtualProtectEx(child, entry.cast(), injected.len(), protection, &mut protection) == 0 {
            return Err(failed("protecting the child's import entry"));
        }
    }
    Ok(())
}

/// The import entry in this process's image headers: the second data directory (winnt.h).
fn own_import_entry() -> *const ImportEntry {
    const NT_HEADERS_OFFSET: usize = 0x3C;
    const OPTIONAL_HEADER: usize = 24;
    const DATA_DIRECTORIES: usize = if cfg!(target_pointer_width = "64") {
        112
    } else {
        96
    };
    // SAFETY: the headers of the running executable stay mapped.
    unsafe {
        let image = GetModuleHandleW(ptr::null()).cast::<u8>().cast_const();
        let nt_headers = image.add(NT_HEADERS_OFFSET).cast::<u32>().read_unaligned() as usize;
        image
            .add(nt_headers + OPTIONAL_HEADER + DATA_DIRECTORIES + size_of::<ImportEntry>())
            .cast::<c_void>()
            .cast()
    }
}
