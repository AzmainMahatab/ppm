//! The import directory in another process's executable image: what the loader follows when the
//! process starts, and what an injection changes.

use std::ffi::c_void;
use std::io;
use windows_sys::Wdk::System::Threading::{NtQueryInformationProcess, ProcessBasicInformation};
use windows_sys::Win32::Foundation::{
    ERROR_BAD_EXE_FORMAT, ERROR_PARTIAL_COPY, HANDLE, RtlNtStatusToDosError,
};
use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Memory::{PAGE_READWRITE, VirtualProtect};
use windows_sys::Win32::System::Threading::PROCESS_BASIC_INFORMATION;

use crate::Machine;

/// Where an image keeps its import table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImportDirectory {
    address: u32,
    size: u32,
}

/// `ImageBaseAddress` in the process environment block (winternl.h): it follows four flag bytes,
/// padded to a pointer, and one pointer.
const PEB_IMAGE_BASE: usize = 2 * size_of::<usize>();
/// `e_lfanew` in the DOS header (winnt.h): the offset of the NT headers.
const DOS_NT_HEADERS: usize = 0x3C;
/// The optional header follows the 4-byte signature and the 20-byte file header.
const NT_OPTIONAL_HEADER: usize = 24;
/// The import directory is the second 8-byte entry of the data directories, whose offset in the
/// optional header depends on its format.
const PE32_IMPORT_ENTRY: usize = 96 + 8;
const PE32_PLUS_IMPORT_ENTRY: usize = 112 + 8;
/// The .NET directory is the fifteenth entry; a program without .NET code has none.
const PE32_PLUS_CLR_ENTRY: usize = 112 + 14 * 8;
/// The machine is the first field of the file header, after the 4-byte signature.
const NT_MACHINE: usize = 4;
const PE32_MAGIC: u16 = 0x10B;
const PE32_PLUS_MAGIC: u16 = 0x20B;

/// Reads the import directory of the process's executable.
///
/// # Safety
/// `process` must be a live handle with `PROCESS_VM_READ` and `PROCESS_QUERY_INFORMATION`. The
/// caller must not be a 32-bit process asking about a 64-bit one, whose memory it cannot reach.
pub unsafe fn import_directory(process: HANDLE) -> io::Result<ImportDirectory> {
    // SAFETY: the handle per the contract; every address comes from the process itself, and
    // reading another process's memory fails instead of faulting when one is wrong.
    unsafe {
        let mut basic: PROCESS_BASIC_INFORMATION = std::mem::zeroed();
        let status = NtQueryInformationProcess(
            process,
            ProcessBasicInformation,
            (&raw mut basic).cast(),
            size_of::<PROCESS_BASIC_INFORMATION>() as u32,
            std::ptr::null_mut(),
        );
        if status < 0 {
            return Err(io::Error::from_raw_os_error(RtlNtStatusToDosError(status) as i32));
        }
        let image = usize::from_ne_bytes(read(process, basic.PebBaseAddress as usize + PEB_IMAGE_BASE)?);
        let nt_headers = image + u32::from_le_bytes(read(process, image + DOS_NT_HEADERS)?) as usize;
        let optional_header = nt_headers + NT_OPTIONAL_HEADER;
        let entry = match u16::from_le_bytes(read(process, optional_header)?) {
            PE32_MAGIC => PE32_IMPORT_ENTRY,
            PE32_PLUS_MAGIC => PE32_PLUS_IMPORT_ENTRY,
            _ => return Err(io::Error::from_raw_os_error(ERROR_BAD_EXE_FORMAT as i32)),
        };
        Ok(ImportDirectory {
            address: u32::from_le_bytes(read(process, optional_header + entry)?),
            size: u32::from_le_bytes(read(process, optional_header + entry + size_of::<u32>())?),
        })
    }
}

/// Names the machine this process runs as in the header of its own .NET executable.
///
/// # Why
/// Detours turns the 32-bit header of a .NET program built for any processor into a 64-bit one, and
/// writes the machine Detours itself was built for into it. On ARM64 such a program runs as an
/// emulated x64 process, but the ARM64 `ppm` starts it, and .NET refuses a program whose header names
/// another machine (`BadImageFormatException`).
///
/// # Safety
/// Must run in the injected process at attach, after `DetourRestoreAfterWith` and before the
/// program's own code.
pub unsafe fn correct_managed_machine() -> io::Result<()> {
    // SAFETY: the executable's headers are mapped for as long as the process lives, and no other
    // thread runs yet that could read them while they change.
    unsafe {
        let image = GetModuleHandleW(std::ptr::null()).cast::<u8>();
        if image.is_null() {
            return Err(io::Error::last_os_error());
        }
        let nt_headers = image.add(image.add(DOS_NT_HEADERS).cast::<u32>().read_unaligned() as usize);
        let optional_header = nt_headers.add(NT_OPTIONAL_HEADER);
        let converted = optional_header.cast::<u16>().read_unaligned() == PE32_PLUS_MAGIC
            && optional_header
                .add(PE32_PLUS_CLR_ENTRY)
                .cast::<u32>()
                .read_unaligned()
                != 0;
        let machine = nt_headers.add(NT_MACHINE).cast::<u16>();
        let own = Machine::current().image_machine();
        if !converted || machine.read_unaligned() == own {
            return Ok(());
        }
        let mut protection = 0;
        let length = size_of::<u16>();
        if VirtualProtect(machine.cast(), length, PAGE_READWRITE, &mut protection) == 0 {
            return Err(io::Error::last_os_error());
        }
        machine.write_unaligned(own);
        if VirtualProtect(machine.cast(), length, protection, &mut protection) == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

/// # Safety
/// `process` must be a live handle with `PROCESS_VM_READ`.
unsafe fn read<const LENGTH: usize>(process: HANDLE, address: usize) -> io::Result<[u8; LENGTH]> {
    let mut bytes = [0u8; LENGTH];
    let mut copied = 0;
    // SAFETY: the buffer has the length passed; the address is only read by the kernel.
    let done = unsafe {
        ReadProcessMemory(
            process,
            address as *const c_void,
            bytes.as_mut_ptr().cast(),
            LENGTH,
            &mut copied,
        )
    };
    if done == 0 {
        return Err(io::Error::last_os_error());
    }
    if copied != LENGTH {
        return Err(io::Error::from_raw_os_error(ERROR_PARTIAL_COPY as i32));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    #[test]
    fn the_import_directory_leads_to_the_names_of_imported_libraries() {
        // SAFETY: the pseudo-handle has every right to this process.
        let imports = unsafe { import_directory(GetCurrentProcess()) }.expect("read own image");

        // An import descriptor is 20 bytes with the library name's address at 12 (winnt.h).
        // SAFETY: this process's own image, mapped for its whole life.
        let name = unsafe {
            let image =
                windows_sys::Win32::System::LibraryLoader::GetModuleHandleW(std::ptr::null()) as usize;
            let descriptor = image + imports.address as usize;
            let name = image + ((descriptor + 12) as *const u32).read_unaligned() as usize;
            std::ffi::CStr::from_ptr(name as *const std::ffi::c_char)
        };
        assert!(
            name.to_string_lossy().to_lowercase().ends_with(".dll"),
            "{name:?}"
        );
    }
}
