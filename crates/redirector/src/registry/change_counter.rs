//! Tells a process, for the price of one memory read, whether another has written to the journal.

use std::ffi::c_void;
use std::fs::File;
use std::io;
use std::os::windows::io::AsRawHandle;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU64, Ordering};

use windows_sys::Win32::Foundation::CloseHandle;
use windows_sys::Win32::System::Memory::{
    CreateFileMappingW, FILE_MAP_READ, FILE_MAP_WRITE, MEMORY_MAPPED_VIEW_ADDRESS, MapViewOfFile,
    PAGE_READWRITE, UnmapViewOfFile,
};

/// A number in a file all processes map, raised after every append.
///
/// # Why shared memory
/// Every registry read has to ask. Looking at the journal itself costs a file open per read;
/// this costs an atomic load.
///
/// # Why a file, not a named object
/// The file's own permissions apply, so an elevated application and the ordinary child it starts
/// share it. It is the journal's lock file, whose content nothing else uses.
pub(super) struct ChangeCounter {
    count: NonNull<AtomicU64>,
    /// The count up to which this process has replayed the journal.
    seen: AtomicU64,
}

// SAFETY: the mapping lives as long as the value, is only accessed atomically, and is not tied to
// a thread.
unsafe impl Send for ChangeCounter {}
// SAFETY: as above.
unsafe impl Sync for ChangeCounter {}

impl ChangeCounter {
    pub(super) fn map(file: &File) -> io::Result<Self> {
        const SIZE: usize = size_of::<AtomicU64>();
        // SAFETY: a mapping of a live file handle, which extends the file to `SIZE`. The view
        // keeps the mapping alive after its handle is closed.
        let view = unsafe {
            let mapping = CreateFileMappingW(
                file.as_raw_handle().cast(),
                std::ptr::null(),
                PAGE_READWRITE,
                0,
                SIZE as u32,
                std::ptr::null(),
            );
            if mapping.is_null() {
                return Err(io::Error::last_os_error());
            }
            let view = MapViewOfFile(mapping, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, SIZE);
            let error = io::Error::last_os_error();
            CloseHandle(mapping);
            NonNull::new(view.Value.cast::<AtomicU64>()).ok_or(error)?
        };
        // Why zero: nothing is replayed yet, so any earlier write must count as unseen.
        Ok(Self {
            count: view,
            seen: AtomicU64::new(0),
        })
    }

    fn count(&self) -> &AtomicU64 {
        // SAFETY: the view is live until drop, and page-aligned.
        unsafe { self.count.as_ref() }
    }

    /// Whether the journal holds records this process has not replayed.
    pub(super) fn has_news(&self) -> bool {
        self.current() != self.seen.load(Ordering::Relaxed)
    }

    /// The count to pass to [`replayed`](Self::replayed) once a replay that starts now is done.
    ///
    /// Why it is taken before the replay: a record appended meanwhile is then still news.
    pub(super) fn current(&self) -> u64 {
        self.count().load(Ordering::Acquire)
    }

    pub(super) fn replayed(&self, up_to: u64) {
        self.seen.store(up_to, Ordering::Relaxed);
    }

    /// Announces a record this process has appended, and already applied.
    pub(super) fn announce(&self) {
        let before = self.count().fetch_add(1, Ordering::AcqRel);
        // When another process announced one since the replay, that one is still to be read.
        if before == self.seen.load(Ordering::Relaxed) {
            self.seen.store(before.wrapping_add(1), Ordering::Relaxed);
        }
    }
}

impl Drop for ChangeCounter {
    fn drop(&mut self) {
        let view = MEMORY_MAPPED_VIEW_ADDRESS {
            Value: self.count.as_ptr().cast::<c_void>(),
        };
        // SAFETY: the view came from MapViewOfFile and is released once.
        unsafe { UnmapViewOfFile(view) };
    }
}
