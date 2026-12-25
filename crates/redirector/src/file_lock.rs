//! A lock between processes, for state files that one of them replaces.

use std::fs::{File, OpenOptions, TryLockError};
use std::io;
use std::path::{Path, PathBuf};

/// Coordinates the processes that use one state file.
///
/// # Why a file of its own
/// Such a state file is replaced by renaming a complete new one over it. A process that had opened
/// the old one and waited for a lock held on it would then use a file nobody else reads.
///
/// Windows releases the lock of a process that ends, so none is left behind.
///
/// # Threads
/// Windows runs one operation at a time on a file handle, so a thread waiting for this lock would
/// block another that releases it. Each instance is therefore used by one thread at a time, which
/// its owner's mutex ensures.
pub(crate) struct FileLock {
    path: PathBuf,
    file: Option<File>,
}

impl FileLock {
    /// The lock at `path`, a file beside the state it protects.
    ///
    /// A lock file that cannot be opened (a read-only drive) leaves the state readable, and every
    /// lock that would allow a change is refused.
    pub(crate) fn open(path: &Path) -> Self {
        let opened = match path.parent().map(std::fs::create_dir_all) {
            Some(Err(e)) => Err(e),
            _ => OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(path),
        };
        if let Err(e) = &opened {
            tracing::warn!("Lock file '{}' could not be opened: {e}", path.display());
        }
        Self {
            path: path.to_path_buf(),
            file: opened.ok(),
        }
    }

    /// The open lock file, for a user that keeps something in its otherwise unused content.
    pub(crate) fn file(&self) -> Option<&File> {
        self.file.as_ref()
    }

    /// Waits until no process is replacing the state, and keeps it that way.
    pub(crate) fn shared(&self) -> Option<Held> {
        let file = self.handle().ok()?;
        match file.lock_shared() {
            Ok(()) => Some(Held(file)),
            Err(e) => {
                tracing::error!("Lock '{}' could not be taken: {e}", self.path.display());
                None
            }
        }
    }

    /// Waits until this process alone uses the state.
    pub(crate) fn exclusive(&self) -> io::Result<Held> {
        let file = self.handle()?;
        file.lock()?;
        Ok(Held(file))
    }

    /// The state for this process alone, or none while another uses it.
    pub(crate) fn try_exclusive(&self) -> Option<Held> {
        let file = self.handle().ok()?;
        match file.try_lock() {
            Ok(()) => Some(Held(file)),
            Err(TryLockError::WouldBlock) => None,
            Err(TryLockError::Error(e)) => {
                tracing::error!("Lock '{}' could not be taken: {e}", self.path.display());
                None
            }
        }
    }

    /// Why a duplicate: the guard then borrows nothing from the owner, whose own state changes
    /// while the guard is held. Both handles name one lock.
    fn handle(&self) -> io::Result<File> {
        match &self.file {
            Some(file) => file.try_clone(),
            None => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("lock file '{}' is not open", self.path.display()),
            )),
        }
    }
}

/// A lock held until dropped.
pub(crate) struct Held(File);

impl Drop for Held {
    fn drop(&mut self) {
        if let Err(e) = self.0.unlock() {
            tracing::error!("A state file lock could not be released: {e}");
        }
    }
}
