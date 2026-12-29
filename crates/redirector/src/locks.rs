//! The locks of the engine. Every one that a hook can reach comes from here, never from `std` or
//! another library: those wait forever for a thread that Windows stopped (see [`crate::ending`]).

use std::ops::Deref;
use std::sync::{LockResult, MutexGuard, OnceLock, PoisonError, RwLockReadGuard, RwLockWriteGuard};
use std::sync::{TryLockError, TryLockResult};

use crate::ending::end_instead_of_waiting;

/// Why a poisoned lock is used: a panic in a hook ends the process, so there is nobody to protect.
fn acquire<G>(attempt: TryLockResult<G>, wait: impl FnOnce() -> LockResult<G>) -> G {
    match attempt {
        Ok(guard) => guard,
        Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
        Err(TryLockError::WouldBlock) => {
            end_instead_of_waiting();
            wait().unwrap_or_else(PoisonError::into_inner)
        }
    }
}

pub(crate) struct Mutex<T>(std::sync::Mutex<T>);

impl<T> Mutex<T> {
    pub(crate) const fn new(value: T) -> Self {
        Self(std::sync::Mutex::new(value))
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, T> {
        acquire(self.0.try_lock(), || self.0.lock())
    }
}

pub(crate) struct RwLock<T>(std::sync::RwLock<T>);

impl<T> RwLock<T> {
    pub(crate) const fn new(value: T) -> Self {
        Self(std::sync::RwLock::new(value))
    }

    pub(crate) fn read(&self) -> RwLockReadGuard<'_, T> {
        acquire(self.0.try_read(), || self.0.read())
    }

    pub(crate) fn write(&self) -> RwLockWriteGuard<'_, T> {
        acquire(self.0.try_write(), || self.0.write())
    }
}

/// A value made on first use.
pub(crate) struct LazyLock<T> {
    value: OnceLock<T>,
    /// Held by the thread that makes the value, so that `value` itself never makes anyone wait.
    making: Mutex<()>,
    make: fn() -> T,
}

impl<T> LazyLock<T> {
    pub(crate) const fn new(make: fn() -> T) -> Self {
        Self {
            value: OnceLock::new(),
            making: Mutex::new(()),
            make,
        }
    }
}

impl<T> Deref for LazyLock<T> {
    type Target = T;

    fn deref(&self) -> &T {
        self.value.get().unwrap_or_else(|| {
            let _making = self.making.lock();
            self.value.get_or_init(self.make)
        })
    }
}
