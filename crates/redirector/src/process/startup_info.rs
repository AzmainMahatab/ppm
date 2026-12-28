//! The start information of a child, without what is true only in the process that passes it on.

use windows_sys::Win32::System::Threading::{EXTENDED_STARTUPINFO_PRESENT, STARTUPINFOEXW, STARTUPINFOW};

/// Undocumented: the title is memory of this process's heap, and Windows releases it when the
/// process is given another AppUserModelID.
///
/// # Why it reaches children
/// Windows sets it for a process that chooses its AppUserModelID, which the engine does in every
/// one. An application that starts another with its own start information (`GetStartupInfo`) hands
/// it on. The engine of the child then chooses an AppUserModelID too, and Windows ends the child
/// for releasing a title that was never on its heap (0xC0000374).
const TITLE_IS_ON_THE_HEAP: u32 = 0x4000;

/// What a child is started with in place of the caller's start information.
pub(super) enum ChildStartupInfo<T> {
    AsGiven(*mut T),
    Changed(Box<STARTUPINFOEXW>),
}

impl<T> ChildStartupInfo<T> {
    /// # Safety
    /// `given` must be null or the start information, ANSI or wide, of a call with these `flags`.
    pub(super) unsafe fn of(given: *mut T, flags: u32) -> Self {
        // Both forms have the same layout and differ only in what their strings point to.
        let info: *const STARTUPINFOW = given.cast();
        // SAFETY: per the contract.
        if info.is_null() || unsafe { (*info).dwFlags } & TITLE_IS_ON_THE_HEAP == 0 {
            return Self::AsGiven(given);
        }
        // SAFETY: zero is valid for every field.
        let mut changed: Box<STARTUPINFOEXW> = Box::new(unsafe { std::mem::zeroed() });
        // SAFETY: the flags tell which of the two structures the caller passed.
        match flags & EXTENDED_STARTUPINFO_PRESENT {
            0 => changed.StartupInfo = unsafe { info.read() },
            _ => *changed = unsafe { info.cast::<STARTUPINFOEXW>().read() },
        }
        changed.StartupInfo.dwFlags &= !TITLE_IS_ON_THE_HEAP;
        Self::Changed(changed)
    }

    /// Valid as long as this value and what the caller passed.
    pub(super) fn pointer(&self) -> *mut T {
        match self {
            Self::AsGiven(given) => *given,
            Self::Changed(changed) => (&raw const **changed).cast_mut().cast(),
        }
    }
}
