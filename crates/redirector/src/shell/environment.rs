//! Environments that Windows builds for a user, instead of passing on the caller's.
//!
//! # Why the application's own variables are not enough
//! `CreateEnvironmentBlock` and `ExpandEnvironmentStringsForUser` read the variables from the
//! user's profile, so their `%LOCALAPPDATA%` is the host's whatever this process was started with.
//! Windows' account library finds its cache that way, and programs start children with such a block.

use crate::detour::{guard_detour, hook_export, load_trampoline, try_load_trampoline};
use crate::winstr::{ansi_to_string, to_ansi, to_wide, wide_to_string};
use crate::{BOOL, FALSE, TRUE};
use portable_profile::{
    BADGE_VARIABLE, HOST_FOLDER_VARIABLES, PROFILE_DIR_VARIABLE, PROFILE_VARIABLE, PortableProfile,
    ROOT_VARIABLE,
};
use std::cell::Cell;
use std::ffi::c_void;
use std::sync::atomic::AtomicPtr;
use windows_sys::Win32::Foundation::{
    ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_PARAMETER, ERROR_PROC_NOT_FOUND, GetLastError, HANDLE, HMODULE,
    NTSTATUS, RtlNtStatusToDosError, STATUS_BUFFER_TOO_SMALL, SetLastError, UNICODE_STRING,
};
use windows_sys::Win32::System::Environment::DestroyEnvironmentBlock;

/// Variables of this process that the engine of a child reads, the two that name the machine's
/// data folder, which a catalog entry may set, and the one with the commands of the profile.
const CARRIED_VARIABLES: [&str; 8] = [
    "Path",
    BADGE_VARIABLE,
    ROOT_VARIABLE,
    PROFILE_VARIABLE,
    PROFILE_DIR_VARIABLE,
    "PPM_APP_NAME",
    "ProgramData",
    "ALLUSERSPROFILE",
];

type FnCreateEnvironmentBlock = unsafe extern "system" fn(*mut *mut c_void, HANDLE, BOOL) -> BOOL;
type FnExpandEnvironmentStringsForUserW =
    unsafe extern "system" fn(HANDLE, *const u16, *mut u16, u32) -> BOOL;
type FnExpandEnvironmentStringsForUserA = unsafe extern "system" fn(HANDLE, *const u8, *mut u8, u32) -> BOOL;

static REAL_CREATE_ENVIRONMENT_BLOCK: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static REAL_EXPAND_ENVIRONMENT_STRINGS_FOR_USER_W: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static REAL_EXPAND_ENVIRONMENT_STRINGS_FOR_USER_A: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());

thread_local! {
    static IN_ENVIRONMENT_HOOK: Cell<bool> = const { Cell::new(false) };
}

// Why declared here: the bindings lack both functions, which Windows' own environment functions
// are built on.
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
    /// Sets `name`, or removes it when `value` is null. The block may move.
    fn RtlSetEnvironmentVariable(
        block: *mut *mut c_void,
        name: *const UNICODE_STRING,
        value: *const UNICODE_STRING,
    ) -> NTSTATUS;

    /// Lengths count characters, including the terminator when the source includes it.
    fn RtlExpandEnvironmentStrings(
        block: *const c_void,
        source: *const u16,
        source_length: usize,
        destination: *mut u16,
        destination_length: usize,
        needed: *mut usize,
    ) -> NTSTATUS;
}

/// A user's environment with the portable profile in it, released when dropped.
struct UserEnvironment(*mut c_void);

impl UserEnvironment {
    /// `Err` holds the Win32 error to report.
    fn create(real_fn: FnCreateEnvironmentBlock, token: HANDLE, inherit: BOOL) -> Result<Self, u32> {
        let mut block = std::ptr::null_mut();
        // SAFETY: the original function, given a valid out-pointer and the caller's token.
        unsafe {
            if real_fn(&mut block, token, inherit) == FALSE {
                return Err(GetLastError());
            }
        }
        let mut environment = Self(block);
        let paths = crate::paths::init_paths();
        for (name, value) in PortableProfile::new(&paths.user_profile).variables() {
            environment.set(name, Some(&value))?;
        }
        for name in CARRIED_VARIABLES {
            if let Ok(value) = std::env::var(name) {
                environment.set(name, Some(&value))?;
            }
        }
        for name in HOST_FOLDER_VARIABLES {
            environment.set(name, None)?;
        }
        Ok(environment)
    }

    fn set(&mut self, name: &str, value: Option<&str>) -> Result<(), u32> {
        let name = CountedText::new(name)?;
        let value = value.map(CountedText::new).transpose()?;
        let value = value
            .as_ref()
            .map_or(std::ptr::null(), |text| &raw const text.string);
        // SAFETY: the block came from CreateEnvironmentBlock, which allocates it as this function
        // expects; both strings outlive the call.
        let status = unsafe { RtlSetEnvironmentVariable(&mut self.0, &name.string, value) };
        // Why the exception: removing a variable the host does not have changes nothing.
        if status < 0 && !value.is_null() {
            // SAFETY: a pure lookup.
            return Err(unsafe { RtlNtStatusToDosError(status) });
        }
        Ok(())
    }

    /// Hands the block to a caller, who releases it with `DestroyEnvironmentBlock`.
    fn into_block(self) -> *mut c_void {
        let block = self.0;
        std::mem::forget(self);
        block
    }
}

impl Drop for UserEnvironment {
    fn drop(&mut self) {
        // SAFETY: the block is owned here and released once.
        unsafe { DestroyEnvironmentBlock(self.0) };
    }
}

/// A `UNICODE_STRING` together with the text it points to.
struct CountedText {
    string: UNICODE_STRING,
    _text: Vec<u16>,
}

impl CountedText {
    fn new(text: &str) -> Result<Self, u32> {
        let mut text = to_wide(text);
        let bytes = u16::try_from(size_of_val(text.as_slice())).map_err(|_| ERROR_INVALID_PARAMETER)?;
        Ok(Self {
            string: UNICODE_STRING {
                Length: bytes - size_of::<u16>() as u16,
                MaximumLength: bytes,
                Buffer: text.as_mut_ptr(),
            },
            _text: text,
        })
    }
}

unsafe extern "system" fn hook_create_environment_block(
    block_out: *mut *mut c_void,
    token: HANDLE,
    inherit: BOOL,
) -> BOOL {
    let real_fn: FnCreateEnvironmentBlock =
        unsafe { std::mem::transmute(load_trampoline(&REAL_CREATE_ENVIRONMENT_BLOCK)) };
    guard_detour!(
        &IN_ENVIRONMENT_HOOK,
        unsafe { real_fn(block_out, token, inherit) },
        {
            // Why: without a token the block holds the machine's variables, not a user's.
            if token.is_null() || block_out.is_null() {
                return unsafe { real_fn(block_out, token, inherit) };
            }
            match UserEnvironment::create(real_fn, token, inherit) {
                Ok(environment) => {
                    // SAFETY: non-null, and the caller's out-parameter.
                    unsafe { *block_out = environment.into_block() };
                    TRUE
                }
                Err(error) => fail(error),
            }
        }
    )
}

unsafe extern "system" fn hook_expand_environment_strings_for_user_w(
    token: HANDLE,
    source: *const u16,
    destination: *mut u16,
    size: u32,
) -> BOOL {
    let real_fn: FnExpandEnvironmentStringsForUserW =
        unsafe { std::mem::transmute(load_trampoline(&REAL_EXPAND_ENVIRONMENT_STRINGS_FOR_USER_W)) };
    guard_detour!(
        &IN_ENVIRONMENT_HOOK,
        unsafe { real_fn(token, source, destination, size) },
        {
            if token.is_null() || source.is_null() || destination.is_null() {
                return unsafe { real_fn(token, source, destination, size) };
            }
            match expand_for_user(token, &wide_to_string(source)) {
                // SAFETY: the caller's buffer of `size` characters.
                Ok(expanded) => unsafe { copy_out(&expanded, destination, size) },
                Err(error) => fail(error),
            }
        }
    )
}

/// # Why hooked although it calls the wide form
/// In an x64 process on ARM64 that call stays inside Windows' own ARM64 code and never reaches the
/// hook of the wide form.
unsafe extern "system" fn hook_expand_environment_strings_for_user_a(
    token: HANDLE,
    source: *const u8,
    destination: *mut u8,
    size: u32,
) -> BOOL {
    let real_fn: FnExpandEnvironmentStringsForUserA =
        unsafe { std::mem::transmute(load_trampoline(&REAL_EXPAND_ENVIRONMENT_STRINGS_FOR_USER_A)) };
    guard_detour!(
        &IN_ENVIRONMENT_HOOK,
        unsafe { real_fn(token, source, destination, size) },
        {
            if token.is_null() || source.is_null() || destination.is_null() {
                return unsafe { real_fn(token, source, destination, size) };
            }
            match expand_for_user(token, &ansi_to_string(source)) {
                Ok(expanded) => {
                    let expanded = to_ansi(&wide_to_string(expanded.as_ptr()));
                    // SAFETY: the caller's buffer of `size` characters.
                    unsafe { copy_out(&expanded, destination, size) }
                }
                Err(error) => fail(error),
            }
        }
    )
}

/// `source` with the variables of the token's user filled in, terminator included. `Err` holds the
/// Win32 error to report.
fn expand_for_user(token: HANDLE, source: &str) -> Result<Vec<u16>, u32> {
    // Why no fallback to Windows' own answer: it would name the host's folders.
    let create = try_load_trampoline(&REAL_CREATE_ENVIRONMENT_BLOCK).ok_or(ERROR_PROC_NOT_FOUND)?;
    // SAFETY: the slot holds CreateEnvironmentBlock's original.
    let create: FnCreateEnvironmentBlock = unsafe { std::mem::transmute(create) };
    let environment = UserEnvironment::create(create, token, FALSE)?;
    let source = to_wide(source);
    let mut expanded = Vec::new();
    loop {
        let mut needed = 0;
        // SAFETY: the block is live, and both buffers have the lengths passed.
        let status = unsafe {
            RtlExpandEnvironmentStrings(
                environment.0,
                source.as_ptr(),
                source.len(),
                expanded.as_mut_ptr(),
                expanded.len(),
                &mut needed,
            )
        };
        match status {
            0.. => {
                expanded.truncate(needed);
                return Ok(expanded);
            }
            // Why this ends: the block and the text do not change, so the size asked for is enough.
            STATUS_BUFFER_TOO_SMALL if needed > expanded.len() => expanded.resize(needed, 0),
            // SAFETY: a pure lookup.
            _ => return Err(unsafe { RtlNtStatusToDosError(status) }),
        }
    }
}

/// # Safety
/// `destination` must be valid for `size` characters.
unsafe fn copy_out<T: Copy>(text: &[T], destination: *mut T, size: u32) -> BOOL {
    if text.len() > size as usize {
        return fail(ERROR_INSUFFICIENT_BUFFER);
    }
    // SAFETY: the length was checked against the caller's size.
    unsafe { std::ptr::copy_nonoverlapping(text.as_ptr(), destination, text.len()) };
    TRUE
}

fn fail(error: u32) -> BOOL {
    // SAFETY: sets this thread's error value.
    unsafe { SetLastError(error) };
    FALSE
}

pub(super) fn init_hooks(userenv: HMODULE) {
    hook_export(
        userenv,
        "CreateEnvironmentBlock",
        &REAL_CREATE_ENVIRONMENT_BLOCK,
        hook_create_environment_block as *mut c_void,
    );
    hook_export(
        userenv,
        "ExpandEnvironmentStringsForUserW",
        &REAL_EXPAND_ENVIRONMENT_STRINGS_FOR_USER_W,
        hook_expand_environment_strings_for_user_w as *mut c_void,
    );
    hook_export(
        userenv,
        "ExpandEnvironmentStringsForUserA",
        &REAL_EXPAND_ENVIRONMENT_STRINGS_FOR_USER_A,
        hook_expand_environment_strings_for_user_a as *mut c_void,
    );
}
