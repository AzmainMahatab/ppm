//! Lets an application that runs once run once in each profile.
//!
//! Such an application creates a mutex with a fixed name. A second start that finds it hands over
//! to the first one, often through a pipe named after the mutex, and ends. Under those names the
//! application of one profile would find the one of another profile, or the copy installed on the
//! PC, so both get the profile into their names.
//!
//! - **Mutexes**: only names given by the application's own files. System libraries create named
//!   mutexes in the same process, which they share with the rest of Windows.
//! - **Pipes**: only those whose name contains the name of such a mutex. By any other pipe the
//!   application may reach a service of the PC, such as Docker or the SSH agent.
//!
//! See ADR-016.

use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::sync::atomic::{AtomicPtr, Ordering};

use parking_lot::RwLock;
use portable_profile::Namespace;
use windows_sys::Win32::Foundation::{HANDLE, HMODULE};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::System::Diagnostics::Debug::RtlCaptureStackBackTrace;
use windows_sys::Win32::System::LibraryLoader::{
    GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, GetModuleFileNameW,
    GetModuleHandleExW, GetModuleHandleW,
};
use windows_sys::core::{BOOL, PCWSTR};

use crate::detour::{hook_export, load_trampoline};
use crate::paths::init_paths;
use crate::winstr::{to_wide, wide_to_string};

type FnCreateMutexW = unsafe extern "system" fn(*const SECURITY_ATTRIBUTES, BOOL, PCWSTR) -> HANDLE;
type FnCreateMutexExW = unsafe extern "system" fn(*const SECURITY_ATTRIBUTES, PCWSTR, u32, u32) -> HANDLE;
type FnOpenMutexW = unsafe extern "system" fn(u32, BOOL, PCWSTR) -> HANDLE;

type FnCreateNamedPipeW =
    unsafe extern "system" fn(PCWSTR, u32, u32, u32, u32, u32, u32, *const SECURITY_ATTRIBUTES) -> HANDLE;
type FnWaitNamedPipeW = unsafe extern "system" fn(PCWSTR, u32) -> BOOL;
type FnCreateFileW =
    unsafe extern "system" fn(PCWSTR, u32, u32, *const SECURITY_ATTRIBUTES, u32, u32, HANDLE) -> HANDLE;

static REAL_CREATE_MUTEX_W: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static REAL_CREATE_MUTEX_EX_W: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static REAL_OPEN_MUTEX_W: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());

static REAL_CREATE_NAMED_PIPE_W: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static REAL_WAIT_NAMED_PIPE_W: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static REAL_CREATE_FILE_W: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());

/// The mutexes of the application this process has named, without the part that says who sees them.
///
/// Read when a pipe is opened, on any thread; the lock is never held during a call to Windows.
static OWN_MUTEXES: RwLock<Vec<String>> = RwLock::new(Vec::new());

static NAMESPACE: LazyLock<Namespace> = LazyLock::new(|| {
    let paths = init_paths();
    Namespace::new(&paths.root, &paths.profile_id().to_string_lossy())
});

/// The name `name` has in `namespace`. The part that says who sees the object stays in front.
///
/// # Ex
/// `Global\Editor` -> `Global\PPM.Portable.<root>.<profile>.Editor`
fn mutex_in(namespace: &Namespace, name: &str) -> String {
    let (scope, own) = split_scope(name);
    format!(r"{scope}\{namespace}.{own}")
}

fn split_scope(name: &str) -> (&str, &str) {
    name.split_once('\\').unwrap_or(("Local", name))
}

/// The path the pipe at `path` has in `namespace`, or `None` for a pipe that does not belong to
/// one of `mutexes`.
///
/// # Ex
/// `\\.\pipe\LOCAL\Editor-links` with the mutex `Editor` ->
/// `\\.\pipe\LOCAL\PPM.Portable.<root>.<profile>.Editor-links`
fn pipe_in(namespace: &Namespace, path: &str, mutexes: &[String]) -> Option<String> {
    let (folder, name) = path.split_at_checked(PIPE_FOLDER)?;
    let name_in_lower_case = name.to_lowercase();
    if !mutexes
        .iter()
        .any(|mutex| name_in_lower_case.contains(&mutex.to_lowercase()))
    {
        return None;
    }
    // Windows gives `LOCAL` a meaning of its own, so it stays in front.
    let own = match name.split_at_checked(PIPE_SCOPE.len()) {
        Some((scope, own)) if scope.eq_ignore_ascii_case(PIPE_SCOPE) => own,
        _ => name,
    };
    let scope = &name[..name.len() - own.len()];
    Some(format!("{folder}{scope}{namespace}.{own}"))
}

/// The length of `\\.\pipe\` and of `\\?\pipe\`.
const PIPE_FOLDER: usize = r"\\.\pipe\".len();
const PIPE_SCOPE: &str = r"LOCAL\";

/// Whether `path` starts with `\\.\pipe\` or `\\?\pipe\`, in any case.
///
/// # Why on the raw string
/// Every file an application opens passes here, and nearly all end at the first characters.
///
/// # Safety
/// `path` must be null or a NUL-terminated string.
unsafe fn is_pipe(path: PCWSTR) -> bool {
    const FOLDERS: [&[u8; PIPE_FOLDER]; 2] = [br"\\.\pipe\", br"\\?\pipe\"];
    let starts_with = |folder: &[u8; PIPE_FOLDER]| {
        folder.iter().enumerate().all(|(at, &expected)| {
            // SAFETY: the characters before `at` matched, so none of them ended the string.
            let found = unsafe { path.add(at).read() };
            u8::try_from(found).is_ok_and(|found| found.eq_ignore_ascii_case(&expected))
        })
    };
    !path.is_null() && FOLDERS.into_iter().any(starts_with)
}

/// The path to use instead of `path`, or `None` to leave it.
///
/// # Safety
/// `path` must be null or a NUL-terminated string.
unsafe fn scoped_pipe(path: PCWSTR) -> Option<Vec<u16>> {
    // SAFETY: guaranteed by the caller.
    if !unsafe { is_pipe(path) } {
        return None;
    }
    let path = wide_to_string(path);
    let scoped = pipe_in(&NAMESPACE, &path, &OWN_MUTEXES.read())?;
    tracing::debug!("Pipe '{path}' is '{scoped}' in this profile");
    Some(to_wide(&scoped))
}

/// The name to use instead of the one an application's file gave, or `None` to leave it.
///
/// # Safety
/// `name` must be null or a NUL-terminated string.
unsafe fn scoped_mutex(name: PCWSTR) -> Option<Vec<u16>> {
    if name.is_null() || !is_called_by_application() {
        return None;
    }
    let name = wide_to_string(name);
    if name.is_empty() {
        return None;
    }
    let own = split_scope(&name).1;
    let is_known = OWN_MUTEXES.read().iter().any(|known| known == own);
    if !is_known && !own.is_empty() {
        OWN_MUTEXES.write().push(own.to_string());
    }
    let scoped = mutex_in(&NAMESPACE, &name);
    tracing::debug!("Mutex '{name}' is '{scoped}' in this profile");
    Some(to_wide(&scoped))
}

/// Whether the function that called the engine is in a file under `Apps`.
fn is_called_by_application() -> bool {
    // The engine's own frames, whose number depends on what the compiler inlined, and the caller.
    const FRAMES: usize = 8;
    let mut frames = [std::ptr::null_mut::<c_void>(); FRAMES];
    // SAFETY: the buffer holds the number of addresses given.
    let found =
        unsafe { RtlCaptureStackBackTrace(0, FRAMES as u32, frames.as_mut_ptr(), std::ptr::null_mut()) };
    let engine = crate::HMODULE_SELF.load(Ordering::SeqCst) as HMODULE;
    frames[..usize::from(found)]
        .iter()
        .map(|&address| module_at(address))
        .find(|&module| module != engine)
        .and_then(file_of)
        .is_some_and(|file| is_application_file(&init_paths().root, &file))
}

fn module_at(address: *const c_void) -> HMODULE {
    let mut module = std::ptr::null_mut();
    // SAFETY: with these flags the address is only looked up, and no reference is taken. Without
    // a module there, `module` is null.
    unsafe {
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            address.cast(),
            &mut module,
        );
    }
    module
}

fn file_of(module: HMODULE) -> Option<PathBuf> {
    if module.is_null() {
        // Code made at run time. Asked for null, Windows would name the program.
        return None;
    }
    const LONGEST_PATH: usize = 32_768;
    let mut path = vec![0_u16; LONGEST_PATH];
    // SAFETY: the buffer has the length given.
    let length = unsafe { GetModuleFileNameW(module, path.as_mut_ptr(), LONGEST_PATH as u32) };
    (length != 0).then(|| PathBuf::from(String::from_utf16_lossy(&path[..length as usize])))
}

fn is_application_file(root: &Path, file: &Path) -> bool {
    let mut of_file = file.components();
    root.join("Apps").components().all(|expected| {
        of_file
            .next()
            .is_some_and(|part| part.as_os_str().eq_ignore_ascii_case(expected.as_os_str()))
    })
}

unsafe extern "system" fn hook_create_mutex_w(
    security: *const SECURITY_ATTRIBUTES,
    is_owned: BOOL,
    name: PCWSTR,
) -> HANDLE {
    // SAFETY: the arguments are the caller's, under CreateMutexW's own contract; a changed name
    // outlives the call.
    unsafe {
        let real: FnCreateMutexW = std::mem::transmute(load_trampoline(&REAL_CREATE_MUTEX_W));
        let scoped = scoped_mutex(name);
        real(
            security,
            is_owned,
            scoped.as_ref().map_or(name, |name| name.as_ptr()),
        )
    }
}

unsafe extern "system" fn hook_create_mutex_ex_w(
    security: *const SECURITY_ATTRIBUTES,
    name: PCWSTR,
    flags: u32,
    access: u32,
) -> HANDLE {
    // SAFETY: as in `hook_create_mutex_w`.
    unsafe {
        let real: FnCreateMutexExW = std::mem::transmute(load_trampoline(&REAL_CREATE_MUTEX_EX_W));
        let scoped = scoped_mutex(name);
        real(
            security,
            scoped.as_ref().map_or(name, |name| name.as_ptr()),
            flags,
            access,
        )
    }
}

unsafe extern "system" fn hook_open_mutex_w(access: u32, is_inherited: BOOL, name: PCWSTR) -> HANDLE {
    // SAFETY: as in `hook_create_mutex_w`.
    unsafe {
        let real: FnOpenMutexW = std::mem::transmute(load_trampoline(&REAL_OPEN_MUTEX_W));
        let scoped = scoped_mutex(name);
        real(
            access,
            is_inherited,
            scoped.as_ref().map_or(name, |name| name.as_ptr()),
        )
    }
}

unsafe extern "system" fn hook_create_named_pipe_w(
    path: PCWSTR,
    open_mode: u32,
    pipe_mode: u32,
    instances: u32,
    out_size: u32,
    in_size: u32,
    timeout: u32,
    security: *const SECURITY_ATTRIBUTES,
) -> HANDLE {
    // SAFETY: as in `hook_create_mutex_w`.
    unsafe {
        let real: FnCreateNamedPipeW = std::mem::transmute(load_trampoline(&REAL_CREATE_NAMED_PIPE_W));
        let scoped = scoped_pipe(path);
        let path = scoped.as_ref().map_or(path, |path| path.as_ptr());
        real(
            path, open_mode, pipe_mode, instances, out_size, in_size, timeout, security,
        )
    }
}

unsafe extern "system" fn hook_wait_named_pipe_w(path: PCWSTR, timeout: u32) -> BOOL {
    // SAFETY: as in `hook_create_mutex_w`.
    unsafe {
        let real: FnWaitNamedPipeW = std::mem::transmute(load_trampoline(&REAL_WAIT_NAMED_PIPE_W));
        let scoped = scoped_pipe(path);
        real(scoped.as_ref().map_or(path, |path| path.as_ptr()), timeout)
    }
}

unsafe extern "system" fn hook_create_file_w(
    path: PCWSTR,
    access: u32,
    share: u32,
    security: *const SECURITY_ATTRIBUTES,
    disposition: u32,
    flags: u32,
    template: HANDLE,
) -> HANDLE {
    // SAFETY: as in `hook_create_mutex_w`.
    unsafe {
        let real: FnCreateFileW = std::mem::transmute(load_trampoline(&REAL_CREATE_FILE_W));
        let scoped = scoped_pipe(path);
        let path = scoped.as_ref().map_or(path, |path| path.as_ptr());
        real(path, access, share, security, disposition, flags, template)
    }
}

pub fn init_hooks() {
    // SAFETY: kernelbase is mapped in every process.
    let kernelbase = unsafe { GetModuleHandleW(windows_sys::core::w!("kernelbase.dll")) };
    let hooks: [(&str, &AtomicPtr<c_void>, *mut c_void); 6] = [
        (
            "CreateMutexW",
            &REAL_CREATE_MUTEX_W,
            hook_create_mutex_w as *mut c_void,
        ),
        (
            "CreateMutexExW",
            &REAL_CREATE_MUTEX_EX_W,
            hook_create_mutex_ex_w as *mut c_void,
        ),
        ("OpenMutexW", &REAL_OPEN_MUTEX_W, hook_open_mutex_w as *mut c_void),
        (
            "CreateNamedPipeW",
            &REAL_CREATE_NAMED_PIPE_W,
            hook_create_named_pipe_w as *mut c_void,
        ),
        (
            "WaitNamedPipeW",
            &REAL_WAIT_NAMED_PIPE_W,
            hook_wait_named_pipe_w as *mut c_void,
        ),
        (
            "CreateFileW",
            &REAL_CREATE_FILE_W,
            hook_create_file_w as *mut c_void,
        ),
    ];
    for (api, slot, hook) in hooks {
        hook_export(kernelbase, api, slot, hook);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_keeps_who_sees_it() {
        let namespace = Namespace::new(Path::new(r"R:\Portable"), "work");

        assert_eq!(
            mutex_in(&namespace, "Editor"),
            format!(r"Local\{namespace}.Editor")
        );
        assert_eq!(
            mutex_in(&namespace, r"Local\Editor"),
            format!(r"Local\{namespace}.Editor")
        );
        assert_eq!(
            mutex_in(&namespace, r"Global\Editor"),
            format!(r"Global\{namespace}.Editor")
        );
    }

    #[test]
    fn only_pipes_named_after_a_mutex_of_the_application_change() {
        let namespace = Namespace::new(Path::new(r"R:\Portable"), "work");
        let pipe = |path: &str| pipe_in(&namespace, path, &["Editor-instance".to_string()]);

        assert_eq!(
            pipe(r"\\.\pipe\LOCAL\S-1-5-editor-instance-pipe"),
            Some(format!(r"\\.\pipe\LOCAL\{namespace}.S-1-5-editor-instance-pipe"))
        );
        assert_eq!(
            pipe(r"\\?\pipe\Editor-instance"),
            Some(format!(r"\\?\pipe\{namespace}.Editor-instance"))
        );
        assert_eq!(pipe(r"\\.\pipe\docker_engine"), None);
        assert_eq!(pipe_in(&namespace, r"\\.\pipe\docker_engine", &[]), None);
    }

    #[test]
    fn a_pipe_is_told_from_a_file() {
        // SAFETY: the strings are NUL-terminated and outlive the calls.
        let is_pipe = |path: &str| unsafe { is_pipe(to_wide(path).as_ptr()) };

        assert!(is_pipe(r"\\.\pipe\x"));
        assert!(is_pipe(r"\\?\PIPE\x"));
        assert!(!is_pipe(r"\\.\pip"));
        assert!(!is_pipe(r"C:\pipe\x"));
        assert!(!is_pipe(""));
        // SAFETY: null is allowed.
        assert!(!unsafe { super::is_pipe(std::ptr::null()) });
    }

    #[test]
    fn only_files_of_applications_count() {
        let is_application = |file: &str| is_application_file(Path::new(r"R:\Portable"), Path::new(file));

        assert!(is_application(r"r:\portable\apps\x64\Editor\editor.exe"));
        assert!(!is_application(r"R:\Portable\AppsOfOthers\editor.exe"));
        assert!(!is_application(r"C:\Windows\System32\msvcrt.dll"));
    }
}
