//! Startup boundary verification: the application cannot have Windows start it later, because
//! Windows would start it without the engine.

use std::ffi::c_void;
use std::ptr;

use windows_sys::Win32::Foundation::{E_ACCESSDENIED, S_OK};
use windows_sys::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoCreateInstanceEx, CoGetClassObject,
    CoInitializeEx, CoUninitialize, MULTI_QI,
};
use windows_sys::Win32::System::Recovery::{GetApplicationRestartSettings, RegisterApplicationRestart};
use windows_sys::Win32::System::Threading::GetCurrentProcess;
use windows_sys::Win32::UI::Shell::IsUserAnAdmin;
use windows_sys::core::{GUID, HRESULT};

const IUNKNOWN: GUID = GUID::from_u128(0x00000000_0000_0000_c000_000000000046);
const TASK_SCHEDULERS: [(&str, GUID); 2] = [
    (
        "TaskScheduler",
        GUID::from_u128(0x0f87369f_a4e5_4cfc_bd3e_73e6154572dd),
    ),
    (
        "CTaskScheduler",
        GUID::from_u128(0x148bd52a_a2ab_11ce_b11f_00aa00530503),
    ),
];
/// `ShellLink`, a class every Windows has: the other classes must keep working.
const SHELL_LINK: GUID = GUID::from_u128(0x00021401_0000_0000_c000_000000000046);
/// `ShellWindows`, through which an administrator's application has Explorer start a program.
const SHELL_WINDOWS: GUID = GUID::from_u128(0x9ba05972_f6a8_11cf_a442_00a0c90a8f39);

/// `HRESULT_FROM_WIN32(ERROR_NOT_FOUND)`: the documented answer when no restart is registered.
const NOT_REGISTERED: HRESULT = 0x8007_0490_u32.cast_signed();

pub(crate) fn run() -> Result<(), String> {
    println!("[SUITE 6/6] Startup Boundary...");
    // Why its own thread: a thread keeps the COM mode it was first given, and an earlier suite chose
    // the main thread's.
    std::thread::spawn(verify)
        .join()
        .map_err(|_| "the startup suite panicked".to_string())??;
    println!("  -> Startup Boundary PASSED!");
    Ok(())
}

fn verify() -> Result<(), String> {
    // SAFETY: plain COM initialization of this thread, balanced below.
    let initialized = unsafe { CoInitializeEx(ptr::null(), COINIT_APARTMENTTHREADED as u32) };
    if initialized < 0 {
        return Err(format!("CoInitializeEx failed: 0x{initialized:08X}"));
    }
    let outcome = task_scheduler_is_refused()
        .and_then(|()| explorer_is_refused_to_administrators())
        .and_then(|()| restart_is_not_registered());
    // SAFETY: balances the successful initialization above.
    unsafe { CoUninitialize() };
    outcome
}

fn task_scheduler_is_refused() -> Result<(), String> {
    let created = create(&SHELL_LINK);
    if created != (S_OK, true) {
        return Err(format!(
            "CoCreateInstance(ShellLink) answered {created:X?}, expected an object"
        ));
    }
    for (name, class) in &TASK_SCHEDULERS {
        for (api, answer) in [
            ("CoCreateInstance", create(class)),
            ("CoCreateInstanceEx", create_ex(class)),
            ("CoGetClassObject", class_object(class)),
        ] {
            if answer != (E_ACCESSDENIED, false) {
                return Err(format!(
                    "{api}({name}) answered {answer:X?}: the application can schedule tasks on the host"
                ));
            }
        }
    }
    println!("  -> The Task Scheduler is refused; other classes are created");
    Ok(())
}

/// Asks for the class in-process, which never succeeds: only the engine answers `E_ACCESSDENIED`.
fn explorer_is_refused_to_administrators() -> Result<(), String> {
    // SAFETY: takes no arguments and only reads this process's token.
    let administrator = unsafe { IsUserAnAdmin() } != 0;
    let refused = create(&SHELL_WINDOWS).0 == E_ACCESSDENIED;
    if refused != administrator {
        return Err(format!(
            "Explorer refused: {refused}, running as administrator: {administrator}; it must be refused to administrators only"
        ));
    }
    println!("  -> Explorer is refused to administrators only (administrator: {administrator})");
    Ok(())
}

// Each returns the result and whether an object came with it. The objects are not released: the
// process ends right after.

fn create(class: &GUID) -> (HRESULT, bool) {
    let mut object: *mut c_void = ptr::null_mut();
    // SAFETY: every pointer names a live value of the type the API expects.
    let result = unsafe {
        CoCreateInstance(
            class,
            ptr::null_mut(),
            CLSCTX_INPROC_SERVER,
            &IUNKNOWN,
            &mut object,
        )
    };
    (result, !object.is_null())
}

fn create_ex(class: &GUID) -> (HRESULT, bool) {
    let mut wanted = [MULTI_QI {
        pIID: &IUNKNOWN,
        pItf: ptr::null_mut(),
        hr: S_OK,
    }];
    // SAFETY: `wanted` holds the one entry the count names.
    let result = unsafe {
        CoCreateInstanceEx(
            class,
            ptr::null_mut(),
            CLSCTX_INPROC_SERVER,
            ptr::null(),
            1,
            wanted.as_mut_ptr(),
        )
    };
    (result, !wanted[0].pItf.is_null())
}

fn class_object(class: &GUID) -> (HRESULT, bool) {
    let mut object: *mut c_void = ptr::null_mut();
    // SAFETY: every pointer names a live value of the type the API expects.
    let result =
        unsafe { CoGetClassObject(class, CLSCTX_INPROC_SERVER, ptr::null(), &IUNKNOWN, &mut object) };
    (result, !object.is_null())
}

fn restart_is_not_registered() -> Result<(), String> {
    // SAFETY: the argument is a NUL-terminated string; the API copies it.
    let registered = unsafe { RegisterApplicationRestart(windows_sys::core::w!("-restarted"), 0) };
    // SAFETY: asks only whether settings exist, for which no buffer is needed.
    let settings = unsafe {
        let mut length = 0;
        let mut flags = 0;
        GetApplicationRestartSettings(GetCurrentProcess(), ptr::null_mut(), &mut length, &mut flags)
    };
    if registered >= 0 || settings != NOT_REGISTERED {
        return Err(format!(
            "RegisterApplicationRestart answered 0x{registered:08X} and the settings read 0x{settings:08X}: Windows would start the application again by itself"
        ));
    }
    println!("  -> No restart after Windows restarts is registered");
    Ok(())
}
