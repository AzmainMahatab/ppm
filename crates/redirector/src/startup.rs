//! Keeps an application from having Windows start it later.
//!
//! Windows starts the application's executable itself, so such a start has no engine: the
//! application would open on the host's own profile and write there. Two ways do not pass through
//! the registry or a user folder, which other boundaries cover:
//!
//! - **Scheduled tasks.** The Task Scheduler service stores the task, so no write of the
//!   application's own process shows it. Its COM classes are the way in, for `schtasks.exe` too.
//! - **Restart registration**, which starts the application again after Windows restarted.
//!
//! Both are refused with an error their callers know. See ADR-011 for why they are not redirected.

use std::ffi::c_void;
use std::sync::atomic::AtomicPtr;

use windows_sys::Win32::Foundation::{E_ACCESSDENIED, E_FAIL};
use windows_sys::Win32::System::Com::{COSERVERINFO, MULTI_QI};
use windows_sys::core::{GUID, HRESULT, PCWSTR};

use crate::detour::{hook_export, load_trampoline};

/// `TaskScheduler` of `taskschd.dll`, behind `Schedule.Service`.
const TASK_SCHEDULER: GUID = GUID::from_u128(0x0f87369f_a4e5_4cfc_bd3e_73e6154572dd);
/// `CTaskScheduler` of `mstask.dll`, the Task Scheduler 1.0 interface Windows still offers.
const TASK_SCHEDULER_1: GUID = GUID::from_u128(0x148bd52a_a2ab_11ce_b11f_00aa00530503);

type FnCoCreateInstance =
    unsafe extern "system" fn(*const GUID, *mut c_void, u32, *const GUID, *mut *mut c_void) -> HRESULT;
type FnCoCreateInstanceEx = unsafe extern "system" fn(
    *const GUID,
    *mut c_void,
    u32,
    *const COSERVERINFO,
    u32,
    *mut MULTI_QI,
) -> HRESULT;
type FnCoGetClassObject =
    unsafe extern "system" fn(*const GUID, u32, *const c_void, *const GUID, *mut *mut c_void) -> HRESULT;

static REAL_CO_CREATE_INSTANCE: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static REAL_CO_CREATE_INSTANCE_EX: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static REAL_CO_GET_CLASS_OBJECT: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static REAL_REGISTER_APPLICATION_RESTART: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());

/// Whether `class` hands out the Task Scheduler.
///
/// # Safety
/// `class` must be null or point to a readable `GUID`.
unsafe fn is_task_scheduler(class: *const GUID) -> bool {
    // SAFETY: guaranteed by the caller.
    let Some(class) = (unsafe { class.as_ref() }) else {
        return false;
    };
    [TASK_SCHEDULER, TASK_SCHEDULER_1]
        .iter()
        .any(|scheduler| same_class(scheduler, class))
}

/// The bindings' `GUID` has no equality of its own.
fn same_class(one: &GUID, other: &GUID) -> bool {
    (one.data1, one.data2, one.data3, one.data4) == (other.data1, other.data2, other.data3, other.data4)
}

fn refuse_task_scheduler(api: &str) -> HRESULT {
    tracing::warn!("{api}: the Task Scheduler is refused; Windows would start its tasks without the engine");
    E_ACCESSDENIED
}

unsafe extern "system" fn hook_co_create_instance(
    class: *const GUID,
    outer: *mut c_void,
    context: u32,
    interface: *const GUID,
    object: *mut *mut c_void,
) -> HRESULT {
    // SAFETY: the arguments are the caller's, under CoCreateInstance's own contract.
    unsafe {
        if is_task_scheduler(class) {
            if !object.is_null() {
                object.write(std::ptr::null_mut());
            }
            return refuse_task_scheduler("CoCreateInstance");
        }
        let real: FnCoCreateInstance = std::mem::transmute(load_trampoline(&REAL_CO_CREATE_INSTANCE));
        real(class, outer, context, interface, object)
    }
}

unsafe extern "system" fn hook_co_create_instance_ex(
    class: *const GUID,
    outer: *mut c_void,
    context: u32,
    server: *const COSERVERINFO,
    count: u32,
    results: *mut MULTI_QI,
) -> HRESULT {
    // SAFETY: the arguments are the caller's, under CoCreateInstanceEx's own contract: `results`
    // is null or holds `count` entries.
    unsafe {
        if is_task_scheduler(class) {
            if !results.is_null() {
                for result in std::slice::from_raw_parts_mut(results, count as usize) {
                    result.pItf = std::ptr::null_mut();
                    result.hr = E_ACCESSDENIED;
                }
            }
            return refuse_task_scheduler("CoCreateInstanceEx");
        }
        let real: FnCoCreateInstanceEx = std::mem::transmute(load_trampoline(&REAL_CO_CREATE_INSTANCE_EX));
        real(class, outer, context, server, count, results)
    }
}

unsafe extern "system" fn hook_co_get_class_object(
    class: *const GUID,
    context: u32,
    reserved: *const c_void,
    interface: *const GUID,
    object: *mut *mut c_void,
) -> HRESULT {
    // SAFETY: the arguments are the caller's, under CoGetClassObject's own contract.
    unsafe {
        if is_task_scheduler(class) {
            if !object.is_null() {
                object.write(std::ptr::null_mut());
            }
            return refuse_task_scheduler("CoGetClassObject");
        }
        let real: FnCoGetClassObject = std::mem::transmute(load_trampoline(&REAL_CO_GET_CLASS_OBJECT));
        real(class, context, reserved, interface, object)
    }
}

/// Never forwards, so its trampoline is not read. `E_FAIL` is the failure this function documents.
unsafe extern "system" fn hook_register_application_restart(_arguments: PCWSTR, _flags: u32) -> HRESULT {
    tracing::info!(
        "RegisterApplicationRestart: refused; Windows would start the application without the engine"
    );
    E_FAIL
}

pub fn init_hooks() {
    // Why combase.dll: ole32.dll, which the engine imports, only forwards these to it.
    let combase = crate::host_modules::loaded(windows_sys::core::w!("combase.dll"));
    let kernel32 = crate::host_modules::loaded(windows_sys::core::w!("kernel32.dll"));
    let hooks: [(_, &str, &AtomicPtr<c_void>, *mut c_void); 4] = [
        (
            combase,
            "CoCreateInstance",
            &REAL_CO_CREATE_INSTANCE,
            hook_co_create_instance as *mut c_void,
        ),
        (
            combase,
            "CoCreateInstanceEx",
            &REAL_CO_CREATE_INSTANCE_EX,
            hook_co_create_instance_ex as *mut c_void,
        ),
        (
            combase,
            "CoGetClassObject",
            &REAL_CO_GET_CLASS_OBJECT,
            hook_co_get_class_object as *mut c_void,
        ),
        (
            kernel32,
            "RegisterApplicationRestart",
            &REAL_REGISTER_APPLICATION_RESTART,
            hook_register_application_restart as *mut c_void,
        ),
    ];
    for (module, api, slot, hook) in hooks {
        hook_export(module, api, slot, hook);
    }
}
