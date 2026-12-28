//! Child-process injection boundary verification: a spawned child must be re-injected
//! by the redirector and observe the same isolated environment.
//!
//! # Why every entry point is exercised, not just the wide one
//! `CreateProcessA` and `CreateProcessAsUserW` are separate implementations that reach
//! `CreateProcessInternal*` without passing through `CreateProcessW`, so hooking the wide form
//! alone left two silent routes to a completely unisolated child. Each route therefore gets
//! its own live spawn here: the child runs `--child`, which verifies the redirected profile and
//! exits non-zero if it is not isolated, so a missed hook fails this suite.

use std::env;
use std::ptr;

use windows_sys::Win32::Foundation::{CloseHandle, ERROR_PRIVILEGE_NOT_HELD};
use windows_sys::Win32::Security::{
    DuplicateTokenEx, SecurityImpersonation, TOKEN_ADJUST_DEFAULT, TOKEN_ADJUST_SESSIONID,
    TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_QUERY, TokenPrimary,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessA, CreateProcessAsUserW, CreateProcessW, CreateProcessWithLogonW, CreateProcessWithTokenW,
    GetCurrentProcess, GetExitCodeProcess, INFINITE, LOGON_NETCREDENTIALS_ONLY, OpenProcessToken,
    PROCESS_INFORMATION, STARTUPINFOA, STARTUPINFOW, WaitForSingleObject,
};

use crate::support::{to_ansi, to_wide};

mod restored_imports;

pub(crate) fn run() -> Result<(), String> {
    // The e2e manifest declares this variable via `global_env` with a {root} template;
    // it must arrive expanded in this process - the whole runner env pipeline is under
    // test here (collect -> expand -> dedup -> env block -> CreateProcessW).
    let expected_suffix = "/injected-by-global-env";
    let global_env = env::var("PPM_TEST_GLOBAL_ENV")
        .map_err(|e| format!("PPM_TEST_GLOBAL_ENV missing from launch environment: {e}"))?;
    if !global_env.ends_with(expected_suffix) {
        return Err(format!(
            "PPM_TEST_GLOBAL_ENV not template-expanded: got {global_env:?}, expected suffix {expected_suffix:?}"
        ));
    }

    println!("[SUITE 4/6] Process Injection Boundary...");

    let child_command = child_command_line()?;
    spawn_via_create_process_w(&child_command)?;
    spawn_via_create_process_a(&child_command)?;
    spawn_via_create_process_as_user_w(&child_command)?;
    spawn_via_create_process_with_logon_w(&child_command)?;
    spawn_via_create_process_with_token_w(&child_command)?;
    restored_imports::run(&child_command)?;
    child_with_its_own_machine_data()?;
    child_without_the_engines_variables()?;

    // Regression: the engine injected its own build into every child, so a child of the other
    // bitness - a 32-bit helper of a 64-bit application, or the reverse - could not load it and
    // the spawn was refused. The harness deploys this probe built for the other bitness and
    // names it here; it must come up isolated like any other child.
    let peer = env::var("PPM_TEST_PEER_PROBE")
        .map_err(|e| format!("PPM_TEST_PEER_PROBE missing from launch environment: {e}"))?;
    spawn_via_create_process_w(&format!("\"{peer}\" --child"))
        .map_err(|error| format!("other-bitness peer probe '{peer}': {error}"))?;

    println!("  -> Process Injection Boundary PASSED!");
    Ok(())
}

/// The child's shell-paths suite requires `ProgramData` to be where its variable says.
fn child_with_its_own_machine_data() -> Result<(), String> {
    let failed = |error: std::io::Error| format!("child with its own ProgramData: {error}");
    let profile = env::var("PPM_PROFILE_DIR").map_err(|error| format!("PPM_PROFILE_DIR: {error}"))?;
    let status = std::process::Command::new(env::current_exe().map_err(failed)?)
        .arg("--child")
        .env("ProgramData", format!(r"{profile}\Home\ProgramData"))
        .status()
        .map_err(failed)?;
    if !status.success() {
        return Err(format!("the child with its own ProgramData ended with {status}"));
    }
    Ok(())
}

/// Regression guard for sandboxes that pass on a short list of variables, as Chromium's does: the
/// child must still be in this profile. Its shell suite looks for the profile's folders.
fn child_without_the_engines_variables() -> Result<(), String> {
    let failed = |error: std::io::Error| format!("child without the engine's variables: {error}");
    let mut child = std::process::Command::new(env::current_exe().map_err(failed)?);
    child.arg("--child");
    for name in ["PPM_ROOT", "PPM_PROFILE", "PPM_PROFILE_DIR"] {
        child.env_remove(name);
    }
    let status = child.status().map_err(failed)?;
    if !status.success() {
        return Err(format!(
            "the child without the engine's variables ended with {status}"
        ));
    }
    Ok(())
}

/// Builds the command line that re-runs this probe in its child-verification mode.
fn child_command_line() -> Result<String, String> {
    let current_exe = env::current_exe().map_err(|e| format!("Failed to get current_exe: {e}"))?;
    Ok(format!("\"{}\" --child", current_exe.display()))
}

/// Waits for a spawned child and asserts it verified the isolated environment.
///
/// A non-zero exit means the child ran without the redirector: `--child` re-runs the
/// shell-paths suite, which can only pass under injection.
///
/// # Safety
/// `pi` must be a filled `PROCESS_INFORMATION` from a successful create whose handles are
/// still owned here.
unsafe fn assert_child_was_isolated(api: &str, pi: &PROCESS_INFORMATION) -> Result<(), String> {
    unsafe {
        WaitForSingleObject(pi.hProcess, INFINITE);

        let mut exit_code = 0u32;
        let queried = GetExitCodeProcess(pi.hProcess, &mut exit_code);

        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);

        if queried == 0 {
            return Err(format!("GetExitCodeProcess failed for the {api} child"));
        }
        if exit_code != 0 {
            return Err(format!(
                "the child spawned through {api} exited with code {exit_code}: it did not observe the isolated environment, so {api} spawned it without the redirector"
            ));
        }
        Ok(())
    }
}

fn spawn_via_create_process_w(command: &str) -> Result<(), String> {
    let mut cmd_w = to_wide(command);

    unsafe {
        let mut si: STARTUPINFOW = std::mem::zeroed();
        si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        let mut pi: PROCESS_INFORMATION = std::mem::zeroed();

        let res = CreateProcessW(
            ptr::null(),
            cmd_w.as_mut_ptr(),
            ptr::null_mut(),
            ptr::null_mut(),
            0,
            0,
            ptr::null_mut(),
            ptr::null(),
            &si,
            &mut pi,
        );
        if res == 0 {
            return Err("CreateProcessW failed to spawn child test probe".to_string());
        }

        assert_child_was_isolated("CreateProcessW", &pi)
    }
}

/// Regression: `CreateProcessA` reaches `CreateProcessInternalA` directly, so it used to spawn
/// children with no redirector injected.
fn spawn_via_create_process_a(command: &str) -> Result<(), String> {
    // CreateProcessA decodes its strings in the ANSI code page, so the command line is encoded
    // there - passing UTF-8 would name a different file for any non-ASCII path.
    let mut cmd_bytes = to_ansi(command)
        .ok_or_else(|| format!("child command line {command:?} has no form in the ANSI code page"))?;

    unsafe {
        let mut si: STARTUPINFOA = std::mem::zeroed();
        si.cb = std::mem::size_of::<STARTUPINFOA>() as u32;
        let mut pi: PROCESS_INFORMATION = std::mem::zeroed();

        let res = CreateProcessA(
            ptr::null(),
            cmd_bytes.as_mut_ptr(),
            ptr::null_mut(),
            ptr::null_mut(),
            0,
            0,
            ptr::null_mut(),
            ptr::null(),
            &si,
            &mut pi,
        );
        if res == 0 {
            return Err("CreateProcessA failed to spawn child test probe".to_string());
        }

        assert_child_was_isolated("CreateProcessA", &pi)
    }
}

/// Regression: `CreateProcessAsUserW` reaches `CreateProcessInternalW` directly, so it used to
/// spawn children with no redirector injected.
///
/// # Why a null token
/// `hToken` is documented as optional; passing null runs the child as the calling user, which
/// exercises the hook without needing SE_ASSIGNPRIMARYTOKEN_NAME. The point under test is the
/// interception, not impersonation.
fn spawn_via_create_process_as_user_w(command: &str) -> Result<(), String> {
    let mut cmd_w = to_wide(command);

    unsafe {
        let mut si: STARTUPINFOW = std::mem::zeroed();
        si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        let mut pi: PROCESS_INFORMATION = std::mem::zeroed();

        let res = CreateProcessAsUserW(
            ptr::null_mut(),
            ptr::null(),
            cmd_w.as_mut_ptr(),
            ptr::null_mut(),
            ptr::null_mut(),
            0,
            0,
            ptr::null_mut(),
            ptr::null(),
            &si,
            &mut pi,
        );
        if res == 0 {
            let code = std::io::Error::last_os_error();
            return Err(format!(
                "CreateProcessAsUserW failed to spawn child test probe ({code})"
            ));
        }

        assert_child_was_isolated("CreateProcessAsUserW", &pi)
    }
}

/// Regression: a child started through the secondary-logon service ran without the redirector.
/// WebView2 starts its browser this way when the application runs as administrator.
///
/// Why these credentials work: with LOGON_NETCREDENTIALS_ONLY Windows does not check them, and the
/// child runs as the calling user.
fn spawn_via_create_process_with_logon_w(command: &str) -> Result<(), String> {
    let mut command = to_wide(command);
    let (user, domain, password) = (to_wide("nobody"), to_wide("nowhere"), to_wide("unused"));
    // SAFETY: every string is NUL-terminated and outlives the call; the structures are live locals.
    unsafe {
        let mut startup: STARTUPINFOW = std::mem::zeroed();
        startup.cb = size_of::<STARTUPINFOW>() as u32;
        let mut child: PROCESS_INFORMATION = std::mem::zeroed();
        let created = CreateProcessWithLogonW(
            user.as_ptr(),
            domain.as_ptr(),
            password.as_ptr(),
            LOGON_NETCREDENTIALS_ONLY,
            ptr::null(),
            command.as_mut_ptr(),
            0,
            ptr::null(),
            ptr::null(),
            &startup,
            &mut child,
        );
        if created == 0 {
            let error = std::io::Error::last_os_error();
            return Err(format!(
                "CreateProcessWithLogonW failed to spawn child test probe ({error})"
            ));
        }
        assert_child_was_isolated("CreateProcessWithLogonW", &child)
    }
}

/// As above, with a token. Only an administrator may call it, so for anyone else Windows' refusal
/// is the expected answer.
fn spawn_via_create_process_with_token_w(command: &str) -> Result<(), String> {
    let mut command = to_wide(command);
    let mut token = ptr::null_mut();
    // SAFETY: as above; the token is closed once.
    unsafe {
        // The last two are not in the documentation; without them the call is denied.
        let access = TOKEN_QUERY
            | TOKEN_DUPLICATE
            | TOKEN_ASSIGN_PRIMARY
            | TOKEN_ADJUST_DEFAULT
            | TOKEN_ADJUST_SESSIONID;
        if OpenProcessToken(GetCurrentProcess(), access, &mut token) == 0 {
            return Err(format!("OpenProcessToken: {}", std::io::Error::last_os_error()));
        }
        // Why a copy: Windows refuses a token that is some process's primary token already.
        let own = token;
        let copied = DuplicateTokenEx(
            own,
            access,
            ptr::null(),
            SecurityImpersonation,
            TokenPrimary,
            &mut token,
        );
        let error = std::io::Error::last_os_error();
        CloseHandle(own);
        if copied == 0 {
            return Err(format!("DuplicateTokenEx: {error}"));
        }
        let mut startup: STARTUPINFOW = std::mem::zeroed();
        startup.cb = size_of::<STARTUPINFOW>() as u32;
        let mut child: PROCESS_INFORMATION = std::mem::zeroed();
        let created = CreateProcessWithTokenW(
            token,
            0,
            ptr::null(),
            command.as_mut_ptr(),
            0,
            ptr::null(),
            ptr::null(),
            &startup,
            &mut child,
        );
        let error = std::io::Error::last_os_error();
        CloseHandle(token);
        if created == 0 && error.raw_os_error() == Some(ERROR_PRIVILEGE_NOT_HELD as i32) {
            println!("  -> CreateProcessWithTokenW not checked: it needs administrator rights");
            return Ok(());
        }
        if created == 0 {
            return Err(format!(
                "CreateProcessWithTokenW failed to spawn child test probe ({error})"
            ));
        }
        assert_child_was_isolated("CreateProcessWithTokenW", &child)
    }
}
