use crate::core::app_list::AppList;
use crate::core::arch::CpuArch;
use crate::core::config::AppManifests;
use crate::engine::launcher::LaunchStyle;
use crate::engine::rights::{self, ConsoleWindow, OrdinaryUser, RUN_WITHOUT_ASKING};
use crate::package::pe_info::is_console_executable;
use anyhow::{Context, Result, bail};
use portable_profile::{HOST_FOLDER_VARIABLES, PortableProfile};
use std::collections::{HashMap, HashSet};
use std::env;
use std::ffi::OsStr;
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::process::ExitCode;

type EnvironmentOverrides = [(String, String)];

// Intention: Merge app-specific overrides into an explicit child environment.
// Why: Edition 2024 makes mutating the parent process environment unsafe and racy; handing the
//      child a dedicated block keeps ppm's own process pristine and the launch reproducible.
fn build_child_environment(overrides: &EnvironmentOverrides) -> Vec<(String, String)> {
    // Ex: A variable that cannot be represented as UTF-8 is excluded rather than aborting the
    //     launch; Windows environment blocks are UTF-16 and such names are pathological.
    let inherited =
        env::vars_os().filter_map(|(key, value)| Some((key.into_string().ok()?, value.into_string().ok()?)));
    merge_child_environment(inherited, overrides)
}

/// Keeps, for each case-insensitive key, the LAST occurrence - the precedence rule that
/// shields core vars and lets app env beat `global_env` - preserving final order.
fn dedup_env_last_wins(entries: Vec<(String, String)>) -> Vec<(String, String)> {
    let mut winners: HashMap<String, usize> = HashMap::new();
    for (index, (key, _)) in entries.iter().enumerate() {
        winners.insert(key.to_uppercase(), index);
    }
    entries
        .into_iter()
        .enumerate()
        .filter(|(index, (key, _))| winners.get(&key.to_uppercase()) == Some(index))
        .map(|(_, entry)| entry)
        .collect()
}

fn merge_child_environment(
    inherited: impl Iterator<Item = (String, String)>,
    overrides: &EnvironmentOverrides,
) -> Vec<(String, String)> {
    let override_keys: HashSet<String> = overrides.iter().map(|(key, _)| key.to_uppercase()).collect();

    let inherited = inherited.filter(|(key, _)| {
        let key = key.to_uppercase();
        !override_keys.contains(&key) && !HOST_FOLDER_VARIABLES.contains(&key.as_str())
    });

    let mut merged: Vec<(String, String)> = inherited.collect();
    merged.extend(overrides.iter().cloned());
    merged.sort_by_key(|(key, _)| key.to_uppercase());

    merged
}

fn to_utf16_environment_block(entries: &[(String, String)]) -> Vec<u16> {
    let mut block = Vec::new();
    for (key, value) in entries {
        let entry = format!("{key}={value}");
        let entry_wide = OsStr::new(&entry).encode_wide().chain(std::iter::once(0));
        block.extend(entry_wide);
    }

    block.push(0);

    block
}

/// Runs an application and waits for it.
pub fn run_app(
    root: &Path,
    app_name_or_path: &str,
    user_args: &[String],
    style: LaunchStyle,
) -> Result<ExitCode> {
    start_app(root, app_name_or_path, user_args, style)?.wait()
}

/// Starts an application with the engine injected. It keeps running when the returned value is
/// dropped.
pub fn start_app(
    root: &Path,
    app_name_or_path: &str,
    user_args: &[String],
    style: LaunchStyle,
) -> Result<StartedApp> {
    let host_arch = CpuArch::current();

    // 1. Resolve executable and target directory
    let resolved = if is_direct_executable_path(app_name_or_path) {
        let raw_path = Path::new(app_name_or_path);
        let exe = resolve_executable_path(root, raw_path);
        let dir = exe.parent().unwrap_or(root).to_path_buf();
        ResolvedApp {
            manifests: None,
            exe_path: exe,
            app_dir: dir,
            env: None,
            default_args: None,
            administrator: false,
            arch: host_arch,
        }
    } else {
        resolve_managed_app(root, app_name_or_path, host_arch)?
    };

    let ResolvedApp {
        manifests,
        exe_path,
        app_dir,
        env: extra_env,
        default_args,
        administrator,
        arch: run_arch,
    } = resolved;

    if !exe_path.exists() {
        bail!(
            "Target binary does not exist at '{}' for architecture [{}]. Run 'ppm install {}' first.",
            exe_path.display(),
            run_arch.as_str(),
            app_name_or_path
        );
    }

    let elevated = rights::runs_as_administrator().context("Failed to read this program's own rights")?;
    if administrator && !elevated {
        return start_through_administrator(root, app_name_or_path, user_args, exe_path);
    }
    let ordinary_user = match elevated && !administrator {
        true => {
            let user = OrdinaryUser::from_own_rights().context("Failed to give up administrator rights")?;
            user.verify_can_write(root)?;
            Some(user)
        }
        false => None,
    };

    // 2. Set up the portable user profile
    let home_dir = root.join("Home");
    let profile = PortableProfile::new(&home_dir);
    for folder in profile.folders() {
        fs::create_dir_all(&folder)
            .with_context(|| format!("Failed to create profile folder '{}'", folder.display()))?;
    }

    // Env precedence (highest wins):
    //   1. Portable core vars (the profile's, PPM_ROOT, PPM_APP_NAME) - these *are* the
    //      isolation boundary; a manifest redefinition would silently break isolation,
    //      so they shield against all config.
    //   2. The launching app's `env` - specific beats general.
    //   3. `global_env` from every manifest entry - injected on any launch so an engine
    //      entry (e.g. webview2) can provision its SDK vars from its own block.
    // Order below is lowest to highest; `dedup_env_last_wins` makes later entries win
    // key conflicts case-insensitively, which also removes duplicate env-block keys.
    let mut overrides: Vec<(String, String)> = Vec::new();
    if !administrator {
        let (name, value) = RUN_WITHOUT_ASKING;
        overrides.push((name.to_string(), value.to_string()));
    }

    let expand = expand_templates(root, &home_dir, run_arch);
    overrides.extend(collect_global_env(manifests.as_deref(), &expand));

    if let Some(extra) = extra_env {
        for (key, value) in extra {
            overrides.push((key, expand(&value)));
        }
    }

    overrides.extend(profile.variables().map(|(name, value)| (name.to_string(), value)));
    overrides.extend([
        ("PPM_ROOT".to_string(), root.to_string_lossy().into_owned()),
        // Intention: Identify the isolated app to the redirector so the child's process
        // identity (AUMID) is derived dynamically - see redirector shell::init_hooks.
        ("PPM_APP_NAME".to_string(), app_name_or_path.to_string()),
    ]);

    let overrides = dedup_env_last_wins(overrides);
    let child_environment = build_child_environment(&overrides);

    // 3. Prepare arguments
    let mut final_args: Vec<String> = default_args
        .iter()
        .flatten()
        .map(|argument| expand(argument))
        .collect();
    final_args.extend(user_args.to_vec());

    // 4. Launch with the engine for the application's machine injected
    let engine_lib_dir = crate::core::layout::PortableLayout::new(root).engine_lib_dir();
    launch_injected(
        &exe_path,
        &app_dir,
        &final_args,
        &engine_lib_dir,
        &child_environment,
        style,
        ordinary_user.as_ref(),
    )
    .with_context(|| format!("Refusing to launch '{app_name_or_path}' without isolation"))
}

/// Hands the start over to a `ppm` that runs as administrator.
///
/// A windowed application needs no console, so the one Windows makes for that `ppm` is hidden. The
/// application must then not take over how that console was opened, or it would be hidden too.
fn start_through_administrator(
    root: &Path,
    app_id: &str,
    user_args: &[String],
    exe_path: std::path::PathBuf,
) -> Result<StartedApp> {
    let (console, detached) = match is_console_executable(&exe_path)? {
        true => (ConsoleWindow::Shown, None),
        false => (ConsoleWindow::Hidden, Some("--detached")),
    };
    let arguments: Vec<String> = std::iter::once("run")
        .chain(detached)
        .chain([app_id])
        .chain(user_args.iter().map(String::as_str))
        .map(quote_win32_arg)
        .collect();
    let process = rights::start_ppm_as_administrator(root, &arguments.join(" "), console)?;
    Ok(StartedApp {
        process,
        executable: exe_path,
    })
}

struct ResolvedApp {
    /// The full manifest the app resolved from; `None` for direct exe paths, which carry
    /// no manifest and therefore contribute no `global_env`. Boxed: read once per launch.
    manifests: Option<Box<AppManifests>>,
    exe_path: std::path::PathBuf,
    app_dir: std::path::PathBuf,
    env: Option<std::collections::BTreeMap<String, String>>,
    default_args: Option<Vec<String>>,
    administrator: bool,
    arch: CpuArch,
}

fn is_direct_executable_path(app_name_or_path: &str) -> bool {
    app_name_or_path.ends_with(".exe") || app_name_or_path.contains("\\") || app_name_or_path.contains('/')
}

fn resolve_executable_path(root: &Path, raw_path: &Path) -> std::path::PathBuf {
    if raw_path.is_absolute() {
        raw_path.to_path_buf()
    } else {
        root.join(raw_path)
    }
}

/// Produces the expander for the templates manifest values may use: `{root}`, `{home}`, `{arch}`.
fn expand_templates<'a>(root: &Path, home_dir: &Path, arch: CpuArch) -> impl Fn(&str) -> String + 'a {
    let root_s = root.to_string_lossy().into_owned();
    let home_s = home_dir.to_string_lossy().into_owned();
    let arch_s = arch.as_str().to_owned();
    move |value: &str| {
        value
            .replace("{root}", &root_s)
            .replace("{home}", &home_s)
            .replace("{arch}", &arch_s)
    }
}

/// Gathers `global_env` from every manifest entry. Returns pairs in manifest order;
/// later entries win key conflicts case-insensitively (deduplicated downstream).
fn collect_global_env(
    manifests: Option<&AppManifests>,
    expand: &impl Fn(&str) -> String,
) -> Vec<(String, String)> {
    let Some(manifests) = manifests else {
        return Vec::new();
    };
    manifests
        .apps
        .values()
        .filter_map(|def| def.global_env.as_ref())
        .flat_map(|global| {
            global
                .iter()
                .map(move |(key, value)| (key.clone(), expand(value)))
        })
        .collect()
}

fn resolve_managed_app(root: &Path, app_id: &str, host_arch: CpuArch) -> Result<ResolvedApp> {
    let manifests = AppList::read(root)?.manifests;
    let Some(app_def) = manifests.apps.get(app_id) else {
        bail!("No application '{app_id}' in the catalog or apps.json");
    };

    // Determine effective architecture: prefer native host arch, fallback to x64 on ARM64 if available
    let effective_arch = if app_def.is_installed_for_arch(root, host_arch) {
        host_arch
    } else if host_arch == CpuArch::Arm64 && app_def.is_installed_for_arch(root, CpuArch::X64) {
        tracing::info!(
            "[INFO] Native ARM64 binary not found for '{}'. Launching x64 version via Windows ARM64 emulation...",
            app_def.name
        );
        CpuArch::X64
    } else {
        host_arch
    };

    verify_dependencies(&manifests, app_def, root, effective_arch)?;

    let exe = app_def.executable_for_arch(root, effective_arch);
    let dir = app_def.app_dir_for_arch(root, effective_arch);

    // Detach the app's own fields before moving `manifests` into the box: `app_def`
    // borrows the manifest, so a move while borrowed would not compile.
    let app_env = app_def.env.clone();
    let app_default_args = app_def.default_args.clone();
    let administrator = app_def.administrator;

    Ok(ResolvedApp {
        manifests: Some(Box::new(manifests)),
        exe_path: exe,
        app_dir: dir,
        env: app_env,
        default_args: app_default_args,
        administrator,
        arch: effective_arch,
    })
}

fn verify_dependencies(
    manifests: &AppManifests,
    app_def: &crate::core::config::AppDefinition,
    root: &Path,
    arch: CpuArch,
) -> Result<()> {
    let Some(deps) = &app_def.dependencies else {
        return Ok(());
    };

    for dep in deps {
        let dep_def = manifests
            .apps
            .get(dep)
            .expect("invariant: AppList::read rejects undefined dependencies");
        if !dep_def.is_installed_for_arch(root, arch) {
            bail!(
                "Required dependency '{}' is not installed for [{}]. Run 'ppm install {}' first.",
                dep_def.name,
                arch.as_str(),
                dep
            );
        }
    }

    Ok(())
}

/// The first process of an application that has started.
#[derive(Debug)]
pub struct StartedApp {
    process: OwnedHandle,
    executable: std::path::PathBuf,
}

impl StartedApp {
    /// Waits for the process to end and returns its exit code.
    ///
    /// A failed wait or exit-code query must not surface as a fabricated success exit code; both
    /// are environmental failures and report with full context.
    pub fn wait(self) -> Result<ExitCode> {
        use std::os::windows::process::ExitCodeExt;
        use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
        use windows_sys::Win32::System::Threading::{GetExitCodeProcess, INFINITE, WaitForSingleObject};

        // SAFETY: waiting on and querying the live process handle this value owns.
        if unsafe { WaitForSingleObject(self.process.as_raw_handle(), INFINITE) } != WAIT_OBJECT_0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("Failed to wait for '{}'", self.executable.display()));
        }
        let mut exit_code = 0u32;
        // SAFETY: as above.
        if unsafe { GetExitCodeProcess(self.process.as_raw_handle(), &mut exit_code) } == 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("Failed to read the exit code of '{}'", self.executable.display()));
        }
        Ok(ExitCode::from_raw(exit_code))
    }
}

/// Starts `exe_path` with the engine for its machine injected.
///
/// An attached application gets this process's console, standard streams and startup settings. A
/// detached one gets none of them: they describe how *this* program was started - a window
/// opened from a shortcut carries that shortcut's name and window state - and are not the
/// application's.
///
/// # Why the process is created suspended and injected afterwards
/// Which engine build an application needs depends on the machine it runs as - an x86 tool, or
/// an x64 application emulated on an ARM64 host - and only the created process can say which.
/// Nothing of the application runs before the engine is in place, and a process that cannot be
/// injected is terminated before its first instruction: an unisolated launch would write to
/// the real registry and profile while `ppm run` reported success (ADR-006).
fn launch_injected(
    exe_path: &Path,
    work_dir: &Path,
    args: &[String],
    engine_lib_dir: &Path,
    environment: &[(String, String)],
    style: LaunchStyle,
    ordinary_user: Option<&OrdinaryUser>,
) -> Result<StartedApp> {
    use windows_sys::Win32::System::Threading::{
        CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW, CreateProcessW, GetStartupInfoW,
        PROCESS_INFORMATION, ResumeThread, STARTUPINFOW, TerminateProcess,
    };

    let mut cmd_line_str = format!("\"{}\"", exe_path.display());
    for arg in args {
        cmd_line_str.push(' ');
        cmd_line_str.push_str(&quote_win32_arg(arg));
    }
    let mut cmd_line_wide: Vec<u16> = OsStr::new(&cmd_line_str)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let work_dir_wide: Vec<u16> = work_dir
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut environment_block = to_utf16_environment_block(environment);

    // SAFETY: zeroed STARTUPINFOW/PROCESS_INFORMATION are valid initial states; every buffer
    // passed below is NUL-terminated and outlives the call.
    let mut startup: STARTUPINFOW = unsafe { std::mem::zeroed() };
    startup.cb = size_of::<STARTUPINFOW>() as u32;
    let attached = style == LaunchStyle::Attached;
    if attached {
        unsafe { GetStartupInfoW(&mut startup) };
    }
    let mut info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    // A process without a token of its own gets the one of its creator, as with CreateProcessW.
    let token = ordinary_user.map_or(std::ptr::null_mut(), OrdinaryUser::token);
    let created = unsafe {
        CreateProcessAsUserW(
            token,
            std::ptr::null(),
            cmd_line_wide.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            attached.into(),
            CREATE_UNICODE_ENVIRONMENT | CREATE_SUSPENDED,
            environment_block.as_mut_ptr().cast(),
            work_dir_wide.as_ptr(),
            &startup,
            &mut info,
        )
    };
    if created == 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("Failed to create '{}'", exe_path.display()));
    }
    // SAFETY: a successful create hands over ownership of both handles.
    let (process, thread) = unsafe {
        (
            OwnedHandle::from_raw_handle(info.hProcess),
            OwnedHandle::from_raw_handle(info.hThread),
        )
    };

    // SAFETY: the process is suspended and `process` is a full-access handle to `info.dwProcessId`;
    // CreateProcessW is the helper launcher Detours expects.
    let injected = unsafe {
        injection::inject_suspended(
            process.as_raw_handle(),
            info.dwProcessId,
            engine_lib_dir,
            CreateProcessW as *const std::ffi::c_void,
        )
    };
    let machine = match injected {
        Ok(machine) => machine,
        Err(error) => {
            // SAFETY: terminating the suspended process this function created; it never ran.
            unsafe { TerminateProcess(process.as_raw_handle(), 1) };
            return Err(error)
                .with_context(|| format!("Cannot inject the engine into '{}'", exe_path.display()));
        }
    };
    tracing::debug!("Injected the {machine} engine into '{}'", exe_path.display());

    // ResumeThread reports failure as (DWORD)-1; zero is the valid previous suspend count.
    // SAFETY: resuming the thread this function created suspended.
    if unsafe { ResumeThread(thread.as_raw_handle()) } == u32::MAX {
        let cause = std::io::Error::last_os_error();
        unsafe { TerminateProcess(process.as_raw_handle(), 1) };
        return Err(cause).with_context(|| format!("Failed to start '{}'", exe_path.display()));
    }
    Ok(StartedApp {
        process,
        executable: exe_path.to_path_buf(),
    })
}

fn quote_win32_arg(arg: &str) -> String {
    if arg.is_empty() {
        return "\"\"".to_string();
    }
    if !arg.contains([' ', '\t', '"']) {
        return arg.to_string();
    }
    let mut quoted = String::with_capacity(arg.len() + 2);
    quoted.push('"');
    let mut backslashes = 0;
    for c in arg.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                for _ in 0..backslashes * 2 + 1 {
                    quoted.push('\\');
                }
                backslashes = 0;
                quoted.push('"');
            }
            _ => {
                for _ in 0..backslashes {
                    quoted.push('\\');
                }
                backslashes = 0;
                quoted.push(c);
            }
        }
    }
    for _ in 0..backslashes * 2 {
        quoted.push('\\');
    }
    quoted.push('"');
    quoted
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::config::{
        AppDefinition, GitHubReleaseCheck, PackageConfig, PackageKind, VersionCheckConfig,
    };
    use crate::core::relpath::RelativePath;

    #[test]
    fn collect_global_env_gathers_all_entries_and_expands_templates() {
        let manifests = AppManifests {
            schema: None,
            apps: [
                (
                    "webview2".to_string(),
                    AppDefinition {
                        name: "WebView2".to_string(),
                        description: None,
                        homepage: None,
                        requires_ppm: None,
                        target_dir: RelativePath::try_from("WebView2".to_string())
                            .expect("invariant: literal is relative"),
                        executable: RelativePath::try_from("msedgewebview2.exe".to_string())
                            .expect("invariant: literal is relative"),
                        supported_arch: None,
                        default_args: None,
                        administrator: false,
                        dependencies: None,
                        env: None,
                        global_env: Some(std::collections::BTreeMap::from([(
                            "WEBVIEW2_BROWSER_EXECUTABLE_FOLDER".to_string(),
                            "{root}/Apps/{arch}/WebView2".to_string(),
                        )])),
                        version_check: VersionCheckConfig::GitHubRelease(GitHubReleaseCheck {
                            repo: "a/b".to_string(),
                            asset_pattern: None,
                        }),
                        package: PackageConfig {
                            kind: PackageKind::Zip,
                            extract_subpath: None,
                            inner_archive: None,
                        },
                        post_install: None,
                    },
                ),
                (
                    "plain-app".to_string(),
                    AppDefinition {
                        name: "Plain".to_string(),
                        description: None,
                        homepage: None,
                        requires_ppm: None,
                        target_dir: RelativePath::try_from("Plain".to_string())
                            .expect("invariant: literal is relative"),
                        executable: RelativePath::try_from("plain.exe".to_string())
                            .expect("invariant: literal is relative"),
                        supported_arch: None,
                        default_args: None,
                        administrator: false,
                        dependencies: None,
                        env: None,
                        global_env: None,
                        version_check: VersionCheckConfig::GitHubRelease(GitHubReleaseCheck {
                            repo: "a/b".to_string(),
                            asset_pattern: None,
                        }),
                        package: PackageConfig {
                            kind: PackageKind::Zip,
                            extract_subpath: None,
                            inner_archive: None,
                        },
                        post_install: None,
                    },
                ),
            ]
            .into_iter()
            .collect(),
        };

        let expand = |v: &str| v.replace("{root}", "C:/Portable").replace("{arch}", "x64");
        let collected = collect_global_env(Some(&manifests), &expand);

        // Entries without global_env contribute nothing; webview2's block expands.
        assert_eq!(
            collected,
            vec![(
                "WEBVIEW2_BROWSER_EXECUTABLE_FOLDER".to_string(),
                "C:/Portable/Apps/x64/WebView2".to_string()
            )]
        );
    }

    #[test]
    fn last_wins_dedup_shields_core_vars_and_prefers_app_env() {
        let entries = vec![
            (
                "WEBVIEW2_BROWSER_EXECUTABLE_FOLDER".to_string(),
                "global".to_string(),
            ),
            ("userprofile".to_string(), "C:/Evil".to_string()),
            ("CUSTOM".to_string(), "global-value".to_string()),
            ("custom".to_string(), "app-value".to_string()),
        ];

        let deduped = dedup_env_last_wins(entries);

        let get = |k: &str| {
            deduped
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(k))
                .map(|(_, v)| v.clone())
                .expect("key must survive dedup")
        };

        // Core vars shield (last entry wins over earlier redefinitions) ...
        assert_eq!(get("USERPROFILE"), "C:/Evil");
        // ... and the launching app's env beats global_env for the same key.
        assert_eq!(get("CUSTOM"), "app-value");
        // One entry per case-insensitive key survives.
        assert_eq!(deduped.len(), 3);
    }

    #[test]
    fn overrides_replace_inherited_keys_case_insensitively() {
        let inherited = [
            ("PATH".to_string(), "host".to_string()),
            ("KEEP".to_string(), "1".to_string()),
        ];
        let overrides = [("path".to_string(), "portable".to_string())];

        let merged = merge_child_environment(inherited.into_iter(), &overrides);

        assert_eq!(
            merged,
            vec![
                ("KEEP".to_string(), "1".to_string()),
                ("path".to_string(), "portable".to_string())
            ]
        );
    }

    #[test]
    fn the_hosts_onedrive_folders_do_not_reach_the_application() {
        let inherited = [
            ("OneDrive".to_string(), r"C:\Users\Ann\OneDrive".to_string()),
            (
                "OneDriveConsumer".to_string(),
                r"C:\Users\Ann\OneDrive".to_string(),
            ),
            ("KEEP".to_string(), "1".to_string()),
        ];

        assert_eq!(
            merge_child_environment(inherited.into_iter(), &[]),
            vec![("KEEP".to_string(), "1".to_string())]
        );
    }

    #[test]
    fn merged_output_is_case_insensitively_sorted() {
        let inherited = [
            ("b".to_string(), "1".to_string()),
            ("A".to_string(), "2".to_string()),
        ];

        let merged = merge_child_environment(inherited.into_iter(), &[]);

        assert_eq!(
            merged,
            vec![
                ("A".to_string(), "2".to_string()),
                ("b".to_string(), "1".to_string())
            ]
        );
    }

    #[test]
    fn environment_block_is_nul_terminated_per_entry_and_overall() {
        let block = to_utf16_environment_block(&[
            ("A".to_string(), "1".to_string()),
            ("B".to_string(), "2".to_string()),
        ]);

        let text: String = String::from_utf16_lossy(&block);
        assert_eq!(text, "A=1\0B=2\0\0");
    }
}
