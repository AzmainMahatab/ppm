use crate::core::app_list::AppList;
use crate::core::arch::CpuArch;
use crate::core::config::{AppDefinition, AppManifests};
use crate::core::layout::PortableLayout;
use crate::core::opens::OpenArguments;
use crate::core::profiles::{Profile, ProfileId, Profiles};
use crate::core::registered::with_registered_links;
use crate::core::wiring::{CommandName, Fallback, Offer, OpenTarget, Target, bindings};
use crate::engine::commands::{Scripts, SearchPath, own_variables, write_commands, write_openers};
use crate::engine::launcher::LaunchStyle;
use crate::engine::profiles;
use crate::engine::rights::{self, ConsoleWindow, OrdinaryUser, RUN_WITHOUT_ASKING};
use crate::engine::scripts::Script;
use crate::package::pe_info::is_console_executable;
use anyhow::{Context, Result, bail};
use command_shim::{Action, CommandTable, Handler, OpenTable, as_argument};
use portable_profile::{
    BADGE_VARIABLE, HOST_FOLDER_VARIABLES, PROFILE_DIR_VARIABLE, PROFILE_VARIABLE, PortableProfile,
    ProfileFolder, ROOT_VARIABLE,
};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::env;
use std::ffi::OsStr;
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::process::ExitCode;

/// Tells the engine which application a process belongs to.
const APP_NAME_VARIABLE: &str = "PPM_APP_NAME";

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

/// Runs an application in `profile`, or the default one, and waits for it.
pub fn run_app(
    root: &Path,
    profile: Option<&str>,
    app_name_or_path: &str,
    user_args: &[String],
    style: LaunchStyle,
) -> Result<ExitCode> {
    start_app(root, profile, app_name_or_path, user_args, style)?.wait()
}

/// Starts an application with the engine injected. It keeps running when the returned value is
/// dropped.
pub fn start_app(
    root: &Path,
    profile: Option<&str>,
    app_name_or_path: &str,
    user_args: &[String],
    style: LaunchStyle,
) -> Result<StartedApp> {
    let host_arch = CpuArch::current();
    profiles::prepare(root)?;
    let active = ActiveProfile::read(root, profile)?;
    let manifests = with_registered_links(AppList::read(root)?.manifests, &active.folder)?;

    // 1. Resolve the program
    let resolved = if is_direct_executable_path(app_name_or_path) {
        let raw_path = Path::new(app_name_or_path);
        let exe = resolve_executable_path(root, raw_path);
        ResolvedApp {
            exe_path: exe,
            env: BTreeMap::new(),
            default_args: Vec::new(),
            administrator: false,
            arch: host_arch,
        }
    } else {
        resolve_managed_app(root, &manifests, &active, app_name_or_path, host_arch)?
    };

    let ResolvedApp {
        exe_path,
        env: app_env,
        default_args,
        administrator,
        arch: run_arch,
    } = resolved;

    if !exe_path.exists() {
        bail!("There is no program at '{}'", exe_path.display());
    }

    let elevated = rights::runs_as_administrator().context("Failed to read this program's own rights")?;
    if administrator && !elevated {
        return start_through_administrator(root, &active.id, app_name_or_path, user_args, exe_path);
    }

    // 2. Set up the portable user profile
    let home = active.folder.home();
    let system = active.folder.system();
    for folder in PortableProfile::new(&home).folders().iter().chain([&system]) {
        fs::create_dir_all(folder)
            .with_context(|| format!("Failed to create profile folder '{}'", folder.display()))?;
    }
    let ordinary_user = match elevated && !administrator {
        true => {
            let user = OrdinaryUser::from_own_rights().context("Failed to give up administrator rights")?;
            user.verify_can_write(&system, root)?;
            Some(user)
        }
        false => None,
    };

    let offers = ProfileOffers {
        root,
        manifests: &manifests,
        active: &active,
        host: host_arch,
    };
    offers.write()?;
    let templates = Templates::new(root, &active.folder, run_arch);
    let mut overrides = Vec::new();
    if !administrator {
        let (name, value) = RUN_WITHOUT_ASKING;
        overrides.push((name.to_string(), value.to_string()));
    }
    overrides.extend(application_variables(
        root,
        &manifests,
        &active,
        &app_env,
        app_name_or_path,
        &templates,
    )?);
    let child_environment = build_child_environment(&dedup_env_last_wins(overrides));

    // 3. Prepare arguments
    let mut final_args: Vec<String> = default_args
        .iter()
        .map(|argument| templates.expand(argument))
        .collect();
    final_args.extend(user_args.to_vec());

    // 4. Launch with the engine for the application's machine injected
    let engine_lib_dir = PortableLayout::new(root).engine_lib_dir();
    launch_injected(
        &exe_path,
        &final_args,
        &engine_lib_dir,
        &child_environment,
        style,
        ordinary_user.as_ref(),
    )
    .with_context(|| format!("Refusing to launch '{app_name_or_path}' without isolation"))
}

/// The profile an application is started in.
struct ActiveProfile {
    id: ProfileId,
    profile: Profile,
    folder: ProfileFolder,
}

impl ActiveProfile {
    fn read(root: &Path, id: Option<&str>) -> Result<Self> {
        let profiles = Profiles::read(root)?;
        let (id, profile) = profiles.select(id)?;
        Ok(Self {
            id: id.clone(),
            profile: profile.clone(),
            folder: PortableLayout::new(root).profile(id.as_str()),
        })
    }
}

/// What the applications of a profile offer each other, with the programs behind it.
struct ProfileOffers<'a> {
    root: &'a Path,
    manifests: &'a AppManifests,
    active: &'a ActiveProfile,
    host: CpuArch,
}

/// An installed application that answers for its profile.
struct Provider<'a> {
    app: &'a AppDefinition,
    arch: CpuArch,
}

#[derive(Default)]
struct Commands {
    programs: CommandTable,
    scripts: Scripts,
}

struct Openers {
    table: OpenTable,
    /// The commands `table` starts, one for each application and named after it.
    programs: CommandTable,
}

impl ProfileOffers<'_> {
    fn provider(&self, id: &str) -> Option<Provider<'_>> {
        let app = self.manifests.apps.get(id)?;
        let arch = app.installed_arch_for(self.root, self.host)?;
        Some(Provider { app, arch })
    }

    /// Brings the profile's commands, and what opens its links and files, up to date.
    ///
    /// # Why a lock
    /// Applications of a profile are often started in the same moment, as when Windows signs in.
    /// Each start would replace files another one is replacing, and fail.
    fn write(&self) -> Result<()> {
        let path = self.active.folder.system().join("offers.lock");
        let lock = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .with_context(|| format!("Failed to open '{}'", path.display()))?;
        // Held until the file is closed at the end of this function.
        lock.lock()
            .with_context(|| format!("Failed to lock '{}'", path.display()))?;
        let commands = self.commands()?;
        write_commands(
            &self.active.folder.commands(),
            &commands.programs,
            &commands.scripts,
        )?;
        let openers = self.openers()?;
        write_openers(&self.active.folder.openers(), &openers.table, &openers.programs)
    }

    fn is_installed(&self, app: &AppDefinition) -> bool {
        app.installed_arch_for(self.root, self.host).is_some()
    }

    /// What each command of the profile does.
    fn commands(&self) -> Result<Commands> {
        let mut commands = Commands::default();
        for (command, binding) in
            bindings::<CommandName>(&self.active.profile, self.manifests, |app| self.is_installed(app))
        {
            let action = match binding.target {
                // Without a program of its own the name leads to the PC's.
                Target::Host => continue,
                Target::Nobody => Action::Refuse(self.turned_off()),
                Target::App(id) => {
                    let found = self.provider(id).and_then(|provider| {
                        let program = provider.app.provides.commands.get(command)?;
                        let folder = provider.app.app_dir_for_arch(self.root, provider.arch);
                        Some((folder.join(program.path()), program.is_script(), provider))
                    });
                    match found.filter(|(program, ..)| program.is_file()) {
                        None => Action::Refuse(self.not_found(id)),
                        Some((program, false, provider)) => Action::Start {
                            env: self.variables(id, &provider)?,
                            program,
                        },
                        Some((program, true, provider)) => {
                            match Script::calling(&program, &self.variables(id, &provider)?, self.root) {
                                Err(reason) => Action::Refuse(reason),
                                Ok(script) => {
                                    commands.scripts.insert(command.as_str().to_string(), script);
                                    continue;
                                }
                            }
                        }
                    }
                }
            };
            commands.programs.0.insert(command.as_str().to_string(), action);
        }
        Ok(commands)
    }

    /// Who opens which links and files.
    fn openers(&self) -> Result<Openers> {
        let mut programs = BTreeMap::new();
        let mut targets = BTreeMap::new();
        for (target, binding) in
            bindings::<OpenTarget>(&self.active.profile, self.manifests, |app| self.is_installed(app))
        {
            let handler = match binding.target {
                Target::Host => Handler::Host,
                Target::Nobody => Handler::Refuse(self.turned_off()),
                Target::App(id) => {
                    let found = self.provider(id).and_then(|provider| {
                        let arguments = provider.app.provides.opens.arguments(target)?;
                        let program = provider.app.executable_for_arch(self.root, provider.arch)?;
                        let arguments = self.opening_arguments(&provider, arguments);
                        program.is_file().then_some((program, arguments, provider))
                    });
                    match found {
                        None => Handler::Refuse(self.not_found(id)),
                        Some((program, arguments, provider)) => {
                            // Windows ignores the case of file names, and so does the program that is copied.
                            let name = id.to_lowercase();
                            let env = self.variables(id, &provider)?;
                            programs.insert(name.clone(), Action::Start { program, env });
                            Handler::Start {
                                program: self.active.folder.openers().join(format!("{name}.exe")),
                                arguments,
                            }
                        }
                    }
                }
            };
            targets.insert(target.as_str().to_string(), handler);
        }
        Ok(Openers {
            table: OpenTable {
                targets,
                is_strict: self.active.profile.wiring.fallback == Fallback::None,
            },
            programs: CommandTable(programs),
        })
    }

    /// What the caller's variables are changed to for a command or opener of `provider`.
    fn variables(&self, id: &str, provider: &Provider<'_>) -> Result<BTreeMap<String, String>> {
        let templates = Templates::new(self.root, &self.active.folder, provider.arch);
        let env = provider.app.env.clone().unwrap_or_default();
        let all = application_variables(self.root, self.manifests, self.active, &env, id, &templates)?;
        Ok(own_variables(all, &env, APP_NAME_VARIABLE))
    }

    /// All arguments an application opens something with: its own ones, then those for the target.
    fn opening_arguments(&self, provider: &Provider<'_>, arguments: &OpenArguments) -> Vec<String> {
        let templates = Templates::new(self.root, &self.active.folder, provider.arch);
        let default = provider.app.default_args.iter().flatten();
        default
            .chain(arguments.iter())
            .map(|argument| templates.expand(argument))
            .collect()
    }

    fn turned_off(&self) -> String {
        format!("is turned off in the profile '{}'", self.active.id)
    }

    fn not_found(&self, id: &str) -> String {
        let profile = &self.active.id;
        format!(
            "comes from '{id}' in the profile '{profile}', where it was not found. 'ppm install -p {profile} {id}' \
             may bring it back, and 'ppm validate' tells whether it is chosen by mistake"
        )
    }
}

/// The variables an application is started with, each once, with a `PATH` that begins with the
/// profile's commands.
fn application_variables(
    root: &Path,
    manifests: &AppManifests,
    active: &ActiveProfile,
    app_env: &BTreeMap<String, String>,
    app_name: &str,
    templates: &Templates,
) -> Result<Vec<(String, String)>> {
    let mut variables = dedup_env_last_wins(launch_environment(
        root, manifests, active, app_env, app_name, templates,
    ));
    let is_path = |name: &str| name.eq_ignore_ascii_case("PATH");
    let configured = variables
        .iter()
        .find(|(name, _)| is_path(name))
        .map(|(_, value)| value.clone());
    variables.retain(|(name, _)| !is_path(name));

    let commands = active.folder.commands();
    let windows = env::var_os("SystemRoot").context("The variable SystemRoot is missing")?;
    let path = SearchPath {
        commands: &commands,
        profiles: &PortableLayout::new(root).profiles_dir(),
        windows: Path::new(&windows),
        fallback: active.profile.wiring.fallback,
    }
    .value(configured.as_deref(), &env::var_os("PATH").unwrap_or_default())?;
    variables.push(("Path".to_string(), path.to_string_lossy().into_owned()));
    Ok(variables)
}

/// The variables an application is given. Where a name occurs twice, the later one counts.
///
/// Highest precedence wins:
///   1. Portable core variables: the user profile's, the root's, the profile's and the
///      application's name. They *are* the isolation boundary, and one redefined by a
///      configuration file would silently break it.
///   2. The profile's `env`: the user's choice for this profile.
///   3. The application's `env`.
///   4. `global_env` of what the profile uses, so that an engine entry (e.g. webview2) provides
///      its variables from its own block.
fn launch_environment(
    root: &Path,
    manifests: &AppManifests,
    active: &ActiveProfile,
    app_env: &BTreeMap<String, String>,
    app_name: &str,
    templates: &Templates,
) -> Vec<(String, String)> {
    let expanded = |env: &BTreeMap<String, String>| {
        env.iter()
            .map(|(key, value)| (key.clone(), templates.expand(value)))
            .collect::<Vec<_>>()
    };
    let used = manifests.with_dependencies(&active.profile.apps);
    let global = manifests
        .apps
        .iter()
        .filter(|(id, _)| used.contains(id.as_str()))
        .filter_map(|(_, app)| app.global_env.as_ref());

    // Lowest to highest: the last occurrence of a name counts.
    let mut variables: Vec<(String, String)> = global.flat_map(expanded).collect();
    variables.extend(expanded(app_env));
    variables.extend(expanded(&active.profile.env));
    let home = active.folder.home();
    let badge = active
        .profile
        .badge
        .as_ref()
        .map_or_else(portable_profile::Badge::default, |badge| badge.resolve(root));
    let core = PortableProfile::new(&home).variables().into_iter().chain([
        (ROOT_VARIABLE, root.to_string_lossy().into_owned()),
        (PROFILE_VARIABLE, active.id.to_string()),
        (BADGE_VARIABLE, badge.to_value()),
        (
            PROFILE_DIR_VARIABLE,
            active.folder.path().to_string_lossy().into_owned(),
        ),
        // Intention: Identify the isolated app to the redirector so the child's process
        // identity (AUMID) is derived dynamically - see redirector shell::init_hooks.
        (APP_NAME_VARIABLE, app_name.to_string()),
    ]);
    variables.extend(core.map(|(name, value)| (name.to_string(), value)));
    variables
}

/// Hands the start over to a `ppm` that runs as administrator.
///
/// A windowed application needs no console, so the one Windows makes for that `ppm` is hidden. The
/// application must then not take over how that console was opened, or it would be hidden too.
fn start_through_administrator(
    root: &Path,
    profile: &ProfileId,
    app_id: &str,
    user_args: &[String],
    exe_path: std::path::PathBuf,
) -> Result<StartedApp> {
    let (console, detached) = match is_console_executable(&exe_path)? {
        true => (ConsoleWindow::Shown, None),
        false => (ConsoleWindow::Hidden, Some("--detached")),
    };
    let arguments: Vec<String> = ["run", "--profile", profile.as_str()]
        .into_iter()
        .chain(detached)
        .chain([app_id])
        .chain(user_args.iter().map(String::as_str))
        .map(as_argument)
        .collect();
    let process = rights::start_ppm_as_administrator(root, &arguments.join(" "), console)?;
    Ok(StartedApp {
        process,
        executable: exe_path,
    })
}

struct ResolvedApp {
    exe_path: std::path::PathBuf,
    env: BTreeMap<String, String>,
    default_args: Vec<String>,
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

/// The templates a configured value may use, with what they stand for.
struct Templates([(&'static str, String); 4]);

impl Templates {
    fn new(root: &Path, profile: &ProfileFolder, arch: CpuArch) -> Self {
        let text = |path: &Path| path.to_string_lossy().into_owned();
        Self([
            ("{root}", text(root)),
            ("{profile}", text(profile.path())),
            ("{home}", text(&profile.home())),
            ("{arch}", arch.as_str().to_string()),
        ])
    }

    fn expand(&self, value: &str) -> String {
        self.0
            .iter()
            .fold(value.to_string(), |text, (template, replacement)| {
                text.replace(template, replacement)
            })
    }
}

fn resolve_managed_app(
    root: &Path,
    manifests: &AppManifests,
    active: &ActiveProfile,
    app_id: &str,
    host_arch: CpuArch,
) -> Result<ResolvedApp> {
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

    let Some(exe_path) = app_def.executable_for_arch(root, effective_arch) else {
        bail!(
            "'{}' cannot be started: it only comes along with the applications that need it",
            app_def.name
        );
    };
    if !exe_path.exists() {
        bail!(
            "Target binary does not exist at '{}' for architecture [{}]. Run 'ppm install {app_id}' first.",
            exe_path.display(),
            effective_arch.as_str()
        );
    }
    if !active.profile.uses(app_id) {
        bail!(
            "'{}' is not in the profile '{}'. Run 'ppm install -p {} {app_id}', or add \"{app_id}\" to the \
             profile's \"apps\" in .ppm/profiles.json",
            app_def.name,
            active.id,
            active.id
        );
    }
    verify_dependencies(manifests, app_def, root, effective_arch)?;

    Ok(ResolvedApp {
        exe_path,
        env: app_def.env.clone().unwrap_or_default(),
        default_args: app_def.default_args.clone().unwrap_or_default(),
        administrator: app_def.administrator,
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
/// It starts in the folder of its program, as from a shortcut Windows makes: some applications
/// look for their files from there.
/// Ex: OBS Studio's `bin/64bit/obs64.exe` reads `../../data`.
///
/// # Why the process is created suspended and injected afterwards
/// Which engine build an application needs depends on the machine it runs as - an x86 tool, or
/// an x64 application emulated on an ARM64 host - and only the created process can say which.
/// Nothing of the application runs before the engine is in place, and a process that cannot be
/// injected is terminated before its first instruction: an unisolated launch would write to
/// the real registry and profile while `ppm run` reported success (ADR-006).
fn launch_injected(
    exe_path: &Path,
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
        cmd_line_str.push_str(&as_argument(arg));
    }
    let mut cmd_line_wide: Vec<u16> = OsStr::new(&cmd_line_str)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let program_folder = exe_path
        .parent()
        .with_context(|| format!("'{}' is not the path of a program", exe_path.display()))?;
    let work_dir_wide: Vec<u16> = program_folder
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// SPEC 3.4, with one variable set at every level and one at each pair of neighbours.
    #[test]
    fn variables_follow_the_documented_precedence() {
        let entry = |extra: serde_json::Value| {
            let mut entry = json!({
                "name": "N", "target_dir": "D",
                "version_check": {"type": "github_release", "repo": "o/r"}, "package": {"type": "zip"}
            });
            entry
                .as_object_mut()
                .expect("object")
                .extend(extra.as_object().expect("object").clone());
            entry
        };
        let manifests: AppManifests = serde_json::from_value(json!({"apps": {
            "app": entry(json!({"executable": "app.exe", "dependencies": ["framework"]})),
            "framework": entry(json!({"dependencies": ["engine"]})),
            "engine": entry(json!({"global_env": {
                "ENGINE": "{root}/Apps/{arch}/Engine", "GLOBAL_OR_APP": "global", "userprofile": "global"
            }})),
            // No application of the profile needs it.
            "unused": entry(json!({"global_env": {"UNUSED": "1"}}))
        }}))
        .expect("apps");
        let profile: Profile = serde_json::from_value(json!({
            "apps": ["app"],
            "env": {"APP_OR_PROFILE": "{profile}/x", "PPM_PROFILE_DIR": "profile", "NOTES": "{home}/Notes"}
        }))
        .expect("profile");
        let folder = ProfileFolder::new(r"E:\P\Profiles\work".into());
        let templates = Templates::new(Path::new(r"E:\P"), &folder, CpuArch::X64);
        let active = ActiveProfile {
            id: "work".to_string().try_into().expect("id"),
            profile,
            folder,
        };
        let app_env = [
            ("GLOBAL_OR_APP", "app"),
            ("APP_OR_PROFILE", "app"),
            // The published WebView2 entry names a folder all profiles would share.
            ("WEBVIEW2_USER_DATA_FOLDER", "{root}/Home/AppData/WebViewData"),
        ]
        .map(|(name, value)| (name.to_string(), value.to_string()))
        .into();

        let variables = dedup_env_last_wins(launch_environment(
            Path::new(r"E:\P"),
            &manifests,
            &active,
            &app_env,
            "app",
            &templates,
        ));

        let value = |name: &str| {
            let mut found = variables.iter().filter(|(key, _)| key.eq_ignore_ascii_case(name));
            let value = found.next().map(|(_, value)| value.as_str());
            assert!(found.next().is_none(), "{name} is set twice");
            value
        };
        for (name, expected) in [
            ("ENGINE", Some(r"E:\P/Apps/x64/Engine")),
            ("GLOBAL_OR_APP", Some("app")),
            ("APP_OR_PROFILE", Some(r"E:\P\Profiles\work/x")),
            ("NOTES", Some(r"E:\P\Profiles\work\Home/Notes")),
            ("USERPROFILE", Some(r"E:\P\Profiles\work\Home")),
            ("PPM_ROOT", Some(r"E:\P")),
            ("PPM_PROFILE", Some("work")),
            ("PPM_PROFILE_DIR", Some(r"E:\P\Profiles\work")),
            ("PPM_APP_NAME", Some("app")),
            (
                "WEBVIEW2_USER_DATA_FOLDER",
                Some(r"E:\P\Profiles\work\Home\AppData\WebViewData"),
            ),
            ("UNUSED", None),
        ] {
            assert_eq!(value(name), expected, "{name}");
        }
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
