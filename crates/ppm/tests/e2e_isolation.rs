use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, Instant};

#[cfg(windows)]
#[path = "e2e_support/host_registry.rs"]
mod host_registry;
#[cfg(windows)]
#[path = "e2e_support/host_secret.rs"]
mod host_secret;

const SINGLE_PROBE_MANIFEST: &str = r#"{
        "$schema": "./apps.schema.json",
        "apps": {
            "test-probe": {
                "name": "Isolation Test Probe",
                "target_dir": "TestProbe",
                "executable": "test-probe.exe",
                "version_check": {
                    "type": "github_release",
                    "repo": "owner/repo"
                },
                "package": {
                    "type": "zip"
                },
                "global_env": {
                    "PPM_TEST_GLOBAL_ENV": "{root}/injected-by-global-env"
                },
                "env": {
                    "PPM_TEST_PEER_PROBE": "{root}/Apps/{arch}/TestProbe/test-probe-x86.exe"
                }
            },
            "test-probe-x86": {
                "name": "Isolation Test Probe (x86)",
                "target_dir": "TestProbe",
                "executable": "test-probe-x86.exe",
                "version_check": {
                    "type": "github_release",
                    "repo": "owner/repo"
                },
                "package": {
                    "type": "zip"
                },
                "env": {
                    "PPM_TEST_PEER_PROBE": "{root}/Apps/{arch}/TestProbe/test-probe.exe"
                }
            }
        }
    }"#;

#[cfg(windows)]
struct TestEnvironment {
    // Held for its Drop: the temporary directory the root lives in is removed with it.
    _temp_dir: tempfile::TempDir,
    root: PathBuf,
    ppm_exe: PathBuf,
    test_probe_exe: PathBuf,
    x86_probe_exe: PathBuf,
    arch: &'static str,
}

#[cfg(windows)]
impl TestEnvironment {
    fn new() -> Self {
        Self::with_root_name("root")
    }

    /// An initialized portable root in a fresh temporary directory, in a folder named `root_name`.
    fn with_root_name(root_name: &str) -> Self {
        let temp_dir = tempfile::tempdir().expect("Failed to create tempdir");
        let root_path = temp_dir.path().join(root_name);
        fs::create_dir(&root_path).expect("Failed to create the root folder");
        let root = root_path.as_path();

        // Intention: Resolve product binary and probe artifact purely through Cargo's build graph.
        // Why: The probe ships as a bin-artifact dev-dependency (`artifact = "bin"`, gated by the
        //      `[unstable] bindeps` opt-in on the toolchain pinned in rust-toolchain.toml). Cargo
        //      compiles it whenever test targets are built and exports the absolute artifact path as
        //      CARGO_BIN_FILE_TEST_PROBE_test-probe. Dev-dependencies are structurally absent from
        //      release graphs: no feature flags, no membership carve-outs, no runtime bootstrap.
        let ppm_exe = PathBuf::from(env!("CARGO_BIN_EXE_ppm"));
        let test_probe_exe = PathBuf::from(env!("CARGO_BIN_FILE_TEST_PROBE_test-probe"));

        // Copy ppm.exe to root
        fs::copy(&ppm_exe, root.join("ppm.exe")).expect("Failed to copy ppm.exe to test root");

        // PPM_ROOT pins root resolution even if the host exports one.
        let status = Command::new(root.join("ppm.exe"))
            .arg("init")
            .current_dir(root)
            .env("PPM_ROOT", root)
            .status()
            .expect("Failed to run ppm init");
        assert!(status.success(), "ppm init should succeed");

        let arch = if cfg!(target_arch = "aarch64") {
            "arm64"
        } else {
            "x64"
        };

        Self {
            root: root_path.clone(),
            _temp_dir: temp_dir,
            ppm_exe,
            test_probe_exe,
            x86_probe_exe: PathBuf::from(probe_x86::PROBE_EXE),
            arch,
        }
    }

    fn root(&self) -> &Path {
        &self.root
    }

    fn deploy_binary(&self, target_dir_name: &str, exe_name: &str) -> PathBuf {
        let dest_dir = self.root().join("Apps").join(self.arch).join(target_dir_name);
        fs::create_dir_all(&dest_dir).expect("Failed to create app dir");
        let dest_exe = dest_dir.join(exe_name);
        fs::copy(&self.test_probe_exe, &dest_exe).expect("Failed to copy probe binary");
        dest_exe
    }

    /// Deploys the probe and its x86 build side by side, as the manifest's peer paths expect.
    fn deploy_probe_pair(&self) {
        let native = self.deploy_binary("TestProbe", "test-probe.exe");
        fs::copy(&self.x86_probe_exe, native.with_file_name("test-probe-x86.exe"))
            .expect("Failed to copy the x86 probe binary");
    }

    /// Deploys the x64 build of the probe, with its x86 peer, as the only installation: with no
    /// ARM64 build present, `ppm run` takes its emulation fallback and launches the x64 one.
    #[cfg(target_arch = "aarch64")]
    fn deploy_emulated_x64_probe_pair(&self) {
        let dest_dir = self.root().join("Apps").join("x64").join("TestProbe");
        fs::create_dir_all(&dest_dir).expect("Failed to create the x64 app dir");
        fs::copy(probe_x64::PROBE_EXE, dest_dir.join("test-probe.exe"))
            .expect("Failed to copy the x64 probe binary");
        fs::copy(&self.x86_probe_exe, dest_dir.join("test-probe-x86.exe"))
            .expect("Failed to copy the x86 probe binary");
    }

    /// # Panics
    /// The program runs longer than a hang allows. It is ended with its children, and what it and the
    /// engine said is printed.
    fn output_within_limit(&self, mut command: Command, app: &str) -> Output {
        // Why: the slowest healthy run takes about 15 seconds on a shared machine.
        const LIMIT: Duration = Duration::from_secs(90);
        let said = |stream: &str| self.root().join(format!("{app}.{stream}.txt"));
        let write_to = |stream: &str| fs::File::create(said(stream)).expect("create an output file");
        let mut child = command
            .stdout(write_to("stdout"))
            .stderr(write_to("stderr"))
            .spawn()
            .unwrap_or_else(|error| panic!("Failed to run ppm run {app}: {error}"));
        let started = Instant::now();
        let status = loop {
            if let Some(status) = child.try_wait().expect("wait for ppm") {
                break Some(status);
            }
            if started.elapsed() > LIMIT {
                break None;
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        let read = |stream: &str| fs::read(said(stream)).expect("read an output file");
        if let Some(status) = status {
            return Output {
                status,
                stdout: read("stdout"),
                stderr: read("stderr"),
            };
        }
        let ended = Command::new("taskkill")
            .args(["/T", "/F", "/PID", &child.id().to_string()])
            .output();
        println!("ending the hung run: {ended:?}");
        for log in fs::read_dir(self.root().join(".ppm").join("logs")).expect("the engine's logs") {
            let log = log.expect("a log file").path();
            println!(
                "== {}\n{}",
                log.display(),
                String::from_utf8_lossy(&fs::read(&log).unwrap_or_default())
            );
        }
        panic!(
            "ppm run {app} hung.\nStdout: {}\nStderr: {}",
            String::from_utf8_lossy(&read("stdout")),
            String::from_utf8_lossy(&read("stderr"))
        );
    }

    /// Runs `app` through `ppm run` with its registry suite pointed at a freshly seeded host
    /// tree, and asserts afterwards that the run left the real tree exactly as seeded.
    fn run_probe(&self, app: &str) -> Output {
        let host_keys = host_registry::SeededProbeRoot::seed(app);
        fs::write(
            self.root().join("host-secret.bin"),
            host_secret::protect(b"saved sign-in"),
        )
        .expect("host-secret.bin");
        let run = host_keys.path().rsplit('\\').next().unwrap_or_default();
        let user_key = host_secret::UserKey::make(format!("PPMTestProbe-User-{run}"));
        let mut command = Command::new(self.root().join("ppm.exe"));
        command
            .args(["run", app])
            .current_dir(self.root())
            .env("PPM_ROOT", self.root())
            .env("PPM_TEST_REGISTRY_ROOT", host_keys.path());
        let output = self.output_within_limit(command, app);
        // Why: a probe that crashes says nothing itself; its exit code names the reason.
        println!(
            "ppm run {app}: {}\n{}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        host_keys.assert_untouched();
        user_key.assert_untouched();
        let on_host = |key: &str| host_secret::take_key(&format!("PPMTestProbe-{key}-{run}"));
        let certificates = ["Certificate", "Bound"].map(on_host);
        let left = ["Identity", "Deleted", "Removed"].map(on_host);
        assert_eq!(left, [false; 3], "the application's saved keys are on the host");
        if output.status.success() {
            assert_eq!(
                certificates, [true; 2],
                "Windows looks on the host for the keys of the application's certificates"
            );
        }
        output
    }

    /// Writes the root's applications, and one profile that uses every one of them.
    fn write_manifest(&self, apps_json: &str) {
        fs::write(self.root().join(".ppm").join("apps.json"), apps_json).expect("Failed to write apps.json");
        let manifest: serde_json::Value = serde_json::from_str(apps_json).expect("the manifest is JSON");
        let ids: Vec<&String> = manifest["apps"].as_object().expect("apps").keys().collect();
        self.write_profiles(&serde_json::json!({ "profiles": { "default": { "apps": ids } } }));
    }

    fn write_profiles(&self, profiles: &serde_json::Value) {
        fs::write(
            self.root().join(".ppm").join("profiles.json"),
            profiles.to_string(),
        )
        .expect("Failed to write profiles.json");
    }

    /// The folder of a profile.
    fn profile(&self, id: &str) -> PathBuf {
        self.root().join("Profiles").join(id)
    }
}

#[test]
#[cfg(windows)]
fn test_e2e_isolation_with_probe() {
    let env = TestEnvironment::new();
    env.deploy_probe_pair();
    let apps_json = SINGLE_PROBE_MANIFEST;
    env.write_manifest(apps_json);

    let output = env.run_probe("test-probe");

    let stdout_str = String::from_utf8_lossy(&output.stdout);
    let stderr_str = String::from_utf8_lossy(&output.stderr);
    println!("=== STDOUT ===\n{stdout_str}");
    println!("=== STDERR ===\n{stderr_str}");

    assert!(
        output.status.success(),
        "ppm run test-probe must succeed with exit code 0. Stderr: {stderr_str}"
    );

    // The hive is an append-only journal: one record per intercepted mutation, so the probe's
    // registry writes must be durable in it rather than in a rewritten snapshot file.
    let reg_journal = env.profile("default").join("system").join("registry.jsonl");
    assert!(
        reg_journal.is_file(),
        "registry.jsonl should exist in the profile"
    );
    let reg_content = fs::read_to_string(&reg_journal).unwrap();
    assert!(
        reg_content.contains("PPMTESTPROBE") || reg_content.contains("PPMTestProbe"),
        "the registry journal must contain the intercepted keys"
    );
    // Every record is one line of JSON; a torn or concatenated record would break replay.
    for (index, line) in reg_content.lines().filter(|l| !l.trim().is_empty()).enumerate() {
        serde_json::from_str::<serde_json::Value>(line)
            .unwrap_or_else(|e| panic!("registry journal record {index} is not valid JSON: {e}"));
    }

    // Windows makes this folder for every user, so applications write into it without looking.
    let start_menu = env
        .profile("default")
        .join(r"Home\AppData\Roaming\Microsoft\Windows\Start Menu\Programs");
    assert!(start_menu.is_dir(), "the portable profile must have a Start menu");

    let keys = fs::read_to_string(env.profile("default").join("system").join("keys.json"))
        .expect("the application's keys are in the portable root");
    assert!(keys.contains("PPMTestProbe-Identity") && !keys.contains("PPMTestProbe-Deleted"));

    let portable = fs::read(env.root().join("portable-secret.bin")).expect("the probe wrote its secret");
    assert!(
        !host_secret::can_open(&portable),
        "a secret Windows can open is tied to this PC and lost on the next one"
    );

    let cred_json = env.profile("default").join("system").join("credentials.json");
    assert!(
        cred_json.is_file(),
        "credentials.json should exist in the profile"
    );
    for old in [".ppm/system", "Home"] {
        assert!(
            !env.root().join(old).exists(),
            "'{old}' would be shared by all profiles"
        );
    }

    // Boundary verification guard: the probe must have exercised and passed the process
    // identity boundary; a silent AUMID regression can no longer pass the suite.
    assert!(
        stdout_str.contains("Process Identity Boundary"),
        "Probe must verify the process identity boundary contract. Stdout: {stdout_str}"
    );
}

/// The fixture applications, deployed into one folder with a manifest entry each.
#[cfg(windows)]
struct FixtureApplications {
    env: TestEnvironment,
    folder: PathBuf,
}

#[cfg(windows)]
impl FixtureApplications {
    const WINDOWED: &str = "windowed-app";
    const DEMANDING: &str = "demanding-app";
    const ANY_PROCESSOR: &str = "any-processor-app";

    fn new(administrator: bool) -> Self {
        let env = TestEnvironment::new();
        let folder = env.root().join("Apps").join(env.arch).join("Fixtures");
        fs::create_dir_all(&folder).expect("Failed to create the fixtures' folder");
        for (name, program) in [
            (Self::WINDOWED, env!("CARGO_BIN_FILE_TEST_PROBE_windowed-app")),
            (Self::DEMANDING, env!("CARGO_BIN_FILE_TEST_PROBE_demanding-app")),
        ] {
            fs::copy(program, folder.join(name).with_extension("exe")).expect("Failed to copy a fixture");
        }
        compile_for_any_processor(&folder.join(Self::ANY_PROCESSOR).with_extension("exe"));
        let entry = |name: &str| {
            format!(
                r#""{name}": {{
                    "name": "{name}", "target_dir": "Fixtures", "executable": "{name}.exe",
                    "administrator": {administrator},
                    "version_check": {{ "type": "github_release", "repo": "owner/repo" }},
                    "package": {{ "type": "zip" }}
                }}"#
            )
        };
        env.write_manifest(&format!(
            r#"{{ "apps": {{ {}, {}, {} }} }}"#,
            entry(Self::WINDOWED),
            entry(Self::DEMANDING),
            entry(Self::ANY_PROCESSOR)
        ));
        Self { env, folder }
    }

    /// Runs `app` and returns what `reporter`, itself or a program it starts, reported.
    fn report_of(&self, reporter: &str, app: &str, arguments: &[&str]) -> String {
        let output = self.run(app, arguments);
        // 7 is the fixtures' own exit code.
        assert_eq!(
            output.status.code(),
            Some(7),
            "{app}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        fs::read_to_string(self.report_file(reporter)).expect("the fixture's report")
    }

    fn report_file(&self, reporter: &str) -> PathBuf {
        self.env
            .profile("default")
            .join("Home")
            .join(reporter)
            .with_extension("txt")
    }

    fn run(&self, app: &str, arguments: &[&str]) -> Output {
        let mut command = Command::new(self.env.root().join("ppm.exe"));
        command
            .args(["run", app])
            .args(arguments)
            .current_dir(self.env.root())
            .env("PPM_ROOT", self.env.root());
        self.env.output_within_limit(command, app)
    }
}

/// Windows stops the other threads of a process that ends, also one that holds a lock of the engine.
#[test]
#[cfg(windows)]
fn an_application_ends_while_its_threads_use_the_registry() {
    let fixtures = FixtureApplications::new(false);
    let output = fixtures.run(FixtureApplications::WINDOWED, &["--end-busy"]);
    assert_eq!(
        output.status.code(),
        Some(7),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Builds the .NET fixture with the compiler every Windows has.
#[cfg(windows)]
fn compile_for_any_processor(program: &Path) {
    let windows = PathBuf::from(std::env::var_os("WINDIR").expect("WINDIR"));
    let sources = Path::new(env!("CARGO_MANIFEST_DIR")).join("../test-probe/dotnet");
    let mut target = std::ffi::OsString::from("/out:");
    target.push(program);
    let output = Command::new(windows.join(r"Microsoft.NET\Framework\v4.0.30319\csc.exe"))
        .args(["/nologo", "/platform:anycpu"])
        .arg(target)
        .arg("any-processor-app.cs")
        .current_dir(sources)
        .output()
        .expect("Failed to start the .NET compiler");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
}

/// On ARM64 Windows runs such a program as an emulated x64 process, started by an ARM64 `ppm`.
#[test]
#[cfg(windows)]
fn a_dotnet_application_for_any_processor_runs_isolated() {
    let app = FixtureApplications::ANY_PROCESSOR;
    assert_eq!(
        FixtureApplications::new(false).report_of(app, app, &["one", "two three"]),
        "administrator=false engine=true arguments=one|two three"
    );
}

/// Two profiles share the installed program and nothing it saves.
#[test]
#[cfg(windows)]
fn each_profile_keeps_what_its_applications_save_to_itself() {
    let fixtures = FixtureApplications::new(false);
    let app = FixtureApplications::WINDOWED;
    let report = |id: &str| {
        fixtures
            .env
            .profile(id)
            .join("Home")
            .join(app)
            .with_extension("txt")
    };
    let run_in = |id: &str| {
        fixtures.env.write_profiles(&serde_json::json!({
            "default": id,
            "profiles": {"work": {"apps": [app]}, "personal": {"apps": [app]}, "empty": {"apps": []}}
        }));
        fixtures.run(app, &[id])
    };

    assert_eq!(run_in("work").status.code(), Some(7));
    assert!(report("work").is_file() && !fixtures.env.profile("personal").exists());

    assert_eq!(run_in("personal").status.code(), Some(7));
    for id in ["work", "personal"] {
        let report = fs::read_to_string(report(id)).expect("the fixture's report");
        assert!(report.ends_with(&format!("arguments={id}")), "{id}: {report}");
    }

    let refused = run_in("empty");
    let message = String::from_utf8_lossy(&refused.stderr);
    assert!(
        !refused.status.success() && message.contains("not in the profile 'empty'"),
        "{message}"
    );
    assert!(!report("empty").exists(), "it was started");
}

/// All profiles run the same files, so what runs where has to come from the processes themselves.
#[test]
#[cfg(windows)]
fn an_application_runs_in_two_profiles_at_once_and_each_is_told_apart() {
    use ppm::engine::running::RunningApps;

    /// Ends the application, which outlives the `ppm` that started it, also when the test fails.
    struct Running(std::process::Child);
    impl Drop for Running {
        fn drop(&mut self) {
            let id = self.0.id().to_string();
            let ended = Command::new("taskkill").args(["/T", "/F", "/PID", &id]).output();
            println!("ending ppm {id} and what it started: {ended:?}");
            println!("{:?}", self.0.wait());
        }
    }

    const LIMIT: Duration = Duration::from_secs(60);
    let env = TestEnvironment::new();
    let folder = env.root().join("Apps").join(env.arch).join("Pinger");
    fs::create_dir_all(&folder).expect("the application's folder");
    let system = PathBuf::from(std::env::var_os("SystemRoot").expect("SystemRoot")).join("System32");
    fs::copy(system.join("PING.EXE"), folder.join("pinger.exe")).expect("copy ping");
    env.write_manifest(
        r#"{ "apps": { "pinger": {
            "name": "Pinger", "target_dir": "Pinger", "executable": "pinger.exe",
            "version_check": { "type": "github_release", "repo": "owner/repo" }, "package": { "type": "zip" }
        } } }"#,
    );
    env.write_profiles(&serde_json::json!({
        "default": "work",
        "profiles": {"work": {"apps": ["pinger"]}, "personal": {"apps": ["pinger"]}, "other": {"apps": ["pinger"]}}
    }));
    let start = |options: &[&str]| {
        Running(
            Command::new(env.root().join("ppm.exe"))
                .arg("run")
                .args(options)
                .args(["pinger", "-n", "300", "127.0.0.1"])
                .current_dir(env.root())
                .env("PPM_ROOT", env.root())
                .stdout(std::process::Stdio::null())
                .spawn()
                .expect("start ppm"),
        )
    };
    let manifests = ppm::core::app_list::AppList::read(env.root())
        .expect("apps")
        .manifests;
    let runs_in = || {
        let running = RunningApps::read(env.root(), &manifests).expect("running applications");
        ["work", "personal", "other"].map(|profile| running.is_running_in("pinger", profile))
    };
    let wait_until = |expected: [bool; 3]| {
        let started = Instant::now();
        while runs_in() != expected {
            assert!(
                started.elapsed() < LIMIT,
                "{:?} instead of {expected:?}",
                runs_in()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    };

    let in_default = start(&[]);
    let in_personal = start(&["-p", "personal"]);
    wait_until([true, true, false]);
    drop(in_default);
    wait_until([false, true, false]);
    drop(in_personal);
    wait_until([false, false, false]);
}

/// The caller looks for `peer` on `PATH`, as an editor looks for Git. The PC has a `peer` too.
#[test]
fn applications_find_the_commands_of_their_own_profile() {
    let env = TestEnvironment::new();
    env.deploy_binary("Caller", "caller.exe");
    env.deploy_binary("Tool", "tool.exe");
    let on_the_pc = env.root().parent().expect("a folder").join("of the pc");
    fs::create_dir(&on_the_pc).expect("a folder of the PC");
    fs::copy(&env.test_probe_exe, on_the_pc.join("peer.exe")).expect("the PC's peer");
    let entry = |extra: serde_json::Value| {
        let mut entry = serde_json::json!({
            "name": "N",
            "version_check": { "type": "github_release", "repo": "owner/repo" }, "package": { "type": "zip" }
        });
        let fields = entry.as_object_mut().expect("object");
        fields.extend(extra.as_object().expect("object").clone());
        entry
    };
    env.write_manifest(
        &serde_json::json!({ "apps": {
            "caller": entry(serde_json::json!({ "target_dir": "Caller", "executable": "caller.exe" })),
            "tool": entry(serde_json::json!({
                "target_dir": "Tool", "env": { "TOOL_DATA": "{home}/Tool" },
                "provides": { "commands": { "peer": "tool.exe", "script": "bin/tool.cmd" } }
            }))
        } })
        .to_string(),
    );
    let scripts = env.root().join(r"Apps\x64\Tool\bin");
    fs::create_dir(&scripts).expect("the publisher's folder");
    fs::write(scripts.join("tool.cmd"), "@\"%~dp0..\\tool.exe\" %*\r\n").expect("the publisher's script");
    let with_tool = serde_json::json!(["caller", "tool"]);
    env.write_profiles(&serde_json::json!({
        "default": "work",
        "profiles": {
            "work": { "apps": with_tool },
            "without": { "apps": ["caller"] },
            "strict": { "apps": ["caller"], "use": { "fallback": "none" } },
            "off": { "apps": with_tool, "use": { "commands": { "peer": "none" } } },
            "host": { "apps": with_tool, "use": { "commands": { "peer": "host" } } }
        }
    }));
    let path = std::env::join_paths(
        [on_the_pc]
            .into_iter()
            .chain(std::env::split_paths(&std::env::var_os("PATH").expect("PATH"))),
    )
    .expect("PATH");
    let call_peer = |profile: &str, arguments: &[&str]| {
        let mut command = Command::new(env.root().join("ppm.exe"));
        command
            .args(["run", "-p", profile, "caller", "--run", "peer"])
            .args(arguments)
            .current_dir(env.root())
            .env("PPM_ROOT", env.root())
            .env("PATH", &path);
        let output = env.output_within_limit(command, "caller");
        let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
        (output.status.code(), text(&output.stdout), text(&output.stderr))
    };

    // Regression: of several first starts in the same moment, some failed on each other's files.
    std::thread::scope(|scope| {
        let starts: Vec<_> = (0..8)
            .map(|_| scope.spawn(|| call_peer("work", &["--echo-args"])))
            .collect();
        for start in starts {
            let (code, _, errors) = start.join().expect("a start");
            assert_eq!((code, errors.as_str()), (Some(0), ""));
        }
    });

    let odd = ["a b", r#"quote"d"#, r"end\", ""];
    let (code, said, _) = call_peer("work", &[&["--echo-args"], &odd[..]].concat());
    assert_eq!(code, Some(0));
    assert!(
        said.contains(&format!("{:?}", [&["--echo-args"], &odd[..]].concat())),
        "{said}"
    );

    let show = [
        "--run",
        "cmd",
        "/c",
        "echo %PPM_APP_NAME% %PPM_PROFILE% %TOOL_DATA%& exit 7",
    ];
    for (profile, expected) in [
        (
            "work",
            format!("tool work {}/Tool", env.profile("work").join("Home").display()),
        ),
        ("without", "caller without %TOOL_DATA%".to_string()),
        ("host", "caller host %TOOL_DATA%".to_string()),
    ] {
        let (code, said, errors) = call_peer(profile, &show);
        assert_eq!(
            (code, said.trim_end()),
            (Some(7), expected.as_str()),
            "in '{profile}': {errors}"
        );
    }

    // The command `script`, called in quotes as PowerShell does.
    let call_script = |arguments: &str| {
        let command = env.root().join("script.cmd");
        fs::write(&command, format!("@\"script\" {arguments}\r\n")).expect("a caller's script");
        let command = command.to_str().expect("a temporary folder with a Unicode name");
        let (code, said, errors) = call_peer("work", &["--run", "cmd", "/c", command]);
        assert!(errors.is_empty(), "{errors}");
        (code, said.trim_end().to_string())
    };
    assert_eq!(
        call_script(r#"--run cmd /c "echo %%PPM_APP_NAME%% %%TOOL_DATA%%& exit 7""#),
        (
            Some(7),
            format!("tool {}/Tool", env.profile("work").join("Home").display())
        )
    );
    let (code, said) = call_script(r#"--echo-args "a b" "100%% ^ & x" --c="d e""#);
    assert_eq!(code, Some(0));
    let received = format!("{:?}", ["--echo-args", "a b", "100% ^ & x", "--c=d e"]);
    assert!(said.contains(&received), "{said}");

    let (code, _, errors) = call_peer("off", &show);
    assert_eq!(code, Some(127), "{errors}");
    assert!(
        errors.contains("peer: is turned off in the profile 'off'"),
        "{errors}"
    );
    let (_, said, errors) = call_peer("strict", &show);
    assert!(
        said.is_empty() && errors.contains("[NOT STARTED] peer"),
        "{said}{errors}"
    );
}

/// The scheme is one no PC has a program for, and `.html` one that every PC has.
#[test]
fn applications_open_links_and_files_with_the_ones_of_their_profile() {
    let env = TestEnvironment::new();
    env.deploy_binary("Caller", "caller.exe");
    env.deploy_binary("Reader", "reader.exe");
    let entry = |folder: &str, program: &str| {
        serde_json::json!({
            "name": "N", "target_dir": folder, "executable": program,
            "version_check": { "type": "github_release", "repo": "owner/repo" }, "package": { "type": "zip" }
        })
    };
    let mut reader = entry("Reader", "reader.exe");
    reader["default_args"] = serde_json::json!(["--note", "{home}/opened.txt", "two words"]);
    reader["provides"] = serde_json::json!({ "opens": {
        "ppm-test": ["{target}"], ".html": ["{target}"], "ppm-given": ["--url={target}", "last"]
    } });
    env.write_manifest(
        &serde_json::json!({ "apps": { "caller": entry("Caller", "caller.exe"), "reader": reader } })
            .to_string(),
    );
    let both = serde_json::json!(["caller", "reader"]);
    env.write_profiles(&serde_json::json!({
        "default": "work",
        "profiles": {
            "work": { "apps": both },
            "without": { "apps": ["caller"] },
            "off": { "apps": both, "use": { "opens": { "ppm-test": "none", ".html": "none" } } },
            "strict": { "apps": ["caller"], "use": { "fallback": "none" } },
        }
    }));
    let call = |profile: &str, arguments: &[&str]| {
        let mut command = Command::new(env.root().join("ppm.exe"));
        command
            .args(["run", "-p", profile, "caller"])
            .args(arguments)
            .current_dir(env.root())
            .env("PPM_ROOT", env.root());
        let output = env.output_within_limit(command, "caller");
        String::from_utf8_lossy(&output.stdout).trim_end().to_string()
    };
    let page = env.root().join("a page.html");
    fs::write(&page, "").expect("a page");
    let page = page.to_str().expect("a temporary folder with a Unicode name");
    let noted = env.profile("work").join("Home").join("opened.txt");

    let opens = |function: &str, code: i32, target: &str, received: &[&str]| {
        let said = call("work", &["--open", function, target]);
        assert_eq!(said, format!("[OPENED] Ok({code})"), "{function} {target}");
        // Two of the functions do not tell which program they started, so nothing else can be waited for.
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        while !noted.exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        let note = fs::read_to_string(&noted).expect("the reader was started");
        fs::remove_file(&noted).expect("the note can be removed");
        assert_eq!(note, format!("reader {received:?}"), "{function} {target}");
    };
    for (function, code) in [
        ("ShellExecuteExW", 7),
        ("ShellExecuteExA", 7),
        ("ShellExecuteW", 0),
        ("ShellExecuteA", 0),
    ] {
        for target in ["ppm-test:a b?c=\u{22}d", page] {
            let received = target.replace('"', "%22");
            opens(function, code, target, &["two words", &received]);
        }
    }
    opens(
        "ShellExecuteExW",
        7,
        "ppm-given:a b",
        &["two words", "--url=ppm-given:a b", "last"],
    );

    // What an application registers itself counts from the next start on.
    let class = r"HKCU\Software\Classes\ppm-own";
    let program = env.root().join(r"Apps\x64\Reader\reader.exe");
    let command = format!("\"{}\" --own -- \"%1\"", program.display());
    let open = format!(r"{class}\shell\open\command");
    for value in [
        &[class, "/v", "URL Protocol", "/d", "", "/f"][..],
        &[&open, "/ve", "/d", &command, "/f"],
    ] {
        call("work", &[&["--run", "reg", "add"], value].concat());
    }
    opens(
        "ShellExecuteExW",
        7,
        "ppm-own:a b",
        &["two words", "--own", "--", "ppm-own:a b"],
    );

    // ERROR_NO_ASSOCIATION, from the function and as an HRESULT.
    for target in ["ppm-test:a", page] {
        let said = call("off", &["--open", "ShellExecuteExW", target]);
        assert_eq!(said, "[OPENED] Err(\"error 1155\")", "{target}");
    }
    // The PC's browser is none of Windows' own programs.
    let said = call("strict", &["--open", "ShellExecuteExW", page]);
    assert_eq!(said, "[OPENED] Err(\"error 1155\")");
    assert!(call("work", &["--who-opens", ".html"]).contains(r"system\\open\\reader.exe"));
    assert_eq!(
        call("off", &["--who-opens", ".html"]),
        "[OPENS] Err(\"0x80070483\")"
    );
    assert!(!call("without", &["--who-opens", ".html"]).contains("reader.exe"));
}

/// Microsoft Teams finds its running instance by a mutex and talks to it through a pipe, both with
/// fixed names.
#[test]
fn an_application_that_runs_once_does_so_in_each_profile() {
    use std::io::{BufRead, BufReader, Read};
    use std::process::{Child, ChildStdout, Stdio};
    use windows_sys::Win32::System::Threading::CreateMutexW;

    let env = TestEnvironment::new();
    env.deploy_binary("TestProbe", "test-probe.exe");
    env.write_manifest(
        r#"{ "apps": { "once": {
            "name": "Once", "target_dir": "TestProbe", "executable": "test-probe.exe",
            "version_check": { "type": "github_release", "repo": "owner/repo" }, "package": { "type": "zip" }
        } } }"#,
    );
    env.write_profiles(&serde_json::json!({
        "default": "work",
        "profiles": {"work": {"apps": ["once"]}, "personal": {"apps": ["once"]}}
    }));
    let command = |profile: &str, message: &str| {
        let mut command = Command::new(env.root().join("ppm.exe"));
        command
            .args(["run", "-p", profile, "once", "--once", message])
            .current_dir(env.root())
            .env("PPM_ROOT", env.root());
        command
    };
    let start_first = |profile: &str| -> (Child, BufReader<ChildStdout>) {
        let mut child = command(profile, "unused")
            .stdout(Stdio::piped())
            .spawn()
            .expect("start ppm");
        let mut output = BufReader::new(child.stdout.take().expect("its output"));
        let mut line = String::new();
        while !line.contains("[ONCE]") {
            line.clear();
            let length = output.read_line(&mut line).expect("a line");
            assert_ne!(length, 0, "the application in '{profile}' ended without a word");
        }
        assert_eq!(line.trim_end(), "[ONCE] first", "in '{profile}'");
        (child, output)
    };

    // The copy installed on the PC runs too.
    // SAFETY: the name is NUL-terminated; the other arguments are defaults.
    let of_the_pc = unsafe { CreateMutexW(std::ptr::null(), 0, windows_sys::core::w!("PpmProbeOnce")) };
    assert!(!of_the_pc.is_null());

    let first = ["work", "personal"].map(|profile| (profile, start_first(profile)));
    // The one started last is told first, so that neither order of the pipes passes by chance.
    for profile in ["personal", "work"] {
        let output = command(profile, profile).output().expect("a further start");
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(
            text.contains(&format!("[ONCE] handed over {profile}")),
            "{output:?}"
        );
    }
    for (profile, (mut child, mut output)) in first {
        let mut rest = String::new();
        output.read_to_string(&mut rest).expect("the rest of its output");
        assert!(
            rest.contains(&format!("[ONCE] told {profile}")),
            "in '{profile}': {rest}"
        );
        assert!(child.wait().expect("its end").success());
    }
}

/// Applications are carried to PCs where the user has no administrator rights, so one that demands
/// them starts without, whether `ppm` itself has them or not, and so does what an application starts.
#[test]
#[cfg(windows)]
fn applications_and_their_children_run_without_administrator_rights() {
    let fixtures = FixtureApplications::new(false);
    let (windowed, demanding) = (FixtureApplications::WINDOWED, FixtureApplications::DEMANDING);
    let child = fixtures.folder.join("demanding-app.exe");
    let child = child.to_str().expect("a temporary folder with a Unicode name");

    for app in [windowed, demanding] {
        assert_eq!(
            fixtures.report_of(app, app, &["one", "two three"]),
            "administrator=false engine=true arguments=one|two three",
            "{app}"
        );
    }
    assert_eq!(
        fixtures.report_of(demanding, windowed, &["--start", child, "as a child"]),
        "administrator=false engine=true arguments=as a child"
    );
}

/// Windows would start such a program through a service, without the engine.
#[test]
#[cfg(windows)]
fn a_program_an_application_wants_started_as_administrator_is_refused() {
    // winerror.h: ERROR_CANCELLED, what the shell reports when the user answers no.
    const CANCELLED: i32 = 1223;
    let fixtures = FixtureApplications::new(false);
    let (app, wanted) = (FixtureApplications::WINDOWED, FixtureApplications::DEMANDING);
    let program = fixtures.folder.join("demanding-app.exe");
    let program = program.to_str().expect("a temporary folder with a Unicode name");

    for function in [
        "ShellExecuteExW",
        "ShellExecuteExA",
        "ShellExecuteW",
        "ShellExecuteA",
    ] {
        let output = fixtures.run(app, &["--ask", function, program]);
        assert_eq!(output.status.code(), Some(CANCELLED), "{function}");
        assert!(
            !fixtures.report_file(wanted).exists(),
            "{function} started the program"
        );
    }
}

/// Without administrator rights Windows would ask the user, which no test can answer; the start
/// through that question is covered by `tools/probes/administrator_question.ps1`.
#[test]
#[cfg(windows)]
fn an_application_whose_entry_asks_for_administrator_rights_gets_them() {
    // SAFETY: takes no arguments and only reads this process's token.
    if unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() } == 0 {
        println!("skipped: needs a session with administrator rights");
        return;
    }
    let fixtures = FixtureApplications::new(true);
    for app in [FixtureApplications::WINDOWED, FixtureApplications::DEMANDING] {
        assert_eq!(
            fixtures.report_of(app, app, &[]),
            "administrator=true engine=true arguments=",
            "{app}"
        );
    }

    let (app, wanted) = (FixtureApplications::WINDOWED, FixtureApplications::DEMANDING);
    let program = fixtures.folder.join("demanding-app.exe");
    let program = program.to_str().expect("a temporary folder with a Unicode name");
    for function in ["ShellExecuteExW", "ShellExecuteExA"] {
        assert_eq!(
            fixtures.report_of(wanted, app, &["--ask", function, program, function]),
            format!("administrator=true engine=true arguments={function}")
        );
    }
}

#[test]
#[cfg(windows)]
fn test_e2e_cli_argument_and_help_passthrough() {
    let env = TestEnvironment::new();
    env.deploy_binary("TestProbe", "test-probe.exe");
    let apps_json = SINGLE_PROBE_MANIFEST;
    env.write_manifest(apps_json);

    // 1. Test passing --help flag directly through to child app without clap swallowing it
    let help_output = Command::new(env.root().join("ppm.exe"))
        .args(["run", "test-probe", "--help"])
        .current_dir(env.root())
        .env("PPM_ROOT", env.root())
        .output()
        .expect("Failed to run ppm run test-probe --help");

    let help_stdout = String::from_utf8_lossy(&help_output.stdout);
    println!("=== HELP STDOUT ===\n{help_stdout}");
    assert!(
        help_output.status.success(),
        "ppm run test-probe --help must exit with code 0"
    );
    assert!(
        help_stdout.contains("[PROBE_HELP] Custom test probe help output"),
        "Child process must receive and handle --help flag"
    );

    // 2. Test passing custom trailing args to child app
    let args_output = Command::new(env.root().join("ppm.exe"))
        .args(["run", "test-probe", "--echo-args", "--custom-param", "42"])
        .current_dir(env.root())
        .env("PPM_ROOT", env.root())
        .output()
        .expect("Failed to run ppm run with custom args");

    let args_stdout = String::from_utf8_lossy(&args_output.stdout);
    println!("=== ARGS STDOUT ===\n{args_stdout}");
    assert!(
        args_output.status.success(),
        "ppm run test-probe with args must exit with code 0"
    );
    assert!(
        args_stdout.contains("[ARGS_ECHO]"),
        "Child process must receive custom arguments"
    );
    assert!(
        args_stdout.contains("--custom-param") && args_stdout.contains("42"),
        "Child process arguments must contain --custom-param and 42"
    );
}

#[test]
#[cfg(windows)]
fn test_e2e_dependency_resolution_and_enforcement() {
    let env = TestEnvironment::new();

    // Define main-app that depends on dep-service
    let apps_json = r#"{
        "$schema": "./apps.schema.json",
        "apps": {
            "main-app": {
                "name": "Main Application",
                "target_dir": "MainApp",
                "executable": "main-app.exe",
                "dependencies": [
                    "dep-service"
                ],
                "version_check": {
                    "type": "github_release",
                    "repo": "owner/main-app"
                },
                "package": {
                    "type": "zip"
                }
            },
            "dep-service": {
                "name": "Dependency Service",
                "target_dir": "DepService",
                "executable": "dep-service.exe",
                "version_check": {
                    "type": "github_release",
                    "repo": "owner/dep-service"
                },
                "package": {
                    "type": "zip"
                }
            }
        }
    }"#;
    env.write_manifest(apps_json);

    // 1. Deploy ONLY main-app.exe (dep-service.exe is missing)
    env.deploy_binary("MainApp", "main-app.exe");

    // Running main-app MUST fail because dep-service is not installed
    let fail_output = Command::new(env.root().join("ppm.exe"))
        .args(["run", "main-app"])
        .current_dir(env.root())
        .env("PPM_ROOT", env.root())
        .output()
        .expect("Failed to execute ppm run main-app");

    assert!(
        !fail_output.status.success(),
        "ppm run main-app must fail when dependency is missing"
    );
    let fail_stderr = String::from_utf8_lossy(&fail_output.stderr);
    let fail_stdout = String::from_utf8_lossy(&fail_output.stdout);
    let combined_err = format!("{fail_stderr}\n{fail_stdout}");
    println!("=== DEPENDENCY ERROR OUTPUT ===\n{combined_err}");
    assert!(
        combined_err.contains("Required dependency 'Dependency Service' is not installed")
            || combined_err.contains("dep-service"),
        "Error output must explicitly identify the missing dependency"
    );

    // 2. Deploy dep-service.exe to satisfy dependency
    env.deploy_binary("DepService", "dep-service.exe");

    // Running main-app MUST now succeed
    let success_output = Command::new(env.root().join("ppm.exe"))
        .args(["run", "main-app", "--echo-args"])
        .current_dir(env.root())
        .env("PPM_ROOT", env.root())
        .output()
        .expect("Failed to execute ppm run main-app after dependency deployment");

    let success_stdout = String::from_utf8_lossy(&success_output.stdout);
    let success_stderr = String::from_utf8_lossy(&success_output.stderr);
    println!("=== SUCCESS STDOUT ===\n{success_stdout}");
    assert!(
        success_output.status.success(),
        "ppm run main-app must succeed once dependency is present. Stderr: {success_stderr}"
    );
}

#[test]
#[cfg(windows)]
fn test_e2e_cross_directory_invocation() {
    let env = TestEnvironment::new();
    env.deploy_binary("TestProbe", "test-probe.exe");
    let apps_json = SINGLE_PROBE_MANIFEST;
    env.write_manifest(apps_json);

    // Invoke ppm_exe directly from its build output directory (without copying to test root)
    // and rely on .current_dir(env.root())
    let output = Command::new(&env.ppm_exe)
        .args(["run", "test-probe", "--echo-args", "--cross-dir-test"])
        .current_dir(env.root())
        .env("PPM_ROOT", env.root())
        .output()
        .expect("Failed to run ppm from build path");

    let stdout_str = String::from_utf8_lossy(&output.stdout);
    let stderr_str = String::from_utf8_lossy(&output.stderr);
    println!("=== CROSS DIR STDOUT ===\n{stdout_str}");
    println!("=== CROSS DIR STDERR ===\n{stderr_str}");

    assert!(
        output.status.success(),
        "Cross-directory ppm invocation must succeed. Stderr: {stderr_str}"
    );
    assert!(
        stdout_str.contains("[ARGS_ECHO]"),
        "Child process must run and echo args in cross-directory invocation"
    );
}

/// Some applications look for their files from the folder they are started in, and a shortcut
/// Windows makes starts them in their program's.
#[test]
#[cfg(windows)]
fn an_application_starts_in_the_folder_of_its_program() {
    let env = TestEnvironment::new();
    let program = env.deploy_binary("TestProbe/bin", "test-probe.exe");
    env.write_manifest(&SINGLE_PROBE_MANIFEST.replace("\"test-probe.exe\"", "\"bin/test-probe.exe\""));

    let output = Command::new(env.root().join("ppm.exe"))
        .args(["run", "test-probe", "--echo-args"])
        .current_dir(env.root())
        .env("PPM_ROOT", env.root())
        .output()
        .expect("ppm run");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let started_in = stdout
        .lines()
        .find_map(|line| line.strip_prefix("[STARTED_IN] "))
        .unwrap_or_else(|| panic!("{stdout}\n{}", String::from_utf8_lossy(&output.stderr)));
    let real = |folder: &Path| fs::canonicalize(folder).expect("an existing folder");
    assert_eq!(
        real(Path::new(started_in)),
        real(program.parent().expect("its folder"))
    );
}

/// The root launch obeys the same fail-fast injection contract as a spawned child (ADR-006):
/// without the engine deployed, `ppm run` must refuse rather than start the application
/// unisolated, where it would write to the real registry and the real user profile while
/// reporting success.
#[test]
#[cfg(windows)]
fn test_e2e_run_refuses_to_launch_without_the_engine() {
    let env = TestEnvironment::new();
    env.deploy_binary("TestProbe", "test-probe.exe");
    env.write_manifest(SINGLE_PROBE_MANIFEST);

    let engine = env
        .root()
        .join(".ppm")
        .join("lib")
        .join(env.arch)
        .join(injection::ENGINE_DLL_64);
    assert!(engine.is_file(), "init must have deployed the engine");
    fs::remove_file(&engine).expect("the engine must be removable for this test");

    let output = Command::new(env.root().join("ppm.exe"))
        .args(["run", "test-probe"])
        .current_dir(env.root())
        .env("PPM_ROOT", env.root())
        .output()
        .expect("Failed to run ppm run test-probe");

    assert!(
        !output.status.success(),
        "ppm run must fail when the engine is absent instead of launching unisolated"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("engine is missing"),
        "the refusal must name the missing engine. Stderr: {stderr}"
    );
    assert!(
        !String::from_utf8_lossy(&output.stdout).contains("PPM Isolation Test Probe"),
        "the probe must not have started at all"
    );
    assert!(
        stderr.contains("ppm init"),
        "the refusal must tell the user how to fix it. Stderr: {stderr}"
    );
}

/// Regression: the engine came in one build, for ppm's own machine, so a 32-bit application
/// could not be launched isolated at all. The x86 probe runs every boundary suite inside a
/// 32-bit process; its injection suite also spawns the 64-bit probe, which exercises the
/// 32-to-64-bit helper route.
#[test]
#[cfg(windows)]
fn test_e2e_x86_application_runs_isolated() {
    let env = TestEnvironment::new();
    env.deploy_probe_pair();
    env.write_manifest(SINGLE_PROBE_MANIFEST);

    let output = env.run_probe("test-probe-x86");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "the x86 probe must pass every boundary suite. Stdout: {stdout}\nStderr: {stderr}"
    );
    assert!(
        stdout.contains("ALL 6 BOUNDARY SUITES PASSED"),
        "every suite must have run. Stdout: {stdout}"
    );
}

/// Regression: the engine path was handed to Detours as UTF-8, which the loader decodes with the
/// system ANSI code page, so a portable root with any non-ASCII character in its path failed every
/// launch. `é` exists in every Western ANSI code page and in UTF-8; on a code page without it the
/// engine falls back to the 8.3 short path.
#[test]
#[cfg(windows)]
fn test_e2e_root_with_a_non_ascii_path_runs_isolated() {
    let env = TestEnvironment::with_root_name("Portable Café");
    env.deploy_probe_pair();
    env.write_manifest(SINGLE_PROBE_MANIFEST);

    let output = env.run_probe("test-probe");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "a root under 'Portable Café' must launch isolated. Stdout: {stdout}\nStderr: {stderr}"
    );
    assert!(
        stdout.contains("ALL 6 BOUNDARY SUITES PASSED"),
        "every suite must have run. Stdout: {stdout}"
    );
}

/// An x64 application on an ARM64 host runs emulated and can only load an x64 DLL. Before
/// per-machine engines, the ARM64 build injected its own engine into it and the launch failed.
/// The x64 probe runs every boundary suite as the root application, and its injection suite
/// spawns the x86 peer, which an emulated x64 parent can only reach through the ARM64 host's
/// x86 engine.
#[test]
#[cfg(all(windows, target_arch = "aarch64"))]
fn test_e2e_emulated_x64_application_runs_isolated_on_arm64() {
    let env = TestEnvironment::new();
    env.deploy_emulated_x64_probe_pair();
    env.write_manifest(SINGLE_PROBE_MANIFEST);

    let output = env.run_probe("test-probe");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "the emulated x64 probe must pass every boundary suite. Stdout: {stdout}\nStderr: {stderr}"
    );
    assert!(
        stdout.contains("ALL 6 BOUNDARY SUITES PASSED"),
        "every suite must have run. Stdout: {stdout}"
    );
}

/// Regression: when the x86 engine could not load, Detours' `rundll32` helper still exited 0, so
/// a 64-bit application's x86 child was resumed with no engine and ran outside isolation.
/// The x86 engine is replaced here by the native build, which the x86 helper cannot load.
#[test]
#[cfg(windows)]
fn test_e2e_a_child_the_engine_cannot_reach_is_refused_rather_than_run_unisolated() {
    assert_unloadable_engine_refuses_the_child("test-probe", "redirector32.dll", "redirector64.dll");
}

/// Regression: an x86 application's 64-bit child had the same gap, and the parent could not check
/// it itself - a 32-bit process cannot read a 64-bit child's memory - so the 64-bit helper now
/// verifies its own work and signals the parent. The native engine is replaced here by the x86
/// build, which the native helper cannot load.
#[test]
#[cfg(windows)]
fn test_e2e_a_native_child_of_an_x86_application_is_refused_when_its_engine_cannot_load() {
    assert_unloadable_engine_refuses_the_child("test-probe-x86", "redirector64.dll", "redirector32.dll");
}

/// Replaces the `broken` engine with a copy of `other`, which the helper for `broken`'s bitness
/// cannot load, runs `app`, and requires that its peer of that bitness is refused at spawn rather
/// than run without an engine. The root launch itself never needs `broken`.
#[cfg(windows)]
fn assert_unloadable_engine_refuses_the_child(app: &str, broken: &str, other: &str) {
    let env = TestEnvironment::new();
    env.deploy_probe_pair();
    env.write_manifest(SINGLE_PROBE_MANIFEST);
    let lib = env.root().join(".ppm").join("lib").join(env.arch);
    fs::copy(lib.join(other), lib.join(broken)).expect("replace the engine");

    let output = env.run_probe(app);

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("failed to spawn child test probe"),
        "the child must be refused at spawn. Stderr: {stderr}"
    );
    assert!(
        !stderr.contains("[CHILD"),
        "the child must never run without its engine. Stderr: {stderr}"
    );
}
