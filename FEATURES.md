# Features

## Isolation

`ppm` executes Windows applications from any directory (typically a USB drive) as if they
were normally installed — without touching the host operating system. At process attach,
the embedded engine (`redirector64.dll` / `redirector32.dll`, one build per machine) enforces
seven isolation boundaries via Microsoft Detours:

| # | Isolation Boundary | Intercepted APIs | Effect |
| :--- | :--- | :--- | :--- |
| 1 | Registry (Copy-on-Write) | `RegOpenKeyExW`, `RegCreateKeyExW`, `RegQueryValueExW`, `RegGetValueW`, `RegSetValueExW`, `RegDeleteValueW`, `RegDeleteKeyW`, `RegDeleteKeyExW`, `RegDeleteTreeW`, `RegEnumKeyExW`, `RegEnumValueW`, `RegQueryInfoKeyW`, `RegOpenCurrentUser`, `RegCloseKey`, and beneath them `NtCreateKey`, `NtOpenKey`, `NtOpenKeyEx`, `NtSetValueKey`, `NtQueryValueKey`, `NtDeleteValueKey`, `NtDeleteKey`, `NtQueryKey`, `NtEnumerateKey`, `NtEnumerateValueKey` | Host registry reads fall through; writes and deletes are isolated into the profile's append-only `registry.jsonl` journal - O(1) per write, and no injected process can erase another's keys - with tombstones resolved through ancestors so a deleted key hides host-only children. Enumeration merges the host listing with the overlay, so an application sees its own writes and never sees what it deleted |
| 2 | Process Spawning | `CreateProcessW`, `CreateProcessA`, `CreateProcessAsUserW`, `CreateProcessWithTokenW`, `CreateProcessWithLogonW`, `NtResumeThread` | Child processes are re-injected with the engine and inherit isolation. Each entry point is hooked because none passes through another; `CreateProcessWithTokenW` and `CreateProcessWithLogonW` start the child through a Windows service. A child the application holds suspended is checked again when it is resumed. Injection is policy-gated (CIG/ACG kernel query) and fail-fast - an unverifiable policy, a failed injection or a failed resume refuses the spawn with the real error instead of running an unisolated child. Each process receives the engine build for the machine it runs as - 32-bit children of 64-bit applications (and the reverse) through a Detours helper, emulated x64 applications on ARM64 the x64 build. `ppm run` refuses the root launch the same way when the engine is missing |
| 3 | Credential Vault | `CredReadW`/`A`, `CredWriteW`/`A`, `CredDeleteW`/`A`, `CredEnumerateW`/`A`, `CredFree`, `CryptProtectData`, `CryptUnprotectData`, `NCryptCreatePersistedKey`, `NCryptOpenKey`, `NCryptDeleteKey` | Private keys an application saves by name move with the folder. What an application encrypts for its user, such as a browser's saved sign-ins, uses a key kept in the portable root and can be read on the next PC. Credentials persist to the profile's `credentials.json`, indexed by target *and* type. Plaintext at rest by design - see [SPEC.md](SPEC.md) §3. Reads, deletes and enumerations never touch or reveal the host credential store |
| 4 | Shell Paths | `SHGetKnownFolderPath`, `SHGetFolderPathW`/`A`, `SHGetSpecialFolderPathW`/`A`, their item-list forms, `GetUserProfileDirectoryW`/`A`, `CreateEnvironmentBlock`, `ExpandEnvironmentStringsForUserW`/`A` | Every per-user folder resolves into the profile's `Home/`: profile, AppData, Documents, Desktop, Downloads, Saved Games and the rest, and `%TEMP%`. An application that keeps data of its own in `ProgramData` can be given a portable one through its `env` block |
| 5 | Process Identity | `SetCurrentProcessExplicitAppUserModelID` | Identity of its root and profile established proactively; app-initiated calls are re-parented |
| 6 | Startup | `CoCreateInstance`, `CoCreateInstanceEx`, `CoGetClassObject`, `RegisterApplicationRestart` | An application cannot schedule tasks or ask to be started again after a restart: Windows would start it without the engine. As administrator it cannot have Explorer start a program for it. Its `Run` entries and startup shortcuts stay in the portable root through boundaries 1 and 4 |
| 7 | Single Instance | `CreateMutexW`, `CreateMutexExW`, `OpenMutexW`, `CreateNamedPipeW`, `WaitNamedPipeW`, `CreateFileW` | An application that runs only once, such as Microsoft Teams, does so in each profile, beside a copy installed on the PC. Only the names of its own mutexes and of the pipes named after them change |

Applications run as an ordinary user, also when their program demands administrator rights or `ppm`
itself has them; an entry with `"administrator": true` has Windows ask for them. A program an ordinary
application wants started as administrator is refused, since it would run without isolation.

Alongside the hooks, the runner builds the child's environment block: the profile's `env`, the
application's `env` and the `global_env` of the runtimes the profile uses, with
`{root}`/`{profile}`/`{home}`/`{arch}` templates, and the core portable variables shielded from redefinition - see [SPEC.md](SPEC.md) section 3.4.

## Profiles

* **Installed once, used apart**: every profile in `.ppm/profiles.json` has its own user folders, registry,
  credentials and keys under `Profiles/<id>/`, over the same programs in `Apps/`.
* **Only what a profile names**: an application starts only in a profile that lists it. The runtimes it
  needs, such as WebView2, come along by themselves.
* **Variables per profile**, for example a commit address for work.
* **Older folders move over by themselves**, into the profile `default`.

* **Several at once**: the same application runs in two profiles at the same time, each with a taskbar
  button and a badge of its own: a colour with one or two letters, or your own icon.
* **A profile per command**: `ppm run -p work firefox`; without `-p`, the `default` in the file counts.
  Every profile has its own launchers, such as `firefox@work.bat`.
* **Applications find each other**: a portable Git, shell or runtime is found by the other applications of
  its profile, and by no other profile. The profile can prefer one, use the PC's, or turn a command off.
* **Links and files stay in the profile**: a link or file an application opens goes to the application of its
  profile that offers its URL scheme or file extension, whatever the PC's default is, with the same choices.

The window starts in the default profile and can switch to another.

## Desktop Window

`ppm-desktop.exe` covers daily use without a console:

* **Profiles**: with several, a switch beside the search field chooses the one the window shows, opens applications in
  and changes. It leaves the default profile as it is. Its menu also creates a profile and changes one: its name, its
  badge, its applications, and whether it is the default. **Commands and links** there shows who answers each command
  and opens each link and file, marks what several applications offer without a choice, and lets the user choose an
  application, the PC or nobody.
* **My apps** shows every installed application of the profile with its own icon. A click opens it through the
  same isolation as `ppm run`; a console application opens in a terminal that stays open. A mark
  shows which applications are running in that profile. One that other profiles use too can be removed from this one alone.
* **Add apps** lists the current catalog and your own entries. Installs queue up, show their progress, and can be cancelled
  while they download; what an application needs comes along. One that is installed for another profile is added without
  a download.
* **Updates** are looked for on request and installed one by one or all together. A running
  application is never updated or removed: the window asks to close it first.
* **First start**: a folder that is not set up yet can be set up from the window.
* Follows the system's light or dark setting, works from the keyboard (Ctrl+F searches, Enter
  opens the only match, Ctrl+1 and Ctrl+2 switch pages) and names its controls for screen readers.

## Process Identity & Presentation

* **`AppUserModelID` of its root and profile**:
  `PPM.Portable.<16-hex root hash>.<16-hex profile hash>.<app identity>`. The same app in two
  profiles or two deployments has a taskbar button of its own each, and never shares one with a
  host-installed copy.
* **The profile's badge**: each isolated process stamps its own visible top-level windows with the
  badge of its profile via `ITaskbarList3::SetOverlayIcon`, a teal "P" where the profile names none.
  It reacts to window events instead of polling: a window is badged when shown and again whenever
  Explorer recreates its taskbar button (`TaskbarButtonCreated` - restore from tray, Explorer restart).

## Application Catalog

* **Current without a new `ppm`**: the [catalog](https://github.com/AzmainMahatab/ppm-catalog) is
  downloaded at setup, before an install or update and when looking for updates. Opening an
  application never waits for it, and without a connection the last one is used.
* **Signed**: a list that is not signed by the project, or is older than the one at hand, is
  refused - see [SPEC.md](SPEC.md) section 2.2.
* **Your own applications** go into `.ppm/apps.json`, which `ppm` never overwrites. An entry there
  also replaces the catalog's of the same id.
* **Older versions keep working**: an application that needs a newer `ppm` is shown as such, and
  one that left the catalog can still be opened and uninstalled.

## Multi-Architecture Package Management

* **Dual-target installs**: native binaries organized per CPU (`Apps/x64/`, `Apps/arm64/`),
  with host-architecture routing via `GetNativeSystemInfo`.
* **Dependency-aware operations**: `install` resolves the application dependency DAG
  (dependencies installed first, cycles rejected); an application already at the latest
  release is skipped, and `--force` reinstalls regardless. `update <app>` / `update --all`
  only refresh applications that are already installed, in dependency order, and never install
  anything new. One application failing does not strand the rest, and the command reports that
  failure instead of exiting successfully with nothing done.
* **Atomic installs**: the payload is staged beside the destination and swapped in by rename,
  so an update deletes files the new release dropped instead of merging two versions, and a
  failed swap restores the previous installation. Downloads require HTTPS - see
  [SPEC.md](SPEC.md) section 6 for the trust model.
* **A payload is checked before it replaces anything**: a download without the executable the
  manifest declares is refused, and the installed version stays.
* **Broad package support**: zip, 7z (incl. LZMA2, and NSIS-embedded payloads, choosing the build
  for the requested architecture when an installer carries several), single executables, tar (plain or
  gzip, detected from the payload), CAB, and MSI (laid out by its Directory table, embedded and
  external cabinets), with post-install sanitization. An application its installer keeps in an
  archive of its own is taken from there. Every archive entry is confined to the
  install directory; an entry that would escape it, or a tar link, fails the install.
* **Version intelligence**: an install records its release, and an application that changed
  since is read from its PE header (`GetFileVersionInfoW`); remote versions resolved from configurable release endpoints. Requests to GitHub's API are signed with `GITHUB_TOKEN` where it is set, and a used-up request limit is reported as such.
* **1-click launchers**: generated root-level `.bat` files for installed applications. A console
  application runs in the launcher's console and returns its exit code; a GUI application is
  started detached so the console can close. The choice follows the executable's PE subsystem,
  and launchers ppm generated are removed once their application is no longer installed.
* **Removal**: `uninstall` removes an application per architecture (refusing while an installed
  application depends on it) and its launcher; `clean` empties the download cache and
  interrupted-install debris. A same-named `.bat` the user wrote is never touched.

## Deterministic Portable Layout

`.ppm/` (runtime: application lists, profiles, schemas, engine DLL, cache, logs), `Apps/`
(binaries), `Profiles/` (user profiles and portable overlays) — fully self-contained and relocatable.

## Verification

A live Win32 probe (`test-probe`) exercises every isolation boundary under full injection:
registry CoW round-trip, folder redirection, credential vault round-trip, child-process
re-injection, and the process identity contract. It is wired into the integration test suite
as a Cargo bin-artifact dev-dependency. See [SPEC.md](SPEC.md) for the exact contracts and
[ARCHITECTURE.md](ARCHITECTURE.md) for internals.
