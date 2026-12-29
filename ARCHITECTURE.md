# Architecture Manual: `ppm` (Portable Package Manager)

Technical specification and architectural design of `ppm`.

---

## 1. System Overview

`ppm` is a native Windows application runner and package manager. It keeps what an application writes in the portable root, by detouring the Windows calls that would write to the host, and installs applications for x64 and ARM64.

```mermaid
graph TD
    subgraph Distribution["Distribution Layout"]
        PPM["ppm.exe - Master Binary at Root"]
        PPMDir[".ppm/ (catalog.json, apps.json, profiles.json, lib/, cache/, logs/)"]
        ProfilesDir["Profiles/<id>/ (Home/ and system/)"]
        BatLaunchers["Root .bat Launchers"]

        subgraph AppsStructure["Apps/ Hierarchy"]
            X64Dir["Apps/x64/ (x64 Binaries)"]
            ARM64Dir["Apps/arm64/ (ARM64 Binaries)"]
        end
    end

    PPM -->|ppm init| PPMDir & X64Dir & ARM64Dir & ProfilesDir & BatLaunchers
    PPM -->|ppm install <app>| DepResolver["Dependency Resolution -> Installs to Apps/<arch>/<target_dir>"]
    PPM -->|ppm run <app>| HostDetect["Architecture Resolution via GetNativeSystemInfo"]
    HostDetect -->|Routes to Apps/<arch>/<target_dir>| Isolate["Creates suspended, injects the engine for its machine, resumes"]
    PPM -->|ppm link| BatLaunchers
```

---

## 2. Directory Layout

```
<USB_ROOT>/
├── ppm.exe                             # Master CLI & Runner
├── ppm-desktop.exe                     # The window
├── antigravity.bat                     # Application Launchers
├── antigravity-manager.bat
│
├── .ppm/                               # Engine runtime data
│   ├── catalog.json                    # The application catalog as last downloaded (ADR-010)
│   ├── apps.json                       # The user's own applications
│   ├── profiles.json                   # The profiles and the applications each one uses
│   ├── *.schema.json                   # Generated JSON Schemas of the two
│   │
│   ├── lib/                            # Engine builds, one folder per 64-bit machine
│   │   ├── x64/                        # redirector64.dll (x64) + redirector32.dll (x86)
│   │   └── arm64/                      # redirector64.dll (ARM64) + redirector32.dll (x86); ARM64 builds only
│   │
│   ├── cache/                          # Download cache
│   │   └── ...
│   │
│   └── logs/                           # Runtime logs
│       ├── ppm.<date>.log              # CLI log, daily, 7 kept (filter: PPM_LOG)
│       ├── desktop.<date>.log          # Window log, daily, 7 kept (filter: PPM_LOG)
│       └── redirector.<date>.log       # Engine log, daily, 7 kept (filter: PPM_LOG)
│
├── Apps/                               # Multi-architecture binaries
│   ├── x64/                            # x64 Application Binaries
│   │   ├── Antigravity/
│   │   ├── AntigravityManager/
│   │   └── WebView2/
│   └── arm64/                          # ARM64 Application Binaries
│       ├── Antigravity/
│       └── WebView2/
│
└── Profiles/                           # What the applications save, one folder per profile
    └── default/
        ├── Home/                       # User Profile
        │   ├── AppData/
        │   │   ├── Local/              # %LOCALAPPDATA%
        │   │   ├── Roaming/            # %APPDATA%
        │   │   └── WebViewData/        # %WEBVIEW2_USER_DATA_FOLDER%
        │   ├── Documents/
        │   └── ...
        └── system/                     # Portable overlays
            ├── registry.jsonl          # Copy-on-Write registry overlay (append-only journal)
            └── credentials.json        # Portable credential store (plaintext at rest)
```

---

## 3. User-Mode Isolation Matrix (`redirector.dll`)

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                                   ISOLATION BOUNDARIES                                  │
├──────────────────────┬───────────────────────────────┬─────────────────────────────────┤
│ Subsystem            │ Interception Boundary         │ Scope & Target DLL              │
├──────────────────────┼───────────────────────────────┼─────────────────────────────────┤
│ 1. Registry (CoW)    │ kernelbase.dll / advapi32.dll │ Win32 Application Registry APIs │
│ 2. Process Spawning  │ kernelbase.dll / kernel32.dll │ CreateProcess W / A / AsUserW   │
│ 3. Credentials       │ advapi32.dll / crypt32.dll    │ Cred*, Crypt(Un)ProtectData     │
│ 4. Shell Paths       │ shell32 / windows.storage.dll │ Known Folders / Profile Paths   │
│ 5. Process Identity  │ shell32.dll                   │ SetCurrentProcessExplicitAppId  │
│ 6. Startup           │ combase.dll / kernel32.dll    │ Task Scheduler, Restart Request │
│ 7. Single Instance   │ kernelbase.dll                │ Own Mutexes, Pipes Named So     │
└──────────────────────┴───────────────────────────────┴─────────────────────────────────┘
```

| Target API | Interception Layer | Effect |
| :--- | :--- | :--- |
| **`CreateProcessW`, `CreateProcessA`, `CreateProcessAsUserW`** | `kernelbase.dll` / `kernel32.dll` | Injects the engine into every spawned child via Microsoft Detours. Each entry point reaches `CreateProcessInternal*` on its own, so all three are hooked. The child is created frozen (`CREATE_SUSPENDED`), its mitigation policies queried from the kernel (CIG/ACG), and it is either injected with the engine build for the machine it runs as - through a Detours helper when its bitness differs (ADR-007) - or run uninjected in its own sandbox (hardened); an unverifiable policy, a failed injection or a failed resume all fail the spawn with the real OS error - see ADR-006. |
| **`CreateProcessWithTokenW`, `CreateProcessWithLogonW`** | `advapi32.dll` | Same admission as above. The secondary-logon service creates the child, but honours `CREATE_SUSPENDED` and returns handles with full access. The caller's environment is passed on, because the service would otherwise give the child the one of the user's own profile. WebView2 starts its browser this way when the application runs as administrator. |
| **`NtResumeThread`** | `ntdll.dll` | Checks a child again that the application itself created suspended. Such a child can be changed before it runs: Firefox copies the import table of its executable over the child's, which removes the engine. If the import table is not as the injection left it, the engine is added again; if that fails, the resume fails. |
| **`NtCreateKey`, `NtOpenKey`, `NtOpenKeyEx`, `NtSetValueKey`, `NtDeleteValueKey`, `NtDeleteKey`, `NtQueryValueKey`** | `ntdll.dll` | Apply the overlay to registry calls that do not pass through a `Reg*` function; Chromium's launcher module makes them. Keys of hive files an application loads for itself are left alone. While a `Reg*` hook runs, these forward. `NtRenameKey` is refused for keys of the host's hives. |
| **`NtClose`** | `ntdll.dll` | Closes the handles the engine makes up for keys that exist only in the overlay; every other handle is forwarded after one comparison. |
| **`NtQueryKey`, `NtEnumerateKey`, `NtEnumerateValueKey`** | `ntdll.dll` | Describe and list keys that exist only in the overlay, and show the merged listing for the others. COM asks for a key's name this way, and `RegCopyTreeW` lists its source. |
| **`NtDuplicateObject`, `NtNotifyChangeKey`, `NtQuerySecurityObject`, `NtSetSecurityObject`, `NtSetInformationKey`, `NtFlushKey`** | `ntdll.dll` | Accept the handles the engine makes up. Every other handle is forwarded. A wait for changes does not end when the overlay changes. |
| **`NtCreateKeyTransacted`, `NtOpenKeyTransacted`, `NtOpenKeyTransactedEx`** | `ntdll.dll` | Treated as the plain calls, so that no key is created on the host. The transaction itself is not kept. |
| **`RegOpenKeyExW`** | `kernelbase.dll` / `advapi32.dll` | Normalizes registry paths (`HKCU\...`, `HKLM\...`); tracks handle in `VirtualHandleTable`. |
| **`RegCreateKeyExW`** | `kernelbase.dll` / `advapi32.dll` | Creates key in the portable overlay; registers handle in `VirtualHandleTable`. A key the host already holds is opened read-only so its data shows through; the host registry never gets a new key. The disposition reports whether the key existed in the application's view. |
| **`RegQueryValueExW`** | `kernelbase.dll` / `advapi32.dll` | Queries the portable overlay and tombstones; falls back to host OS for unshadowed reads. Unreadable stored bytes read as absent rather than unmasking host data. |
| **`RegGetValueW`** | `kernelbase.dll` / `advapi32.dll` | Resolves `lpSubKey` against the overlay. Without this hook the API opened its subkey through an internal entry point and the read escaped to the host. Applies the `RRF_RT_*` type filter, REG_EXPAND_SZ expansion and the string NUL-termination guarantee. |
| **`RegSetValueExW`** | `kernelbase.dll` / `advapi32.dll` | Stores the typed value in memory and appends one record to the `Profiles/<id>/system/registry.jsonl` journal. Appending is O(1) and cannot erase another process's records - the previous shape re-serialized the whole hive per write, so one injected process's snapshot silently dropped the keys another had written. |
| **`RegDeleteValueW`, `RegDeleteKeyW`, `RegDeleteKeyExW`, `RegDeleteTreeW`/`A`** | `kernelbase.dll` / `advapi32.dll` | Records tombstones in the overlay store, masking host values and keys. `RegDeleteKeyExW` and `RegDeleteTreeW` reach `RegDeleteKeyExInternalW` without passing through `RegDeleteKeyW`, so leaving them unhooked deleted keys in the **real host registry**. Tombstones resolve through ancestors, so a deleted key also masks host-only children; `RegDeleteTreeW` keeps the key and masks its subkeys and values. |
| **`RegSetValueExA`, `RegSetKeyValueW/A`, `RegSetValueW/A`, `RegDeleteValueA`, `RegDeleteKeyValueW/A`, `RegOpenKeyExA`, `RegCreateKeyExA`** | `kernelbase.dll` / `advapi32.dll` | Same overlay behavior as the wide writes, deletes, opens and creates above. The ANSI entry points convert names and text payloads from the ANSI code page and use the shared store path. Without these hooks the legacy writers reached the host registry (`RegSetValueExA`, `RegSetKeyValueA`, `RegSetValueA`, `RegDeleteValueA`), or were refused because a handle opened through `RegOpenKeyExA` was unknown. |
| **`RegQueryValueExA`, `RegGetValueA`** | `kernelbase.dll` / `advapi32.dll` | Serve overlay values through the shared read path, encoding text payloads to the ANSI code page. Without these hooks an overlay value read through the ANSI API returned `ERROR_FILE_NOT_FOUND`. |
| **`RegEnumKeyExA`, `RegEnumValueA`, `RegQueryInfoKeyA`** | `kernelbase.dll` / `advapi32.dll` | Serve the same merged listing as the wide enumerators. Names are measured and bounded in ANSI bytes, the unit the caller sizes its buffers in. Without these hooks the host listing omitted overlay values. |
| **`RegEnumKeyExW`, `RegEnumValueW`, `RegQueryInfoKeyW`** | `kernelbase.dll` / `advapi32.dll` | Serve one merged listing: the host's own entries, minus everything the overlay masks, plus everything it added, with names spelled as the application wrote them. All three read the same per-handle snapshot, because `RegQueryInfoKeyW` reports the counts a caller sizes its buffers and bounds its loop from - a count that disagreed with the walk would make callers miss entries or stop early. The snapshot is invalidated by an overlay generation counter and dropped when the handle closes. |
| **`RegOpenCurrentUser`** | `kernelbase.dll` / `advapi32.dll` | Registers the returned handle as the `HKCU` hive so operations on it stay tracked. |
| **`RegCloseKey`** | `kernelbase.dll` / `advapi32.dll` | Cleans up handles in `VirtualHandleTable`. |
| **`CredReadW`/`A`, `CredWriteW`/`A`, `CredDeleteW`/`A`, `CredEnumerateW`/`A`** | `advapi32.dll` | Intercepts credentials and persists to `Profiles/<id>/system/credentials.json` (plaintext at rest - see SPEC §3). Reads, deletes and enumerations are clean-roomed: the host credential store is never modified and never leaks into the application. |
| **`CryptProtectData`, `CryptUnprotectData`** | `crypt32.dll` | Encrypt with a key kept in `Profiles/<id>/system/secrets.key`, so an application's saved sign-ins can be read on the next PC. Data Windows encrypted is passed on to Windows. See [ADR-013](docs/adr/013-encrypt-for-the-portable-root.md). |
| **`NCryptCreatePersistedKey`, `NCryptOpenKey`, `NCryptFinalizeKey`, `NCryptDeleteKey`, `NCryptEnumKeys`, `NCryptFreeObject`, `NCryptFreeBuffer`, `NCryptGetProperty`, `NCryptSetProperty`** | `ncrypt.dll` | Keep keys saved by name in `Profiles/<id>/system/keys.json` and give them to the application from memory. A key only the host has is opened there. See [ADR-014](docs/adr/014-keep-saved-keys-in-memory.md). |
| **`CertCreateSelfSignCertificate`, `CryptFindCertificateKeyProvInfo`, `CertSetCertificateContextProperty`** | `crypt32.dll` | Places the application's key on the host when it becomes the key of a certificate: Windows' TLS looks for it there. |
| **`SHGetKnownFolderPath`, `SHGetKnownFolderIDList`, `SHGetFolderPathW`/`A`, `SHGetFolderLocation`, `SHGetSpecialFolderPathW`/`A`, `SHGetSpecialFolderLocation`** | `shell32.dll`, `windows.storage.dll` | Asks Windows for the folder's default path; a default inside the host user's profile is moved to the same place under the profile's `Home`. One rule covers every per-user folder, where a list of folder ids missed `Downloads`, `LocalLow` and `Saved Games`. |
| **`GetUserProfileDirectoryW`/`A`** | `userenv.dll` | Returns the profile's `Home` as user profile directory. The two forms are separate implementations. |
| **`CreateEnvironmentBlock`, `ExpandEnvironmentStringsForUserW`/`A`** | `userenv.dll` | Windows builds these variables from the user's profile, not from the caller's environment, so `%LOCALAPPDATA%` was the host's. The portable profile's variables are put into the block, and strings are expanded against it. Windows' account library finds its cache this way. The ANSI expansion calls the wide one, but in an x64 process on ARM64 that call bypasses the hook, so both are hooked. |
| **`SetCurrentProcessExplicitAppUserModelID`** | `shell32.dll` | Proactively sets an identity of its root and profile (`PPM.Portable.<root-hash>.<profile-hash>.<App>`) during DLL attach, and maps app-initiated calls into the same isolated domain. |
| **`CoCreateInstance`, `CoCreateInstanceEx`, `CoGetClassObject`** | `combase.dll` | Refuse the two Task Scheduler classes, and to an administrator's application Explorer's `ShellWindows`; forward every other class. A service stores the tasks, so no hook on the application's own writes sees them - see ADR-011. |
| **`CreateMutexW`, `CreateMutexExW`, `OpenMutexW`** | `kernelbase.dll` | Put the profile's namespace into a name given by a file under `Apps/`, so that an application that runs once does so in each profile - see ADR-016. |
| **`CreateNamedPipeW`, `WaitNamedPipeW`, `CreateFileW`** | `kernelbase.dll` | The same for a pipe whose name contains the name of such a mutex. Every other path passes unchanged. |
| **`RegisterApplicationRestart`** | `kernel32.dll` | Refused: Windows would start the application again without the engine. |
A registry handle the engine never watched being opened has no knowable key path. Reads on such
a handle fall through to the host (the documented copy-on-write behavior), while mutations are
refused with `ERROR_INVALID_HANDLE`: writing through to the host would breach the boundary, and
accepting the write under a placeholder key would store it where no read could reach it.

ANSI registry APIs are independent implementations in kernelbase that do not route through their
wide counterparts, so each one is hooked (see the table). The ANSI entry points convert names and
text payloads at the boundary and share the wide path's store and listing logic. `RegOpenKeyW` and
`RegCreateKeyW` need no hook of their own: they open through the hooked `RegOpenKeyExW` and
`RegCreateKeyExW`, which the probe asserts.

An enumeration reports no class string and a zeroed last-write time for a subkey: the overlay
records neither, and the merged index does not map back to a host index that could supply them.
Zero is the documented "unknown" here, not a fabricated value.

Events, semaphores, file mappings, all other named pipes, and host window discovery are intentionally
**not** intercepted. An exploration of that boundary (33 additional Win32 detours) is preserved at
commit `96554ad`, for a real application that turns out to need more of it;
[ADR-004](docs/adr/004-reject-kernel-object-and-window-discovery-boundary.md) lists
what it learned.

The registry is hooked at the Win32 layer, not in `ntdll.dll`. An early version detoured
`NtOpenKey`, `NtClose` and the other native calls; the C runtime, the loader and COM call those
during their own start-up, and applications aborted at launch with exit code 1.

---

## 4. Version Resolution Engine

`ppm` inspects local executables on disk dynamically without maintaining intermediate state files:

```mermaid
graph TD
    Inspect["AppDefinition.is_installed_for_arch"] --> Exists{Executable, or the folder of a runtime, on disk?}
    Exists -->|No| NotInstalled["Status: NOT INSTALLED"]
    Exists -->|Yes| Win32PE["Query Win32 GetFileVersionInfoW & VerQueryValueW"]
    Win32PE -->|Found VS_VERSIONINFO| ReadPE["Extract ProductVersion from PE Header"]
    Win32PE -->|No PE Header| PkgJson["Inspect resources/app/package.json"]
    PkgJson -->|Found| ReadPkg["Read version field"]
    PkgJson -->|Not Found| FoundFallback["Status: INSTALLED"]
```

---

## 5. Source Tree Layout

### A. `crates/redirector/src/`
```
crates/redirector/src/
├── lib.rs                          # DLL Entrypoint (helper check, import restore), Hook Orchestration
│                                   # & ordinal-1 helper export (ppm_finish_helper)
├── host_modules.rs                 # The hooked system modules as static imports (ADR-008)
├── paths.rs                        # Path Resolution (the profile's Home/ and system/, .ppm/logs/)
├── running.rs                      # Marks the Process as Running in its Profile
├── detour.rs                       # Hook Attach, Re-Entrancy Guard & Export-Resolution Seam
├── ending.rs                       # What the engine may do while its process ends - ADR-019
├── winstr.rs                       # Win16 String, UTF-16 Encoding & COM-Task Allocators
├── persist.rs                      # Loud-Failure JSON State Persistence (load/persist)
├── file_lock.rs                    # Lock Between Processes for Replaceable State Files
│
├── registry/                       # Registry Isolation
│   ├── mod.rs                      # Registry module export & initialization
│   ├── store.rs                    # In-Memory Hive, Ancestor-Aware Tombstones & Op Model
│   ├── journal.rs                  # Append-Only Op Journal, Replay & Compaction (registry.jsonl)
│   ├── change_counter.rs           # Shared Count of Journal Appends, Asked Before Every Read
│   ├── user_folders.rs             # Folder Values Beneath the Overlay, Naming `Home`
│   ├── enumeration.rs              # Host+Overlay Merged Listing & Per-Handle Snapshot Cache
│   ├── handle_table.rs             # Virtual Handle Table, Key Scope & Pseudo-Handle Mapping
│   ├── key_name.rs                 # One Name per Key: Kernel Names & HKEY_USERS Aliases
│   ├── native.rs                   # ntdll Detour Hooks
│   ├── native_keys.rs              # ntdll Detour Hooks That Describe, List & Copy Keys
│   └── hooks.rs                    # Win32 (KernelBase / advapi32) Detour Hooks
│
├── process/                        # Process Isolation
│   ├── mod.rs                      # Process module export & initialization
│   ├── hooks.rs                    # CreateProcessW / A / AsUserW / WithTokenW / WithLogonW Detour Hooks
│   ├── environment.rs              # Puts the engine's variables back into a child's environment
│   ├── shell_execute.rs            # ShellExecute(Ex)W / A Detours
│   ├── elevation.rs                # Refuses starts as administrator that would leave the engine
│   ├── open.rs                     # Opens links and files with the profile's applications - ADR-018
│   ├── startup_info.rs             # Takes out of a child's start information what holds only in the caller
│   └── held.rs                     # Second check of children the application created suspended
│
├── credentials/                    # Credential Store Isolation
│   ├── mod.rs                      # Credentials module export & initialization
│   ├── sealed.rs                   # Encryption With the Profile's Own Key (secrets.key)
│   ├── protection.rs               # CryptProtectData / CryptUnprotectData Detours
│   ├── keys.rs                     # Saved Private Keys (keys.json)
│   ├── key_storage.rs              # NCrypt* Detours: Named Keys, Given From Memory
│   ├── vault.rs                    # Portable Credential Vault, keyed by target+type (credentials.json)
│   └── hooks.rs                    # Cred* API Detours
│
├── instance.rs                     # Names of a single instance, per profile - ADR-016
├── locks.rs                        # The engine's locks, which never wait for a stopped thread - ADR-019
├── startup.rs                      # Refuses what would have Windows start a program - ADR-011
│
└── shell/                            # Shell & Profile Isolation
    ├── mod.rs                        # Shell module export & initialization
    ├── folders.rs                    # SHGetKnownFolderPath, GetUserProfileDirectoryW
    ├── environment.rs                # Environments Windows builds from the user's profile
    ├── identity.rs                   # AUMID in the Profile's Namespace (policy & hooks)
    ├── badge.rs                      # The Profile's Overlay Badge & Monitor
    └── badge_icon.rs                 # Draws the Badge or Loads the User's Icon
```

### B. `crates/ppm/src/`
```
crates/ppm/src/
├── main.rs                         # CLI Entrypoint (parse -> resolve root -> log sinks -> execute -> exit code)
│
├── cli/                            # Command-Line Interface Layer
│   ├── mod.rs                      # Cli/Commands Definitions & Dispatch
│   ├── logging.rs                  # Console (stderr) & rotating file log sinks
│   ├── progress.rs                 # Progress bars for the install cycle
│   └── commands/                   # One Module Per Command
│       ├── init.rs  run.rs  check.rs  install.rs  update.rs  uninstall.rs
│       └── clean.rs  link.rs  list.rs  schema.rs  validate.rs
│
├── core/                           # Core Domain
│   ├── mod.rs
│   ├── app_list.rs                 # AppList: the held catalog and the user's list as one
│   ├── arch.rs                     # CpuArch, ArchTarget & Win32 CPU Detection (GetNativeSystemInfo)
│   ├── config.rs                   # AppManifests, AppDefinition (serde/schemars), reference checks
│   ├── layout.rs                   # PortableLayout: the single owner of on-disk locations
│   ├── log_file.rs                 # The rotating file under .ppm/logs each program writes to
│   ├── opens.rs                    # The links and files an application opens, with the arguments for each
│   ├── profiles.rs                 # Profiles, Profile (serde/schemars), checks against the AppList
│   ├── registered.rs               # The links applications registered themselves in a profile - ADR-018
│   ├── relpath.rs                  # Relative paths confined to their base directory
│   ├── root.rs                     # Root Resolution
│   ├── schema.rs                   # JSON Schema artifact writer
│   ├── wiring.rs                   # provides & use: who answers a command or opens a link or file - ADR-017, ADR-018
│   └── assets.rs                   # Embedded per-machine engine builds
│
├── engine/                         # Engine Domain
│   ├── mod.rs
│   ├── commands.rs                 # The profile's commands on PATH, and what opens links and files - ADR-017, ADR-018
│   ├── init.rs                     # Workspace Scaffolding (.ppm/, Apps/, the default profile)
│   ├── profiles.rs                 # Enables and disables applications; moves an older root over - ADR-015
│   ├── runner.rs                   # Process Execution
│   ├── scripts.rs                  # The commands that are scripts of their publisher - ADR-017
│   ├── rights.rs                   # Ordinary User or Administrator - ADR-012
│   ├── running.rs                  # Which installed applications run, and in which profile
│   └── launcher.rs                 # Launcher Scripts: attached (console) or detached (GUI) by PE subsystem
│
└── package/                        # Package Domain
    ├── mod.rs
    ├── catalog.rs                  # Catalog download, signature and age checks, hand-over of 0.1/0.2 entries
    ├── pe_info.rs                  # PE Version Header Extractor (GetFileVersionInfoW)
    ├── version.rs                  # Version Resolution & Update Checking
    ├── http.rs                     # HttpClients built once per command (User-Agent, timeouts, trust roots)
    ├── downloader.rs               # HTTPS-only Downloader, reporting progress and cancellable
    ├── install.rs                  # Dependency ordering and the install cycle, watched by an InstallObserver
    ├── install/install_over_https.rs # End-to-end install against a local HTTPS release host
    ├── extractor.rs                # Archive Extractor (NSIS-7z, 7z, Zip, Tar/gzip, CAB, MSI) & atomic swap-in
    ├── msi_layout.rs               # MSI Directory/Component/File/Media tables -> administrative-image paths
    ├── removal.rs                  # uninstall (dependents-aware) and clean (cache, interrupted-install debris)
    └── sanitizer.rs                # Post-Install Cleanup
```

### C. `crates/injection/` and the engine-build crates
```
crates/injection/                   # Shared by ppm (root launch) and redirector (children) - ADR-007
├── build.rs                        # Compiles vendored Microsoft Detours once per target
└── src/
    ├── lib.rs                      # inject_suspended: machine -> engine choice -> Detours
    ├── detours.rs                  # Detours API (extern "system")
    ├── machine.rs                  # Machine of a process / of the host
    ├── engine.rs                   # choose_engine (pure), ANSI path encoding
    ├── image.rs                    # The import directory of another process's executable
    └── helper.rs                   # Helper-route handshake: the helper verifies, the injector confirms

crates/profile/                     # The portable profile's folders and variables, shared by ppm and redirector
crates/registry-overlay/            # A profile's registry layer: its data and how the journal is read, for ppm and redirector
crates/command-shim/                # The program under each command's name in a profile, and its table - ADR-017
crates/engine-x86/                  # redirector.dll built for i686, embedded by every ppm
crates/engine-x64/                  # redirector.dll built for x86_64, embedded by ARM64 ppm
crates/probe-x86/                   # test-probe built for i686 (cross-bitness e2e)
crates/probe-x64/                   # test-probe built for x86_64 (emulated-x64 e2e on ARM64 only)
```

### D. `crates/desktop/`
```
crates/desktop/                     # ppm-desktop.exe: the window, over the ppm library - ADR-009
├── assets/                         # Icon (drawn by tools/make_icon.py) and the light and dark theme
└── src/
    ├── main.rs                     # Entry: root, log file, theme, window
    ├── library.rs                  # What the root offers and holds, read in one go
    ├── icons.rs                    # Icons taken from the applications' executables
    ├── jobs.rs                     # Install, update, uninstall: one at a time, on a background thread
    ├── updates.rs                  # The check for newer releases
    ├── main_window.rs              # State and actions
    └── main_window/                # Pages, bottom bar and dialogs
```

### E. Verification Probe & Integration Tests
```
crates/test-probe/                  # Isolated probe package (bin-artifact dev-dependency of ppm)
├── src/main.rs                     # Suite Dispatcher (--child / --echo-args / --run / --once / --help modes)
├── src/single_instance.rs          # An Application That Runs Once, as Two Profiles Start It
├── src/support.rs                  # UTF-16 Marshalling Helpers
└── src/suites/                     # One Suite Per Isolation Boundary
    ├── registry.rs                 # Registry Copy-on-Write (against a harness-seeded host tree)
    ├── registry/ansi.rs            # ANSI and legacy registry entry points
    ├── shell.rs                    # Known-Folder Redirection
    ├── credentials.rs              # Credential Vault
    ├── injection.rs                # Child-Process Re-Injection
    ├── identity.rs                 # Taskbar AUMID Contract
    └── startup.rs                  # No Start by Windows Itself

crates/ppm/tests/
├── e2e_isolation.rs           # Integration test consuming the probe via CARGO_BIN_FILE_* edge
├── e2e_support/host_registry.rs    # Seeds a real HKCU tree per run; asserts it is left unchanged
├── init_semantics.rs               # `ppm init` idempotency and engine deployment
├── package_extraction.rs           # Extractor fixtures (zip, 7z/LZMA2, CAB, MSI embedded/external)
└── fixtures/                       # Sample archives
```

The toolchain is pinned to a dated nightly in `rust-toolchain.toml`; `.cargo/config.toml` opts into
the `bindeps` unstable feature that enables the bin-artifact dependency edge above.

---

## 6. Build & Test Workflow

```bash
# Run unit and integration test suite (probe builds automatically as a bin-artifact dev-dependency)
cargo test --workspace

# Run static analysis and clippy lints
cargo clippy --workspace --all-targets

# Compile release binaries (dev-dependencies absent from release graphs - probe never leaks)
cargo build --release
```

**Build Output**: `target/release/ppm.exe`; `cargo build --release -p ppm-desktop` adds the window.
