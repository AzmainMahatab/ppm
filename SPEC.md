# Specification

Behavioral contracts and invariants. Audience: contributors and integrators.

## 1. Root Resolution Contract

The portable root is resolved with strict precedence:

1. `PPM_ROOT` environment variable, if it names an existing directory.
2. The current working directory, if it carries a portable environment
   (`.ppm/apps.json` exists).
3. The executable's directory, walked up from known engine layouts
   (`.ppm`, `Engine`, `lib`, `dist` parents; `release`/`debug` grandparent).

All subsequent paths (`.ppm/`, `Apps/`, `Profiles/`) are relative to this root.

## 2. Manifest Contract

A root's applications come from two lists: `.ppm/catalog.json`, the catalog as last downloaded
(2.2), and `.ppm/apps.json`, the user's own (schema at `.ppm/apps.schema.json`). Where both define
an id, the user's entry counts. An entry defines an application:

* Identity: unique app id (map key; ASCII letters, digits, `.`, `_`, `-` only, because it names
  the root launcher and is written into it; not `host` or `none`, 2.3), display `name`, `target_dir`, `executable`. An entry
  without `executable` is a runtime other applications depend on: it cannot be started, gets no
  launcher, and counts as installed when its folder is there. An application is started in the
  folder of its `executable`.
* Distribution: `version_check` (remote release endpoint) and `package` (archive type).
  Where the archive holds an installer that keeps the application in a 7-Zip archive of its own,
  `package.inner_archive` names that archive; only its content is installed.
* Optional `dependencies` (list of app ids — must be acyclic) and `post_install`.
* Optional per-architecture support restrictions.
* Optional `requires_ppm`: the oldest `ppm` that can use this catalog entry.
* Optional `administrator` (default `false`): start the application as administrator (3.5).
* Optional `provides.commands`: the commands other applications of a profile may start, by name without
  `.exe`, and the program inside `target_dir` that each one is: an `.exe`, or the publisher's script for it
  (`.cmd` or `.bat`). Ex: `{ "git": "cmd/git.exe", "code": "bin/code.cmd" }`.
* Optional `provides.opens`: the links and files `executable` opens for other applications of a profile, as URL
  schemes and file extensions. Ex: `["https", ".pdf"]`. It gets `default_args` and then the link or full path.
  Where an application needs more, an object names the arguments of each, one of which holds `{target}` once.
  Ex: `{ "zoommtg": ["--url={target}"] }`. Links an application registers by itself need no entry (2.3).

`ppm schema` regenerates the JSON Schemas via `schemars`; `ppm validate` checks both lists
together, and the profiles (2.3) against them.

### 2.1 Manifest Strictness and Freshness

- Unknown fields are rejected at every level of `apps.json`, `version_check` variants included (`deny_unknown_fields`; each variant is its own struct because serde ignores the attribute on an internally tagged enum): typos fail loudly at load time instead of being silently dropped.
- Every path a manifest field contributes (`target_dir`, `executable`, `extract_subpath`, `inner_archive`, `post_install` rules) must be relative and free of `..`, so it cannot leave the directory it is joined onto. Archive entry names are held to the same rule during extraction.
- Every dependency must name an application of either list; `ppm validate` also rejects cycles.
- `apps.schema.json` and `profiles.schema.json` are derived artifacts: generated from the Rust type model by `ppm init`, tracked for editor tooling, and guarded by drift tests - a schema/type mismatch fails the test battery.
- `ppm init` creates an empty `apps.json` where none exists and never changes one that does. The only change `ppm` makes to it is taking out entries that are exactly what 0.1 or 0.2 wrote there, once the catalog offers them.

### 2.2 The Catalog

The catalog is maintained in [`ppm-catalog`](https://github.com/AzmainMahatab/ppm-catalog) and
published as `catalog-v1.json` (ADR-010):

```jsonc
{
  "catalog": "{\"format\":1,\"published\":1798250000,\"apps\":{…}}", // the signed text
  "signature": "untrusted comment: …"                               // minisign, Ed25519
}
```

- `init`, `check`, `install` and `update` download it first, and so does the window when *Add apps* is opened (at most once an hour) and when it looks for updates. `run`, `list` and every other command never do. A failed download is a warning, and the command goes on with the catalog the root holds.
- It is refused, and the root's own kept, unless one of the keys embedded in `ppm` signed exactly this text, its `format` is known, and it was not published before the one the root holds.
- Entries are read one by one. One whose `requires_ppm` is newer than this `ppm`, or that does not deserialize, is listed as needing a newer `ppm`; the others are unaffected. In the user's `apps.json` a mistake fails the whole file (2.1).
- For an application that is no longer in the catalog, or whose entry this `ppm` no longer understands, the root keeps the last definition it understood. It can be opened and uninstalled, but not installed or updated.

### 2.3 Profiles

`.ppm/profiles.json` defines the profiles (ADR-015). Installed programs are shared; everything an
application saves belongs to the profile it runs in.

```jsonc
{
  "$schema": "./profiles.schema.json", // optional
  "default": "work",                   // optional; "default" when absent, and must be defined below
  "profiles": {
    "work": {                          // the id, and the folder's name under Profiles/
      "name": "Work",                  // optional; the id when absent
      "badge": { "color": "#2563eb", "label": "W" }, // optional; or { "icon": "rel/path.ico" } (.ico, .png)
      "apps": ["vscode", "firefox"],
      "env": { "GIT_AUTHOR_EMAIL": "me@company.com" }, // optional; 3.4
      "use": {                         // optional; who answers a command and opens a link or file
        "prefer": ["git"],             // optional; app ids, and "host" for the PC's programs
        "fallback": "host",            // host (default) | none
        "commands": { "ssh": "host" }, // optional; an app id | host | none
        "opens": { ".pdf": "firefox", "mailto": "host" } // optional; an app id | host | none
      }
    }
  }
}
```

- Unknown fields are rejected at every level. An id uses the characters of an app id, must be a name Windows takes for a folder as it is (no `..`, no trailing dot, no device name), and may not differ from another only in case.
- Applications are started and installed in the default profile, or in the one `-p <id>` names (`run`, `install`, `uninstall`, `link`, `list`).
- `badge` is drawn on the taskbar buttons of the profile's applications: a disc in `color` with `label` on it, in white, or in black where the colour is too light for white, or the picture in `icon`. Without `badge` it is a teal disc with `P`. A picture that cannot be read is reported in the engine's log, and the usual badge is shown.
- `apps` names what the profile uses. An application not named there is not started in it. Dependencies are not named: they come along. `ppm validate` reports ids that neither list has and entries that cannot be started; when an application starts, they are ignored.
- **Commands** (ADR-017). An application finds the commands the installed applications of its own profile offer (`provides`, 2), and what they depend on. Who answers one is decided in this order:
  1. what `use.commands` says about it;
  2. the first of `use.prefer` that offers it, or the PC once `host` is reached;
  3. the application that offers it. Of several, the first by id; `ppm validate` names them.

  For a command nobody offers, `use.fallback` decides: `host` leaves the PC's programs on `PATH`, `none` only what lies in Windows' own folder. A program of the PC started this way runs in the profile. A command set to `none` fails with exit code 127 and says that the profile turned it off, and so does one whose chosen application is not installed. `ppm validate` fails for an application in `use` that the profile does not have or that does not offer the command.

  A command that is a script gets the caller's arguments as that script would, also in a shell such as Git Bash when the publisher has a script without an extension beside it. Programs that look only for `.exe` files do not find it.
- **Links and files** (ADR-018). What an application opens with the shell goes to the application of its profile that offers the URL scheme or file extension (`provides.opens`, 2), decided in the same order, with `use.opens` in the place of `use.commands`. The PC's own choice, also one its user made, does not count then. For what nobody offers, `"fallback": "host"` leaves the choice to the PC, and `none` allows only programs and Store apps in Windows' own folder (Ex: the Settings) and programs in the root. What is set to `none`, or whose chosen application is not installed, is answered as something no program is registered for (`ERROR_NO_ASSOCIATION`), and the engine's log says why. An application that asks Windows with `AssocQueryStringW` which program opens something is told the same. A program itself (`.exe`, `.com`, `.bat`, `.cmd`) and a folder are never directed.

  An application also offers the links it registered in the profile itself (a class with `URL Protocol` in its registry layer), with the arguments it registered. They count from the next start of an application on, and wherever the root lies by then. What the entry says about the same link wins. File types an application registers are not taken over, and neither are links whose command does not start the entry's `executable`.
- Both are brought up to date when an application of the profile starts.
- `install` adds what was asked for to the profile, not the dependencies. `uninstall` takes the application out of every profile once no copy is left; `uninstall -p` takes it out of one, and removes the program when no other profile uses it. None of them touches `Profiles/`.
- The root has a launcher for each installed application of each profile: `<app>.bat` starts it in the default profile, `<app>@<profile>.bat` in another.
- An application can run in several profiles at the same time. The engine in each process creates an event named `Local\PPM.Portable.<root-hash>.<profile-hash>.running.<process id>` (3.1), by which `ppm` tells them apart.
- Without the file, `ppm` creates it with one profile, `default`, that uses the installed applications.
- **A root from before profiles** has its state in `.ppm/system/` and `Home/`. The first `run`, `init`, `install`, `update`, `link` or `uninstall` moves both into the default profile. It refuses while an application of the root runs, and names it. When both places hold files, it reports them and changes neither; an old folder without files is removed.

## 3. Isolation Boundary Contracts

| # | Boundary | Guarantee |
| :--- | :--- | :--- |
| 1 | Registry (CoW) | Host reads fall through unchanged; writes and deletes are kept, with tombstones, in `Profiles/<id>/system/registry.jsonl`. A deleted key masks host-only children through ancestor resolution. Enumeration presents one merged listing - host entries minus overlay masks plus overlay additions - and `RegQueryInfoKeyW` reports counts drawn from that same listing. The current user's hive is one place, whether reached as `HKEY_CURRENT_USER` or under `HKEY_USERS`. `HKEY_CLASSES_ROOT` shows the classes the application registered for its user or the PC. The guarantee holds for calls made directly to `ntdll.dll` too. A hive file an application loads for itself is its own and left alone. Not covered: a wait for changes to a key does not end when the application changes it, a transaction is not undone, and renaming a key is refused. A key handle the engine did not see being opened is named by asking Windows; a `Reg*` mutation on one that has no name in the machine or user hives is refused with `ERROR_INVALID_HANDLE` rather than written through to the host. See 3.3 for durability. |
| 2 | Process Spawning | Every spawned child is re-injected with the engine and inherits all boundaries, through `CreateProcessW`, `CreateProcessA` **and** `CreateProcessAsUserW` - each reaches `CreateProcessInternal*` independently, so all three are intercepted - and through `CreateProcessWithTokenW` and `CreateProcessWithLogonW`, where a Windows service starts the child on the caller's behalf. A child of the last two receives the caller's environment unless the caller supplies one. Where an environment the caller supplies lacks `PPM_ROOT`, `PPM_PROFILE`, `PPM_PROFILE_DIR` or `PPM_BADGE`, the engine adds it, so the child stays in the profile; an engine without a profile does not load, and its process does not start. A child the application creates suspended is checked again when it is resumed, because the application may have changed it. Injection is fail-fast: if the engine cannot verify a child as injectable (mitigation-policy query failure), cannot inject it, cannot start it, or the engine itself is missing, the spawn fails with the real OS error - a child never runs unisolated except when its own mitigation policy (CIG/ACG) forbids injection, in which case it runs in its own sandbox by documented design. `ppm run` applies the same rule to the root launch: a missing engine is an error, never a silent unisolated launch. Every process - root or child - is injected with the engine build for the machine it runs as (x86, x64, ARM64), across bitness through a Detours helper; the one combination with no route, an x64 child of an x86 process on an ARM64 host, is refused with `ERROR_NOT_SUPPORTED`. The engine path reaches the loader in the system ANSI code page (or as its 8.3 short name); a root path with neither form is refused with that cause (ADR-007). |
| 3 | Credentials | Credentials are stored in `Profiles/<id>/system/credentials.json`, indexed by target name *and* credential type. The host credential store is never written, never deleted from, and never enumerated into the application. Every call reads the file, and a change holds a lock from the read to the write, so the processes of an application see and keep each other's credentials; a change that cannot be saved fails. What an application encrypts for its user (`CryptProtectData`) is encrypted with a key of the profile, `Profiles/<id>/system/secrets.key`; data Windows encrypted before is still opened by Windows, on the PC where it was made. Private keys an application saves by name (`NCryptCreatePersistedKey`) are kept in `Profiles/<id>/system/keys.json`; the key of a certificate is on the host as well, where Windows' TLS looks for it. Not covered: keys saved with the older `CryptAcquireContext`, and certificates imported with their key. See 3.2 for the at-rest representation. |
| 4 | Shell Paths | Every folder whose Windows default lies in the user profile resolves to the same place under the profile's `Home/`, through the known-folder, CSIDL and item-list APIs, and is created when missing. Where the host user moved a folder to (Ex: `Downloads` on another drive) is ignored. The registry keys that record these folders (`User Shell Folders`, `Shell Folders`) name the same places. So do the environments Windows builds from the user's profile (`CreateEnvironmentBlock`, `ExpandEnvironmentStringsForUser`). The Start menu folder, which Windows makes for every user, exists before the application starts. Machine-wide folders such as `ProgramData` keep their host path, unless the application's `env` block sets the `ProgramData` variable: the folder APIs then name that place too. |
| 5 | Process Identity | An identity of its root and profile exists from the first instant of process execution; app-initiated identity calls are re-parented into the same namespace. |
| 6 | Startup | Windows never starts a program for an application, because it would start it without the engine. The Task Scheduler's COM classes are refused with `E_ACCESSDENIED` and `RegisterApplicationRestart` with `E_FAIL`. An application that runs as administrator is refused Explorer's `ShellWindows` class the same way, through which it would have Explorer start a program without those rights. `Run` entries and startup shortcuts are kept in the portable root by boundaries 1 and 4 (ADR-011). |
| 7 | Single Instance | An application that runs once does so in each profile, beside a copy installed on the PC. A mutex named by a file under `Apps/` has the namespace of 3.1 in its name, and so has a pipe whose name contains the name of such a mutex. Mutexes of system libraries and all other pipes keep their names (ADR-016). |

### 3.1 Identity Format

```
PPM.Portable.<root-hash-16hex>.<profile-hash-16hex>.<identity>
```

* `root-hash`: FNV-1a-64 over the canonicalized, lowercased deployment root —
  stable across reboots and path-case differences.
* `profile-hash`: the same over the lowercased profile id.
* `identity`: application name injected by the runner (`PPM_APP_NAME`), falling
  back to the executable stem.

Two deployment roots, or two profiles of one root, therefore never share the same identity, regardless of the
application's own `SetCurrentProcessExplicitAppUserModelID` calls.

### 3.2 Credential Store At Rest

Credential blobs are stored hex-encoded. That is an encoding, **not** encryption: anyone who
can read `Profiles/<id>/system/credentials.json` can recover every secret in it.

This follows from the goal rather than from an omission. A store that must decrypt itself on
any machine the volume is plugged into has nowhere to keep a key that an attacker holding the
volume does not also hold. DPAPI would bind the file to one user on one machine and destroy
portability; a key kept beside the ciphertext protects nothing while claiming to.

Applications that encrypt their own files with `CryptProtectData` expect a key from the system.
They get one kept in `Profiles/<id>/system/secrets.key`, so that their files stay readable on the next
PC. It does not protect them from whoever holds the volume: a browser's saved sign-ins can be
read by anyone who has the folder. See [ADR-013](docs/adr/013-encrypt-for-the-portable-root.md).
The private keys in `Profiles/<id>/system/keys.json` are readable in the same way.

The guarantee this boundary provides is therefore **isolation, not confidentiality**:
application secrets never reach the host credential manager, and the real user's secrets never
reach the application. Treat the deployment volume itself as the secret.

### 3.3 Registry Durability

`registry.jsonl` is an append-only journal: one JSON record per line, one line per intercepted
mutation, replayed in order at process attach. A record is written with a single append, which
Windows makes atomic with respect to the end of file, so concurrent injected processes interleave
whole records.

Two properties follow, neither of which the previous whole-hive snapshot file could provide:

* A write costs one small append instead of re-serializing the entire hive, so writing n values
  is O(n) rather than O(n squared).
* No writer can erase another writer's data, because no writer rewrites the file. An application
  running a dozen injected processes previously lost whichever keys the last snapshot did not
  happen to contain.

A process adopts other processes' records before it writes one of its own, and reads its own
records back in file order, so writers converge. A record without its line end is still being
written and is left for the next read.

A journal several times larger than its content is compacted at attach: the hive is written as one
snapshot to a new file, which then replaces the journal, so an interruption leaves one of the two
complete. A lock file beside it (`registry.lock`) keeps other processes from writing meanwhile, and
records they wrote before are part of the snapshot. The first record counts the compactions, which
is how a process notices that its read position is no longer valid.

Before a read it adopts whatever other processes have written; a counter in shared memory, kept in
`registry.lock`, tells whether there is anything, so other reads are served from the in-process hive.

The journal is collapsed to a single `snapshot` record at attach, when it has grown to several
times the size of the snapshot it would collapse to. Exclusivity for that rewrite comes from
opening the file with no sharing, so it never runs beside an appender; a reader whose offset the
rewrite invalidated detects the shrink and replays from the start. A pre-journal `registry.json`
is migrated into the journal's first snapshot record rather than discarded.

### 3.4 Launch Environment Precedence

Highest wins; conflicts resolve case-insensitively, and duplicate keys never reach the child block:
1. Portable core vars - `USERPROFILE`, `HOME`, `HOMEDRIVE`, `HOMEPATH`, `LOCALAPPDATA`, `APPDATA`, `TEMP`, `TMP`, `WEBVIEW2_USER_DATA_FOLDER`, `PPM_ROOT`, `PPM_PROFILE`, `PPM_PROFILE_DIR`, `PPM_BADGE`, `PPM_APP_NAME`. These are the isolation boundary itself and cannot be redefined by any configuration file.
2. The profile's `env` block (2.3).
3. The launching app's `env` block.
4. `global_env` blocks of the entries the profile uses, its `apps` and everything they depend on, so an engine entry (e.g. `webview2`) provisions its SDK variables from its own block. Whether the entry is installed does not matter.

Values expand the templates `{root}`, `{profile}` (the profile's folder), `{home}` and `{arch}`.

`PATH` begins with the profile's commands (2.3), whatever sets the rest: one of the blocks above, or the `PATH`
`ppm` was started with, without the folders of other profiles.

The host's `OneDrive*` variables are dropped: they name the host user's cloud folder. The templates also expand in an application's `default_args`.

### 3.5 Administrator Rights

An application runs as an ordinary user (ADR-012), whether its program demands more or `ppm` itself
runs as administrator. With `"administrator": true` it runs as administrator:

| `administrator` | `ppm` runs as ordinary user | `ppm` runs as administrator |
| :--- | :--- | :--- |
| absent or `false` | with the user's rights | administrator rights are given up for the application |
| `true` | Windows asks the user at each start; a refusal is an error | as administrator |

`ppm run` returns the application's exit code in every case. An elevated `ppm` refuses to start an
ordinary application from a folder that only administrators can write to. A program started by its
path has no entry and runs as an ordinary user.

A program an ordinary application asks the shell to start as administrator (the `runas` verb) is
refused with `ERROR_CANCELLED`, as when the user declines. An application that runs as administrator
starts it as its own child, with the engine.

### 3.6 Known Limits

What an application can still leave on the host, or finds not working. Found by surveying kinds of
applications on GitHub's x64 and ARM64 machines (`tools/probes/app_kinds`, 2026-12-27); a use the survey
does not contain can have a gap that is not listed.

**To be closed.** The roadmap pages say how, and name the applications found.

| Limit | What happens | Roadmap |
| :--- | :--- | :--- |
| Passwords saved through `PasswordVault` | They are stored in the host user's vault and are missing on the next PC. | [R60](docs/roadmap/R60.md) |
| Programs started through WMI (`Win32_Process`) | A Windows service starts them without the engine, on the host's profile. | [R61](docs/roadmap/R61.md) |
| Cookies of WinINet | The application and the host's applications see each other's. | [R62](docs/roadmap/R62.md) |
| Registry: renaming and waiting for changes | `RegRenameKey` is refused, and a wait does not end when the application changes its own key. | [R63](docs/roadmap/R63.md) |
| An x64 program started by an x86 application on an ARM64 PC | The start is refused with `ERROR_NOT_SUPPORTED`. | [R64](docs/roadmap/R64.md) |
| A COM server in a program of its own, registered by the application | Windows reports the class as not registered. | [R65](docs/roadmap/R65.md) |

**Accepted**

| Limit | What happens | Why it is accepted |
| :--- | :--- | :--- |
| Certificates | The user's certificate store, and certificates imported with their key, stay on the host. A key saved by name is copied to the host when it becomes the key of a certificate; if the user has another key of that name there, tying it to the certificate fails. | Windows' TLS looks for the key in the host's profile, from a service of its own (ADR-014). |
| Keys saved with the older functions (`CryptAcquireContext`) | The key file is written to the host's profile and is missing on the next PC. | They share their folder with the certificate store. No application was found that needs them moved ([R59](docs/roadmap/R59.md)). |
| Registry transactions | A transaction is not undone. | No application was found that needs it ([R57](docs/roadmap/R57.md)). |
| Settings of the PC changed with `SystemParametersInfo` (Ex: the keyboard delay) | The change applies to the host and is saved there. | The setting is the host user's, not the application's. |
| Notifications | Windows keeps an entry with the application's identity under `PushNotifications\Backup` in the host's registry. | A Windows service writes it. It holds no content of the notification. |
| Programs looked for in a fixed folder (Ex: VS Code and `C:\Program Files\Git`) | The application starts the PC's program, in the profile, although an application of the profile offers the command. | It does not ask for the command ([R66](docs/roadmap/R66.md)). |
| Commands that Windows has in `System32` (`curl`, `tar`), started by a program and not from a shell | `CreateProcess` looks in `System32` before `PATH`, so the one of Windows answers. | That order is Windows' own (ADR-017). |
| Links and files opened as an item or menu command of the shell, or through a shortcut (`.lnk`, `.url`) | The PC's program opens them, in the profile. | Such a request names no file or link to the engine ([ADR-018](docs/adr/018-open-links-in-the-call.md)). |
| An application that asks whether it is the default (`IApplicationAssociationRegistration`) | It is told the PC's choice. | The answer is the name of a class the application registered, and a portable one has none. It does not change what opens ([ADR-018](docs/adr/018-open-links-in-the-call.md)). |

**Not verified**

* Discord's saved key: the test fixture makes the calls of its published source code; Discord itself was
  not signed in to.
* Carrying a saved key from one physical PC to another. The tests save a key and open it again on the same
  machine.
* Whether Zoom or Teams use a feature listed here. The compatibility check starts them without signing in.

## 4. On-Disk Layout Invariants

```
.ppm/apps.json          the user's own applications
.ppm/catalog.json       the catalog as last downloaded (2.2)
.ppm/profiles.json      the profiles and the applications each one uses (2.3)
.ppm/profiles.lock      held while ppm changes profiles.json or moves an older root over
.ppm/*.schema.json      generated schemas
.ppm/lib/<machine>/     redirector64.dll + redirector32.dll per 64-bit machine (deployed by init; ADR-007)
.ppm/cache/             download staging
.ppm/logs/              ppm.<date>.log, redirector.<date>.log (daily, 7 kept; filter: PPM_LOG, default info)
Apps/<arch>/<target>/    installed binaries
Profiles/<id>/Home/      the applications' user profile
Profiles/<id>/system/    registry.jsonl (op journal), credentials.json, keys.json, secrets.key, *.lock (their locks)
Profiles/<id>/system/bin/  the profile's commands (2.3), and commands.json with what each one starts
Profiles/<id>/system/open/ what opens the profile's links and files (2.3): opens.json, and a program for each application
```

## 5. Probe & Exit-Code Contract

`test-probe` runs a suite for each of the boundaries 1 to 6 sequentially under full injection. Boundary 7
needs several processes in two profiles, and has an integration test of its own:

| Exit code | Meaning |
| :--- | :--- |
| 0 | All six suites passed |
| 1 | Registry suite failure |
| 2 | Shell paths suite failure |
| 3 | Credentials suite failure |
| 4 | Process injection suite failure |
| 5 | Process identity suite failure |
| 6 | Startup suite failure |

Arbitration depth: the process-identity suite additionally sets an app-requested identity
through the real shell32 export and asserts it is re-parented into the same root-scoped
namespace; the shell-paths suite asks every folder API family for profile folders, the
temporary folder and a machine-wide folder that must stay on the host.

Auxiliary modes: `--child` (verify isolated environment in a spawned child),
`--echo-args` (argument passthrough echo), `--once <message>` (an application that runs once: a further
start hands its message to the first one), `--help` (passthrough help).

Fixture applications beside it stand for a kind of program each: `windowed-app` (no console),
`demanding-app` (its manifest demands administrator rights) and `any-processor-app` (.NET
Framework, built for any processor). They report their rights, whether the
engine is loaded and their arguments to `<name>.txt` in the user profile, and exit with 7;
`--start <program> [args...]` has the first two start another program and exit with its code;
`--ask <shell function> <program> [args...]` has them ask for it to run as administrator.

The integration harness (`e2e_isolation.rs`) asserts both process success and
that the process identity suite executed.

## 6. Package Trust and Install Atomicity

### 6.1 Trust model

`ppm` treats **the latest release published by the upstream host as authoritative**. There is no
hash pinning and no trust-on-first-use comparison, because an application that resolves to
"latest" has no hash to pin ahead of time: a changed hash is the expected outcome of a new
release, so warning about one would only train the user to ignore the warning.

That leaves the transport as the trust boundary. Downloads are therefore refused unless the URL's
scheme is `https`, since TLS is the only thing authenticating that the bytes came from the host
the manifest names - and the payload is executed afterwards. A manifest pointing at `http://`
fails the download rather than silently degrading to an unauthenticated fetch.

Stated plainly: whoever controls the release endpoint controls what `ppm` installs and runs. Point
the manifest only at endpoints you would trust with code execution.

The catalog chooses those endpoints for every user at once, so HTTPS alone is not enough for it: it
must also be signed (2.2).

### 6.2 Install atomicity

An install extracts into a staging directory beside the destination, then swaps it in by rename:
the previous installation is moved aside, the new payload is moved into place, and the retired
copy is deleted. Three consequences follow.

* An update **removes files the new release no longer ships**. Copying the payload over the
  previous installation produced the union of both releases, which is how an application ends up
  loading a module its own release notes say was removed.
* The payload is moved rather than copied byte by byte, so install cost does not scale with the
  size of the payload.
* If the new payload cannot be moved into place, the retired installation is restored before the
  error propagates. If a file in the current installation is open - the application is running -
  the update fails and changes nothing.

## 7. Intentional Non-Goals

Events, semaphores, file mappings, named pipes other than those of boundary 7, and host window
discovery are **not** intercepted. An exploration of that boundary is preserved at commit `96554ad`.
Resurrection policy: only what the live e2e probe shows a real application to need, as Microsoft
Teams did for boundary 7. See
[ADR-004](docs/adr/004-reject-kernel-object-and-window-discovery-boundary.md) and
[ADR-005](docs/adr/005-e2e-probe-as-scope-arbiter.md).
