# Portable Package Manager (`ppm`)

[![Language: Rust](https://img.shields.io/badge/Language-Rust_2024-orange.svg)](https://www.rust-lang.org/)
[![Platform: Windows](https://img.shields.io/badge/Platform-Windows_x64%20%7C%20arm64-blue.svg)](https://microsoft.com)
[![License: MPL 2.0](https://img.shields.io/badge/License-MPL_2.0-brightgreen.svg)](LICENSE)

Portable Windows package manager and app runner: carry your applications and their state
(settings, sign-ins, and profile data) in one folder or on a USB drive and use them on any x64 or
ARM64 PC without leaving anything behind. Manage and launch them from the desktop app
(`ppm-desktop.exe`) or the CLI (`ppm.exe`).

`ppm` isolates apps strictly for portability — keeping registry writes, credentials, and profile
data in your portable folder instead of polluting the host PC. It is not a security sandbox and
does not protect the host from untrusted software.

## Features

* **Desktop app** — your applications as icons to open, a catalog to add from, updates and removal,
  in light and dark.
* **A catalog that stays current** — new and corrected applications arrive by themselves, in a
  signed list; `ppm` itself need not be downloaded again.
* **Nothing left behind** — seven isolation boundaries, enforced with Microsoft Detours:
  Copy-on-Write registry, isolated credential vault, shell known-folder redirection,
  child-process re-injection, root-scoped process identity (`AppUserModelID` +
  Portable Mode overlay badge), no start by Windows itself, and single-instance names per profile.
* **Multi-Architecture Package Management** — x64/arm64 binary organization, host-architecture
  routing, dependency-DAG resolution, PE-header version detection, and zip/7z/CAB/MSI installs.
* **Profiles** — work and personal, for example, in one folder: the same installed applications, each
  profile with its own settings, sign-ins and files.
* **Deterministic Portable Layout** — fully self-contained `.ppm/` + `Apps/` + `Profiles/` structure.
* **Verified Isolation** — a live Win32 probe exercises every boundary under full injection
  as part of the standard test suite.

The complete capability matrix lives in [FEATURES.md](FEATURES.md).

---

## Directory Structure

```
<USB_ROOT>/
├── ppm.exe                             # Master CLI & Runner
├── ppm-desktop.exe                     # Desktop app
├── antigravity.bat                     # Application Launchers
├── antigravity-manager.bat
│
├── .ppm/                               # Engine runtime data
│   ├── catalog.json                    # The application catalog as last downloaded
│   ├── apps.json                       # Your own applications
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

## Quick Start (End Users)

1. Download `ppm-<version>-windows-x64.zip` (or `arm64`) from the
   [releases](https://github.com/AzmainMahatab/ppm/releases) and unpack it into any directory or
   the root of a USB flash drive.
2. Open **`ppm-desktop.exe`**, choose *Set up this folder*, and add the applications you want.
   *My apps* then opens them.

The same from the command line, with **`ppm.exe`**. If that is all you use, the smaller
`ppm-<version>-windows-x64-cli.zip` leaves the window out:

1. Initialize the portable environment:
   ```bash
   ppm.exe init
   ```
2. Pick applications and install them:
   ```bash
   # List the catalog
   ppm.exe list

   # Install one for the current host CPU
   ppm.exe install notepad-plus-plus

   # (Optional) Install the x64 and arm64 builds, to carry the drive between machines
   ppm.exe install vscode --arch all
   ```
   `ppm.exe install all` installs the whole catalog, which is a large download.

   GitHub limits how many requests one network address may make each hour. If `ppm` reports that
   limit, try again later or set `GITHUB_TOKEN` to a GitHub access token; it needs no permissions
   and is sent only to GitHub's API.
3. Run your applications: double-click `notepad-plus-plus.bat`, or run
   `ppm.exe run notepad-plus-plus`.

### Catalog

Firefox, Visual Studio Code, VLC, KeePassXC and more: `ppm.exe list` shows them all, and each has a
file in [ppm-catalog](https://github.com/AzmainMahatab/ppm-catalog/tree/main/apps), where
applications are added. `ppm` downloads the list when a folder is set up, when it installs or updates
and when it looks for updates, and refuses one that is not signed by the project.

To add an application of your own, or change one of the catalog's, put an entry of the same form
under `"apps"` in `.ppm/apps.json`. `ppm` never overwrites that file, and your entry counts before
the catalog's.

### Verifying a Download

Every release archive is built by the repository's release workflow, which records a signed
build-provenance attestation for it. To confirm that a zip you downloaded is exactly what that
workflow built, from this repository:

```bash
gh attestation verify ppm-v0.1.0-windows-x64.zip --repo AzmainMahatab/ppm
```

`SHA256SUMS.txt` on the release lists the archives' checksums for a check without the GitHub CLI
(`sha256sum -c SHA256SUMS.txt`). v0.1.0's list has Windows line endings; check it with
`tr -d '\r' < SHA256SUMS.txt | sha256sum -c -`.

---

## Command Reference

| Command | Description |
| :--- | :--- |
| `ppm.exe init` | Idempotent: redeploys the engine DLL, regenerates the schemas and downloads the catalog; never overwrites your `apps.json` or `profiles.json`. Scaffolds `.ppm/lib/`, `.ppm/cache/`, `.ppm/logs/`, `Apps/x64/`, `Apps/arm64/` and the default profile's folder. |
| `ppm.exe check [--arch <x64\|arm64\|all>]` | Downloads the current catalog, then queries remote release endpoints for the latest versions. |
| `ppm.exe install <app\|all> [--arch <x64\|arm64\|all>] [-p <profile>] [--force]` | Downloads and installs applications, resolving dependency DAGs. An application already at the latest release is left alone; `--force` reinstalls it regardless. What you asked for is added to the default profile, or the one you name. |
| `ppm.exe update <app\|--all> [--arch <x64\|arm64\|all>]` | Upgrades already-installed applications to the latest upstream release - one named app, or every installed app with `--all`. Never installs anything new; a named app that is not installed is an error pointing at `install`. |
| `ppm.exe run [-p <profile>] <app> [args...]` | Auto-detects host architecture and launches the app in the default profile or the one you name, with its state kept there. It runs without administrator rights, even where it demands them; `"administrator": true` in its entry makes Windows ask for them. |
| `ppm.exe list [-p <profile>] [--arch <x64\|arm64\|all>]` | Lists all configured apps, or those of one profile: whether they are installed, which profiles use them, and where they are running. |
| `ppm.exe uninstall <app> [--arch <x64\|arm64\|all>]` | Removes an installed application (all architectures by default), refusing while an installed application depends on it; once no copy remains, removes its launcher and takes it out of every profile. What it saved stays. `ppm.exe uninstall -p <profile> <app>` takes it out of one profile, and removes the program when no other profile uses it. |
| `ppm.exe clean` | Empties `.ppm/cache` and removes the staging/retired folders an interrupted install leaves beside an application. |
| `ppm.exe link [app\|all] [-p <profile>]` | Generates 1-click `.bat` root launchers for the installed apps of every profile, `<app>.bat` for the default one and `<app>@<profile>.bat` for the others - console apps run attached and return their exit code, GUI apps start detached - and removes ppm-generated launchers of apps no longer installed or used. |
| `ppm.exe schema` | Regenerates the JSON Schemas (`apps.schema.json`, `profiles.schema.json`) via `schemars`. |
| `ppm.exe -v <command>` / `ppm.exe -q <command>` | Show debug messages / only warnings and errors on the console (given before the command). |
| `ppm.exe validate` | Validates `apps.json` together with the catalog: strict field parsing, install-relative paths, defined and acyclic dependencies. Then `profiles.json`: the default profile exists, every application in a profile is known and can be started, and what `use` names is there. It also names commands that several applications offer. |

---

## Profiles

Applications are installed once, and `.ppm/profiles.json` says which profile uses which. Each profile has
its own settings, sign-ins and files under `Profiles/<id>/`:

```jsonc
{
  "$schema": "./profiles.schema.json",
  "default": "work", // the profile used; "default" when left out
  "profiles": {
    "work": {
      "badge": { "color": "#2563eb", "label": "W" }, // on its taskbar buttons; or { "icon": "work.ico" }
      "apps": ["vscode", "firefox"],
      "env": { "GIT_AUTHOR_EMAIL": "me@company.com" } // {root}, {profile}, {home} and {arch} expand
    },
    "personal": { "apps": ["firefox", "obsidian"] }
  }
}
```

The window creates and changes profiles too, from the menu beside the search field.

Applications of a profile find each other's commands. With a portable Git in `work`, `git` in a shell in
`work` starts it; `personal` does not see it, and starts the Git of the PC if there is one. An entry in `apps.json`
says what an application offers, for example `"provides": { "commands": { "git": "cmd/git.exe" } }`, and a
profile can choose differently:

```jsonc
"use": {
  "prefer": ["git"], // wins where several offer the same command
  "commands": { "ssh": "host", "gh": "none" }, // the PC's ssh; gh is turned off
  "opens": { ".pdf": "firefox", "mailto": "host" }
}
```

The window shows and sets the same under *Commands and links* in the menu beside the search field.

Links and files work the same way. With `"provides": { "opens": ["http", "https", ".pdf"] }` in the entry of
Firefox, a link clicked in an application of `work` opens in the Firefox of `work`, whatever the PC's default
browser is. Links of its own that an application registers when it starts, such as `vscode:`, need no entry.

`ppm run -p personal firefox`, or the launcher `firefox@personal.bat`, starts an application in another profile
than the default one, also while it runs in that one.

A folder from an older `ppm` becomes the profile `default` by itself. Close its applications before the
first start with the new version. [SPEC.md](SPEC.md#23-profiles) has the details.

---

## Known Limits

A few things still reach the PC, such as certificates and passwords saved through Windows' newer password
store. [SPEC.md](SPEC.md#36-known-limits) lists every known one, and what was not tested.

## Developer Documentation

* [FEATURES.md](FEATURES.md) — capability overview
* [SPEC.md](SPEC.md) — behavioral contracts & invariants
* [ARCHITECTURE.md](ARCHITECTURE.md) — boundary matrix, interception API map, source tree
* [docs/adr/](docs/adr/) — architecture decision records

### Building & Testing from Source

Prerequisites: Windows with the MSVC C++ build tools (Detours is compiled from source) and
`rustup`. `rust-toolchain.toml` pins the dated nightly the build needs for Cargo's `bindeps`
feature; `rustup` installs it on first use.

```bash
# Fetch the vendored Microsoft Detours sources
git submodule update --init

# Compile entire workspace
cargo build --release

# Run full unit and live E2E isolation test suite
cargo test --workspace
```

**Build Output**: `target/release/ppm.exe`, and `target/release/ppm-desktop.exe` with
`cargo build --release -p ppm-desktop`.

### Releasing

The released version is the one `Cargo.toml` declares (`[workspace.package] version`), so the
binary, the tag and the source at the tag always agree:

1. Commit the version bump: `chore(release): x.y.z`, then push and wait for CI.
2. Run the **Release** workflow as a draft: `gh workflow run release.yml -f draft=true`.
3. Try the draft's archives, then publish it: `gh release edit vx.y.z --draft=false --latest`.

The workflow refuses a version that is already released. It builds a full and a
command-line archive for each architecture, smoke-tests each on its own architecture (the binary
must report the release version), attests their build provenance and verifies it, and publishes an
immutable release.
