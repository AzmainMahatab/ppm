# Roadmap

## Goals

- **Purpose**: carry ordinary Windows applications and their state (settings, credentials, and
  profile) in one folder or on a USB drive, and use them on any x64 or ARM64 PC. `ppm.exe` and
  its desktop app `ppm-desktop.exe` install, update, run, and remove them.
- **The host stays clean**: isolation is strictly for portability and zero host pollution —
  keeping an application's registry writes, credentials, and profile in the portable root, not
  defending the PC from untrusted software. If a process cannot be isolated, its launch fails with
  the real error; the only exception is a child whose own security policy forbids injection.
- **Self-contained and relocatable**: everything lives under `.ppm/`, `Apps/` and `Home/`, and
  keeps working when the drive letter, path or PC changes.
- **Trustworthy installs**: downloads use HTTPS, archives cannot write outside their folder, a
  failed update keeps the previous version, the application catalog is signed, and releases carry
  verifiable build provenance.
- **Applications change without a new `ppm`**: the catalog is maintained and published on its own,
  and the user's own entries always win over it.
- **Proven scope**: an isolation boundary ships only when a real application needs it and the live
  probe verifies it on real Windows.
- **Non-goals**:
  - virtualization (VMs, containers, or OS emulation)
  - security sandboxing against untrusted or malicious software
  - encrypting stored credentials: whoever holds the drive holds its secrets
  - kernel drivers
  - platforms other than Windows
- **When these conflict**: isolation, then application compatibility, then features, then speed.

## Review fixes

- [x] R1 Confine manifest and archive paths — no manifest path or archive entry can leave its base directory. [details](docs/roadmap/R1.md#r1-confine-manifest-and-archive-paths)
- [x] R2 Apply `post_install.create_dirs` — the directories a manifest lists are created after install. [details](docs/roadmap/R2.md#r2-apply-post_installcreate_dirs)
- [x] R3 Deterministic app ordering — `install all`, `list`, `check` and launcher generation run in a reproducible order. [details](docs/roadmap/R3.md#r3-deterministic-app-ordering)
- [x] R4 `ppm validate` checks references — undefined and cyclic dependencies are rejected. [details](docs/roadmap/R4.md#r4-ppm-validate-checks-references)
- [x] R5 Electron manifest URLs resolve with `Url::join` — file references in an Electron manifest resolve against the manifest's URL. [details](docs/roadmap/R5.md#r5-electron-manifest-urls-resolve-with-urljoin)
- [x] R6 Engine log filter reads `PPM_LOG`, not the host application's `RUST_LOG` — a host application's `RUST_LOG` no longer changes the engine's logging. [details](docs/roadmap/R6.md#r6-engine-log-filter-reads-ppm_log-not-the-host-applications-rust_log)
- [x] R7 Drop the unused redirector rlib and stale comment; build script de-duplicated with `rerun-if-changed` — the workspace builds without the unused library, and build scripts rerun only on changes. [details](docs/roadmap/R7.md#r7-drop-the-unused-redirector-rlib-and-stale-comment-build-script-de-duplicated-with-rerun-if-changed)
- [x] R8 CI installs the toolchain `rust-toolchain.toml` pins — CI builds with the same toolchain as local builds. [details](docs/roadmap/R8.md#r8-ci-installs-the-toolchain-rust-toolchaintoml-pins)
- [x] R9 Docs corrected — the documentation matches the shipped commands, files and source tree. [details](docs/roadmap/R9.md#r9-docs-corrected)

## Ship what exists

- [x] R10 Land the work on `main` — the reviewed work is on `main` with CI green. [details](docs/roadmap/R10.md#r10-land-the-work-on-main)
- [x] R11 Prove the release workflow — a draft release produces x64 and ARM64 archives, each running on its own architecture. [details](docs/roadmap/R11.md#r11-prove-the-release-workflow)
- [x] R12 Resolve the pending Dependabot GitHub Actions bump — the pending action updates are merged or closed. [details](docs/roadmap/R12.md#r12-resolve-the-pending-dependabot-github-actions-bump)

## Isolation correctness

- [x] R13 Cross-architecture injection — every process, root or child, receives the engine built for the machine it runs as. [details](docs/roadmap/R13.md#r13-cross-architecture-injection)
- [x] R14 Non-ASCII deployment roots — applications launch injected from a root path with non-ASCII characters. [details](docs/roadmap/R14.md#r14-non-ascii-deployment-roots)
- [x] R15 ANSI and legacy registry entry points — ANSI and legacy registry calls see and change only the overlay view. [details](docs/roadmap/R15.md#r15-ansi-and-legacy-registry-entry-points)
- [x] R16 ANSI credential entry points — ANSI credential calls never reach the host credential store. [details](docs/roadmap/R16.md#r16-ansi-credential-entry-points)
- [x] R17 Engine work under the loader lock — attach-time work is safe under the loader lock or justified in an ADR. [details](docs/roadmap/R17.md#r17-engine-work-under-the-loader-lock)

## Package manager

- [x] R18 MSI fidelity — MSI files land where the `Directory` table puts them, from only the cabinets `Media` names. [details](docs/roadmap/R18.md#r18-msi-fidelity)
- [x] R19 Download robustness — an interrupted, stalled or truncated download never passes as a complete one. [details](docs/roadmap/R19.md#r19-download-robustness)
- [x] R20 CAB failure context — a failed CAB extraction reports the cause from both extractors. [details](docs/roadmap/R20.md#r20-cab-failure-context)
- [x] R21 Decide `tar` — tar and tar.gz packages install, with hostile entries refused. [details](docs/roadmap/R21.md#r21-decide-tar)
- [x] R22 Replace `serde_yml` — manifests are parsed by a maintained YAML library with no open advisory. [details](docs/roadmap/R22.md#r22-replace-serde_yml)
- [x] R33 Replace `sevenz-rust` — 7z payloads are extracted by a maintained library with no open advisory. [details](docs/roadmap/R33.md#r33-replace-sevenz-rust)
- [x] R23 `ppm uninstall <app>` and `ppm clean` — an application and its launcher can be removed, and the download cache emptied. [details](docs/roadmap/R23.md#r23-ppm-uninstall-app-and-ppm-clean)
- [x] R24 Decide whether `update` stays — `update` refreshes installed applications only and never installs new ones. [details](docs/roadmap/R24.md#r24-decide-whether-update-stays)
- [x] R25 Launchers that behave like the app — launchers return the application's exit code, and stale ones are removed. [details](docs/roadmap/R25.md#r25-launchers-that-behave-like-the-app)
- [x] R26 Typed manifest paths — an escaping path in any manifest field fails to load. [details](docs/roadmap/R26.md#r26-typed-manifest-paths)
- [x] R27 Strict `version_check` variants — an unknown field inside a `version_check` variant fails to load. [details](docs/roadmap/R27.md#r27-strict-version_check-variants)
- [x] R48 GitHub's request limit — a used-up limit is named in the error, and a user's GitHub token raises it. [details](docs/roadmap/R48.md#r48-githubs-request-limit)

## Observability

- [x] R28 Leveled logging in the CLI — diagnostics go to the console and a rotating log, and stdout carries only data. [details](docs/roadmap/R28.md#r28-leveled-logging-in-the-cli)
- [x] R29 Bounded engine log — the engine log is rotated, bounded and defaults to `info`. [details](docs/roadmap/R29.md#r29-bounded-engine-log)

## Verification and supply chain

- [x] R30 End-to-end install test — a test drives the full install cycle against a local HTTPS server. [details](docs/roadmap/R30.md#r30-end-to-end-install-test)
- [x] R31 Supply-chain gate — advisories, licences and duplicate versions are checked in CI. [details](docs/roadmap/R31.md#r31-supply-chain-gate)
- [x] R32 arm64 CI — the full suite runs natively on a Windows ARM64 runner. [details](docs/roadmap/R32.md#r32-arm64-ci)

## Application compatibility

- [x] R34 Run popular applications and record what breaks — every application in the first catalog has a recorded result for installing, opening, isolation and what it leaves on the host, and each gap found has its own item. [details](docs/roadmap/R34.md#r34-run-popular-applications-and-record-what-breaks)
- [x] R35 First application catalog — the shipped manifest offers popular applications, and each one installs and runs isolated. [details](docs/roadmap/R35.md#r35-first-application-catalog)
- [x] R36 Every user folder resolves into `Home` — no per-user folder an application asks Windows for, nor its temporary folder, names a place on the host. [details](docs/roadmap/R36.md#r36-every-user-folder-resolves-into-home)
- [x] R37 An install that cannot run is refused — an install that reports success has the declared executable, built for the requested architecture. [details](docs/roadmap/R37.md#r37-an-install-that-cannot-run-is-refused)
- [x] R38 Registry records are not lost between processes — a process reads every record other processes append to the registry journal, whatever the timing. [details](docs/roadmap/R38.md#r38-registry-records-are-not-lost-between-processes)
- [x] R39 Firefox runs isolated — Firefox opens with every process isolated or in its own sandbox by its own policy, and leaves nothing on the host. [details](docs/roadmap/R39.md#r39-firefox-runs-isolated)
- [x] R40 Registry writes refused for an unknown key — running the catalog logs no refused registry write. [details](docs/roadmap/R40.md#r40-registry-writes-refused-for-an-unknown-key)
- [x] R41 A compacted registry journal is always noticed — a process reads the registry correctly after another process compacted the journal, however long it waited. [details](docs/roadmap/R41.md#r41-a-compacted-registry-journal-is-always-noticed)
- [x] R42 An up-to-date application is recognised — installing or updating an application that is at the latest release downloads nothing. [details](docs/roadmap/R42.md#r42-an-up-to-date-application-is-recognised)
- [x] R43 Windows' spell checker writes to the host — spell checking in an isolated application leaves the host user's dictionaries unchanged. [details](docs/roadmap/R43.md#r43-windows-spell-checker-writes-to-the-host)
- [x] R44 WebView2 applications stay isolated — started as administrator or not, every WebView2 process carries the engine or is protected by its own policy, and nothing is written to the host. [details](docs/roadmap/R44.md#r44-webview2-applications-stay-isolated)
- [x] R45 Credentials are not lost between processes — processes of one application keep and see each other's saved credentials, and a failed save is reported as failed. [details](docs/roadmap/R45.md#r45-credentials-are-not-lost-between-processes)
- [x] R46 A process sees what another has just written to the registry — a registry read returns the latest value any process of the application has written. [details](docs/roadmap/R46.md#r46-a-process-sees-what-another-has-just-written-to-the-registry)
- [x] R47 Windows' sign-in cache is written on the host — starting Visual Studio Code leaves the host's sign-in cache unchanged. [details](docs/roadmap/R47.md#r47-windows-sign-in-cache-is-written-on-the-host)
- [x] R52 Windows starts no application by itself — an application used through `ppm` leaves no scheduled task, `Run` entry or restart request on the host. [details](docs/roadmap/R52.md#r52-windows-starts-no-application-by-itself)
- [x] R53 Zoom and Microsoft Teams can be carried — both install, open and run isolated on x64 and ARM64, as administrator or not, and leave nothing on the host. [details](docs/roadmap/R53.md#r53-zoom-and-microsoft-teams-can-be-carried)
- [x] R54 Applications run without administrator rights — also when they demand them or `ppm` has them; `"administrator": true` in an entry has Windows ask. [details](docs/roadmap/R54.md#r54-applications-run-without-administrator-rights)
- [x] R55 .NET Framework applications built for any processor run on ARM64 — they no longer end at start with `BadImageFormatException`. [details](docs/roadmap/R55.md#r55-net-framework-applications-built-for-any-processor-run-on-arm64)
- [x] R56 A program an application starts as administrator stays isolated — it is refused, or starts with the engine where the application has the rights. [details](docs/roadmap/R56.md#r56-a-program-an-application-starts-as-administrator-stays-isolated)
- [x] R57 Registry use that failed on the application's own keys — COM classes an application registers, its own hive files, and copying, listing or watching its keys work as in Windows. [details](docs/roadmap/R57.md#r57-registry-use-that-failed-on-the-applications-own-keys)
- [x] R58 Encrypted secrets move with the folder — what an application encrypts for its user, such as a browser's saved sign-ins, can be read on the next PC. [details](docs/roadmap/R58.md#r58-encrypted-secrets-move-with-the-folder)
- [x] R59 Saved encryption keys stay in the folder — a key an application saves by name, as Discord does, is kept in the portable root and moves to the next PC. [details](docs/roadmap/R59.md#r59-saved-encryption-keys-stay-in-the-folder)
- [ ] R60 Windows' newer password store stays in the folder — a password saved through `PasswordVault` is not written to the host. [details](docs/roadmap/R60.md#r60-windows-newer-password-store-stays-in-the-folder)
- [ ] R61 A program started through WMI stays isolated — an application cannot start a program outside isolation through `Win32_Process`. [details](docs/roadmap/R61.md#r61-a-program-started-through-wmi-stays-isolated)
- [ ] R62 Cookies of Windows' built-in web library stay in the folder — an application that uses WinINet neither sees the host user's cookies nor leaves its own. [details](docs/roadmap/R62.md#r62-cookies-of-windows-built-in-web-library-stay-in-the-folder)
- [ ] R63 Renaming and watching registry keys works — an application can rename its own keys, and is told when they change. [details](docs/roadmap/R63.md#r63-renaming-and-watching-registry-keys-works)
- [ ] R64 A 32-bit application starts 64-bit programs on ARM64 — an x64 program started by an x86 application on an ARM64 PC runs isolated instead of being refused. [details](docs/roadmap/R64.md#r64-a-32-bit-application-starts-64-bit-programs-on-arm64)
- [ ] R65 An application's own COM server starts — a helper program an application registers for its user is started isolated when the application asks for it. [details](docs/roadmap/R65.md#r65-an-applications-own-com-server-starts)

## Profiles and app discovery

- [x] R67 Multiple isolated profiles — applications share installed binaries under `Apps/` while each profile keeps its own `Home/`, registry, credentials, badge, environment and running instances. [details](docs/roadmap/R67.md#r67-multiple-isolated-profiles)
  - [x] R67a Profile configuration and per-profile isolation — `.ppm/profiles.json` defines profiles and enabled apps, each profile runs in `Profiles/<id>/Home/` and `Profiles/<id>/system/`, SDKs without an entrypoint follow their dependents, and an existing single-root folder migrates to `Profiles/default/`. [details](docs/roadmap/R67.md#r67a-profile-configuration-and-per-profile-isolation)
  - [x] R67b Profile taskbar badges and multi-instance support — each profile groups separately on the taskbar with its configured badge, the same application can run in multiple profiles at once, and CLI and window select and track running apps per profile. [details](docs/roadmap/R67.md#r67b-profile-taskbar-badges-and-multi-instance-support)
  - [x] R67c Runtimes in the catalog without an executable — the published `webview2` entry has no `executable`. [details](docs/roadmap/R67.md#r67c-runtimes-in-the-catalog-without-an-executable)
- [x] R66 Portable applications find each other — an application running in a profile resolves commands, links and file types from the applications in that profile, with explicit overrides and host fallback. [details](docs/roadmap/R66.md#r66-portable-applications-find-each-other)
  - [x] R66a Commands within a profile — declared commands resolve through a per-profile shim directory on `PATH`, honoring `use.commands`, `use.prefer` and `use.fallback`. [details](docs/roadmap/R66.md#r66a-commands-within-a-profile)
  - [x] R66b Links and file types within a profile — declared URL schemes and extensions open with the profile's applications, honoring `use.opens`, `use.prefer` and `use.fallback`. [details](docs/roadmap/R66.md#r66b-links-and-file-types-within-a-profile)
  - [x] R66c Profile and wiring controls in the window — `ppm-desktop` switches profiles, edits a profile's enabled apps and badge, and views or overrides its command and open handlers. [details](docs/roadmap/R66.md#r66c-profile-and-wiring-controls-in-the-window)
- [x] R68 The catalog's applications offer their commands and links — in a profile with applications from the catalog, `gh`, `git` and links work between them without entries of the user's own. [details](docs/roadmap/R68.md#r68-the-catalogs-applications-offer-their-commands-and-links)
- [ ] R69 Commands and links that need arguments — `code` works from the applications of a profile, and links that VS Code and Zoom register reach them. [details](docs/roadmap/R69.md#r69-commands-and-links-that-need-arguments)
    - [x] R66c1 Work in a chosen profile — the window switches between profiles; opening, adding and removing apps happen in the one shown. [details](docs/roadmap/R66.md#r66c1-work-in-a-chosen-profile)
    - [x] R66c2 Manage profiles — the window creates a profile, changes its name, badge and apps, and makes it the default. [details](docs/roadmap/R66.md#r66c2-manage-profiles)
    - [x] R66c3 Choose who answers — the window shows who answers each command and opens each link and file, marks what was left to chance, and lets the user choose. [details](docs/roadmap/R66.md#r66c3-choose-who-answers)

## Desktop application

- [x] R49 A window for ppm — everything a user does with applications day to day works from a window, without a console. [details](docs/roadmap/R49.md#r49-a-window-for-ppm)
  - [x] R49a One install cycle for console and window — both show the same stages, and a download can be cancelled without harming what is installed. [details](docs/roadmap/R49.md#r49a-one-install-cycle-for-console-and-window)
  - [x] R49b Start applications from the window — installed applications show with their own icons, open with one click, and show that they are running. [details](docs/roadmap/R49.md#r49b-start-applications-from-the-window)
  - [x] R49c Install, update and remove from the window — each works with visible progress and an error that says what to do. [details](docs/roadmap/R49.md#r49c-install-update-and-remove-from-the-window)
  - [x] R49d First start — a folder that is not set up yet can be set up from the window. [details](docs/roadmap/R49.md#r49d-first-start)
  - [x] R49e Ship it — the release holds the window for x64 and ARM64, and it leaves nothing in the host's profile. [details](docs/roadmap/R49.md#r49e-ship-it)
- [x] R50 A download without the window — who only uses the command line downloads `ppm.exe` alone. [details](docs/roadmap/R50.md#r50-a-download-without-the-window)

## Application catalog

- [x] R51 Applications update without a new ppm — a change to the application list reaches an unchanged `ppm`, signed, and leaves the user's own entries alone. [details](docs/roadmap/R51.md#r51-applications-update-without-a-new-ppm)
  - [x] R51a A folder takes its applications from a signed catalog — a forged, damaged or older list is refused, the last good one works offline, and what an earlier ppm wrote moves over. [details](docs/roadmap/R51.md#r51a-a-folder-takes-its-applications-from-a-signed-catalog)
  - [x] R51b The window shows the current catalog — new applications appear, and a missing list or a too old ppm is explained. [details](docs/roadmap/R51.md#r51b-the-window-shows-the-current-catalog)
  - [x] R51c A repository that checks and publishes the catalog — a change is published only after the changed applications ran on x64 and ARM64. [details](docs/roadmap/R51.md#r51c-a-repository-that-checks-and-publishes-the-catalog)
  - [x] R51d Proven from a published change to an installed application — a folder made by 0.2.0 and a new one both receive a catalog change without a new ppm. [details](docs/roadmap/R51.md#r51d-proven-from-a-published-change-to-an-installed-application)

## Side quests

- [x] S1 Badge monitor polls every 500 ms — windows are badged from window events, without a timer. [details](docs/roadmap/S1.md#s1-badge-monitor-polls-every-500-ms)
- [x] S2 Key creation reaches the host registry — creating a key leaves the host registry unchanged. [details](docs/roadmap/S2.md#s2-key-creation-reaches-the-host-registry)
- [x] S3 Cross-bitness injection trusts the helper's exit code — a child the engine did not reach is refused instead of run unisolated. [details](docs/roadmap/S3.md#s3-cross-bitness-injection-trusts-the-helpers-exit-code)
- [x] S4 Metadata responses skip the HTTP status check — an error status from a release endpoint is reported as that status. [details](docs/roadmap/S4.md#s4-metadata-responses-skip-the-http-status-check)
- [x] S5 A 32-bit injector cannot verify a 64-bit child's injection — a 32-bit application's 64-bit child is refused when its engine cannot load. [details](docs/roadmap/S5.md#s5-a-32-bit-injector-cannot-verify-a-64-bit-childs-injection)
- [x] S6 Released binaries reported a stale version — `ppm --version` matches the release tag. [details](docs/roadmap/S6.md#s6-released-binaries-reported-a-stale-version)
- [x] S7 OBS Studio in the catalog — OBS Studio can be installed and opened from the list. [details](docs/roadmap/S7.md#s7-obs-studio-in-the-catalog)
- [ ] S8 A live check of children started with other credentials — `CreateProcessWithLogonW` is checked on a disposable CI machine without harming a user's master keys. [details](docs/roadmap/S8.md#s8-a-live-check-of-children-started-with-other-credentials)
- [ ] S9 A real Chromium in the automated checks — an engine change that ends the processes showing an application's pages fails a check. [details](docs/roadmap/S9.md#s9-a-real-chromium-in-the-automated-checks)
- [x] S10 An application sometimes does not end — an application whose threads are busy ends with its own exit code, every time. [details](docs/roadmap/S10.md#s10-an-application-sometimes-does-not-end)

## Library candidates

- [ ] L1 Multi-writer JSONL op journal — the registry journal (append-only records, atomic appends across processes, shrink-detecting readers, snapshot compaction) generalizes to any small state shared by cooperating processes without a lock server; candidate only if a second consumer appears.
