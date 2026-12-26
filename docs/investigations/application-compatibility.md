# Application compatibility

Which popular applications install and run isolated under `ppm`, and what do they leave on the host?

**Answer**: every catalog application installs and runs with the engine on x64 and, where it has a build, on ARM64. Started and closed on x64, none of the 15 applications writes to the host user's profile, `ProgramData` or `HKCU`.

**Scope**: a desktop PC with Windows 11 24H2 (26100), x64, and GitHub's clean x64 and ARM64 machines, 2026-12-26. Each application was installed from its real
release and started with `ppm run`; nobody signed in or opened a document. Versions, process counts
and folder results are in [application-compatibility.json](application-compatibility.json).

**Method**: `tools/probes/app_footprint.py` starts each application, photographs its windows, reads
which of its processes carry the engine, closes it, and lists the host files and `HKCU` keys written
meanwhile. `tools/probes/folder_report.ps1`, run by the portable PowerShell, asks Windows for every
user folder through each API.

## Results

"Before" is the engine at commit `7b28a84`; "after" has the fixes of R36, R37 and R38.

| Application | Before | After | Settings after |
| :--- | :--- | :--- | :--- |
| 7-Zip | installed, but its executable was not where ppm looked | opens, closes | virtual registry |
| GitHub CLI | runs | runs | `Home` |
| KeePassXC | opens; settings in its own folder | opens, closes | `Home` |
| Notepad++ | opens; settings in its own folder | opens, closes | `Home` |
| Obsidian | ARM64 build installed on x64, does not start | opens, closes | `Home` |
| Paint.NET | opens; settings in its own folder | opens, closes | virtual registry |
| PowerShell 7 | not measured (wrong arguments passed) | runs | `Home` |
| PuTTY | opens, closes | opens, closes | none written |
| ShareX | opens; settings in its own folder | opens; keeps running after its window closes, as a tray program | `Home` |
| SumatraPDF | installed, but its executable was not where ppm looked | opens, closes | `Home` |
| Visual Studio Code | opens | opens, closes | `Home` |
| VLC | opens, closes | opens, closes | `Home` |
| Firefox | opens; writes to `ProgramData`, eight processes without the engine | opens, closes (R39) | `Home` |

For the "before" run, the paths of 7-Zip and SumatraPDF were corrected by hand so they could start.

Processes without the engine after the fixes: only `conhost.exe`, the console host Windows starts
for a console program. KeePassXC protects its process from being read, so the probe could not list
its modules; that its settings landed in `Home` shows the engine was active.

## Clean machines

The `Application Compatibility` workflow gives each application a machine of its own: 14 applications on
x64 and 11 on ARM64, and Firefox on both since R39. All installed, were recognised as current when installed again, and ran with the
engine. Each window was looked at and is drawn properly, except KeePassXC's, which blocks screenshots.

- These machines run everything as administrator, unlike the desktop PC. That made Antigravity Tools
  Manager's WebView2 lose the engine; on the same machine as a standard user it keeps it (R44).
- ShareX and Antigravity Tools Manager keep running after their window closes, as on the PC.
- On ARM64, Antigravity opens Windows' own "install WSL" console, because it asks for `wsl.exe`.

## Host writes after the first fixes

The host scan also sees every other program running at the time, so an entry counts only when it can
be tied to an application.

- **Windows' spell checker**: `%APPDATA%\Microsoft\Spelling\<language>\default.acl` and `.exc` appear
  on the host for Visual Studio Code, Obsidian and Antigravity, on both architectures, and for no other
  application. The audit below shows that the application's own process writes them (R43).
- **Explorer's own records** of windows and programs shown (`UserAssist`, `FeatureUsage`, `MuiCache`)
  are written by Windows for every program.
- **WebView2**: `HKCU\Software\Microsoft\EdgeWebView` appeared on a clean machine that ran Antigravity
  Tools Manager, with or without administrator rights. The audit below found why (R44).
- No other file or key traceable to a catalog application was found.

## Who writes to the host

A scan shows that something changed, not which program did it. `tools/probes/host_write_audit.ps1`
switches on Windows' security audit for the user's profile, `ProgramData` and `HKCU`, runs one application
for 20 seconds, closes it, and lists each write with the process that made it, and how each process was started.
It also writes to 11 of the watched places itself and fails if the audit misses one. All 15 applications of the
catalog ran on clean x64 machines of their own, once as administrator and once as a standard user. [host-write-audit.json](host-write-audit.json) holds the results.

| Application | Distinct host writes before | With the fixes of R39 to R47 |
| :--- | :--- | :--- |
| Antigravity Tools Manager, administrator | 51 | 0 |
| Antigravity Tools Manager, standard user | 2 | 0 |
| Antigravity, Obsidian | 2 | 0 |
| 7-Zip, Firefox, GitHub CLI, KeePassXC, Notepad++, PowerShell, PuTTY, SumatraPDF, VLC | not measured | 0 |
| Paint.NET, ShareX | 0 | 0 |
| Visual Studio Code, administrator | 39 | 0 |
| Visual Studio Code, standard user | 4 | 0 |

- The browser of WebView2 is started with `CreateProcessWithTokenW` when the application is an
  administrator. With that function covered, every WebView2 process carries the engine except the
  renderers, whose own policy forbids it.
- The "before" runs watched only `AppData` and `HKCU\Software` and ended the applications instead of closing them.
  They also missed `HKCU\Software\Classes`, where file types and link handlers are registered: it is a hive of its
  own, which rules on the rest of `HKCU` do not reach. The script's own writes showed this; every run in the last
  column covers it.
- GitHub CLI saved a setting and PowerShell ran a command. ShareX and Antigravity Tools Manager stay running after
  their window closes, so what they save when they end was not seen.
- Windows' sign-in cache was the last write left. Visual Studio Code's own process made it, through a function that takes the variables from the host user's profile (R47).
- PowerShell, which had eight registry writes refused at every start, has none.
- Windows reuses the numbers of ended processes, so unrelated programs can be listed as part of an
  application: a scheduled task of Firefox in the runs of Visual Studio Code. The "before" runs may
  also credit writes to the wrong program for this reason; the "after" runs compare the program's name.

## Limits

- Opening and closing exercises start-up only. Saving, printing, updating from inside the
  application and signing in were not tried.
- The scan skips `ProgramData\Microsoft` and looks three levels deep into Documents, Downloads and
  similar folders. It does not list deletions or keys outside `HKCU`.
- The audit ran on x64 only. It credits a write to the application's own processes, so what a Windows service
  writes on their behalf is not listed. `tools/probes/autostart_report.ps1` covers the part of it that makes
  Windows start something: tasks, `Run` values, startup shortcuts, services and transfer jobs (R52).

Repeat the runs when the engine's hooks change or an application joins the catalog.

## Attempts

| # | Action | Outcome |
| :--- | :--- | :--- |
| 1 | Resolve all catalog releases for x64 and ARM64 (`ppm check`) | all found; PuTTY's site timed out once |
| 2 | Install 13 applications with the original build | all reported success; 7-Zip, SumatraPDF and Obsidian could not start |
| 3 | First host scan, walking the whole profile | abandoned after minutes; the scan was split and bounded |
| 4 | Footprint of 12 applications, original engine | "before" column; PowerShell's argument was mangled by the shell |
| 5 | Folder report, original engine | host paths for `Downloads`, `LocalLow`, `Saved Games`, the profile, `%TEMP%` and others |
| 6 | Read Firefox's launcher source for the missing engine | it restores each child's import table, which removes the engine |
| 7 | Time PuTTY's two sites, three to six requests each | `www.chiark.greenend.org.uk` answered 1 of 3, `the.earth.li` 6 of 6; the entry uses the second |
| 8 | Install the catalog with the fixed build | all installed; Obsidian is the x64 build |
| 9 | Footprint and folder report, fixed engine | "after" column; no user folder on the host |
| 10 | Close Visual Studio Code's window and wait | all processes gone after 2 s; the probe's 8 s limit had run out during a loaded start |
| 11 | Install seven current applications again | GitHub CLI, 7-Zip, PuTTY and Paint.NET were downloaded again (R42) |
| 12 | Every application on its own clean machine, x64 and ARM64 | 25 of 25 pass; WebView2 processes without the engine found |
| 13 | Antigravity Tools Manager on the PC, as a standard user | WebView2 carries the engine; nothing written to its key |
| 14 | The same on a clean machine, plain and with `--do-not-de-elevate` | engine lost both times |
| 15 | The same on a clean machine, administrator against standard user | engine lost as administrator, kept as standard user; the key appears both times |
| 16 | First two audit runs | the script failed on a missing parent process, then matched nothing because the audit names the second drive by its device path; it now stops when nothing matches |
| 17 | Audit of six applications, engine before the fixes, both rights | WebView2's browser found to be an uncovered `CreateProcessWithTokenW` child |
| 18 | The same with the launch and registry fixes | no host write from Antigravity Tools Manager; every application on ARM64 except GitHub CLI crashed |
| 19 | Crash dumps on ARM64 through Windows Error Reporting | none written: it is switched off on GitHub's machines |
| 20 | PuTTY and PowerShell on ARM64 under the debugger | the engine read thread-local storage on a loader thread, which has none |
| 21 | Audit with the folder functions of `windows.storage.dll` hooked | the spell checker still wrote to the host |
| 22 | The spell checker alone under the debugger | it asks `profapi.dll` for the folder |
| 23 | The same with `User Shell Folders` pointing to another folder | its files moved there |
| 24 | Audit and all 25 application runs with the fixes of R40 to R46 | all pass; only the sign-in cache is written |
| 25 | Windows' account library alone under the debugger | it opens the cache without calling a folder function; its imports name `ExpandEnvironmentStringsForUserW` |
| 26 | Make `CreateEnvironmentBlock` fail, then the wide functions, in a throwaway process | the expansion does not use the first; `GetUserProfileDirectoryA` does not use its wide form |
| 27 | First engine with the `ProgramData` rule | Paint.NET and Firefox hung: the host's folder was asked of the shell, whose registry read waited for the same answer |
| 28 | Firefox with the engine kept in every process | reported as opening no window; the script had lost the browser when Firefox's first process ended, and now also looks for processes by folder |
| 29 | Audit of seven applications and all 27 application runs with the final engine | all pass; nothing written to the places watched, which left out `HKCU\Software\Classes` |
| 30 | Audit widened to the whole profile and `HKCU`, 15 applications | nothing found, but nothing proved that the new rules work |
| 31 | The same with writes of the script's own | the first try stopped at the hidden `AppData` folder; the second missed its write to `HKCU\Software\Classes` |
| 32 | The same with a rule for that hive, both rights | every run sees all 11 of its own writes; no application writes to the host |
