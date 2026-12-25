# Application compatibility

Which popular applications install and run isolated under `ppm`, and what do they leave on the host?

**Answer**: every catalog application installs and runs with the engine on x64 and, where it has a build, on ARM64. Two things still reach the host: Windows' spell checker (R43), and WebView2 applications, mainly when started as administrator (R44).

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
| Firefox | opens; writes to `ProgramData`, eight processes without the engine | not in the catalog (R39) | |

For the "before" run, the paths of 7-Zip and SumatraPDF were corrected by hand so they could start.

Processes without the engine after the fixes: only `conhost.exe`, the console host Windows starts
for a console program. KeePassXC protects its process from being read, so the probe could not list
its modules; that its settings landed in `Home` shows the engine was active.

## Clean machines

The `Application Compatibility` workflow gives each application a machine of its own: 14 applications on
x64 and 11 on ARM64. All installed, were recognised as current when installed again, and ran with the
engine. Each window was looked at and is drawn properly, except KeePassXC's, which blocks screenshots.

- These machines run everything as administrator, unlike the desktop PC. That made Antigravity Tools
  Manager's WebView2 lose the engine; on the same machine as a standard user it keeps it (R44).
- ShareX and Antigravity Tools Manager keep running after their window closes, as on the PC.
- On ARM64, Antigravity opens Windows' own "install WSL" console, because it asks for `wsl.exe`.

## Host writes after the fixes

The host scan also sees every other program running at the time, so an entry counts only when it can
be tied to an application.

- **Windows' spell checker**: `%APPDATA%\Microsoft\Spelling\<language>\default.acl` and `.exc` appear
  on the host for Visual Studio Code, Obsidian and Antigravity, on both architectures, and for no other
  application. The spell checker is a Windows
  service process that the application calls, so the engine is not in it (R43).
- **Explorer's own records** of windows and programs shown (`UserAssist`, `FeatureUsage`, `MuiCache`)
  are written by Windows for every program.
- **WebView2**: `HKCU\Software\Microsoft\EdgeWebView` appears on a clean machine that runs Antigravity
  Tools Manager, with or without administrator rights (R44).
- No other file or key traceable to a catalog application was found.

## Limits

- Opening and closing exercises start-up only. Saving, printing, updating from inside the
  application and signing in were not tried.
- The scan skips `ProgramData\Microsoft` and looks three levels deep into Documents, Downloads and
  similar folders. It does not list deletions or keys outside `HKCU`.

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
