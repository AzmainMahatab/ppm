# Runs one installed application, under ppm or directly, and lists what it left behind on the host that
# Windows starts by itself: scheduled tasks, Run values, startup shortcuts, services, transfer jobs,
# and a request to be started again after a restart.
#
#     ./tools/probes/autostart_report.ps1 -Root <portable root> -App <id> -Program <exe below the root> [-Direct] [-Seconds 90]
#
# Why beside the host write audit: that one credits a write to the application's own processes, and a
# task or a service is written by a Windows service on the application's behalf.
# With -Direct the application runs without ppm, which shows what ppm has to keep off the host.
# It leaves what the application registered in place, so it is meant for a disposable machine.
param(
    [Parameter(Mandatory)] [string] $Root,
    [Parameter(Mandatory)] [string] $App,
    [Parameter(Mandatory)] [string] $Program,
    [switch] $Direct,
    [int] $Seconds = 90,
    [int] $CloseSeconds = 10
)
$ErrorActionPreference = "Stop"
$Root = (Resolve-Path $Root).Path
$Program = (Resolve-Path (Join-Path $Root $Program)).Path

Add-Type -Namespace Autostart -Name Restart -MemberDefinition @'
[DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
public static extern int GetApplicationRestartSettings(System.IntPtr process, System.Text.StringBuilder commandLine, ref int size, out int flags);
'@

function Get-RegistryValue([string[]] $Keys) {
    foreach ($key in $Keys) {
        if (-not (Test-Path $key)) { continue }
        $item = Get-Item $key
        foreach ($name in $item.GetValueNames()) { "value $key :: $name = $($item.GetValue($name))" }
    }
}

function Get-Autostart {
    $run = "Software\Microsoft\Windows\CurrentVersion"
    Get-RegistryValue @(
        "HKCU:\$run\Run", "HKCU:\$run\RunOnce", "HKLM:\$run\Run", "HKLM:\$run\RunOnce", "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"
    )
    Get-ScheduledTask | ForEach-Object { "task $($_.TaskPath)$($_.TaskName) -> $($_.Actions.Execute) $($_.Actions.Arguments)" }
    foreach ($folder in "Startup", "CommonStartup") {
        $path = [Environment]::GetFolderPath($folder)
        if (Test-Path $path) { Get-ChildItem $path -Force | ForEach-Object { "shortcut $($_.FullName)" } }
    }
    Get-CimInstance Win32_Service | ForEach-Object { "service $($_.Name) -> $($_.PathName)" }
    Get-BitsTransfer | ForEach-Object { "transfer $($_.DisplayName)" }
}

function Get-OwnProcess {
    Get-Process | Where-Object { $_.Path -and $_.Path.StartsWith($Root, "OrdinalIgnoreCase") -and $_.ProcessName -notin "ppm", "ppm-desktop" }
}

$before = @(Get-Autostart)
if ($Direct) {
    Start-Process $Program -WorkingDirectory (Split-Path $Program)
} else {
    Start-Process (Join-Path $Root "ppm.exe") -ArgumentList "run", $App -WorkingDirectory $Root -NoNewWindow
}
Start-Sleep $Seconds

$running = @(Get-OwnProcess)
if (-not $running) { throw "$App is not running after $Seconds seconds" }
foreach ($process in $running) {
    $size = 1024
    $flags = 0
    $line = [Text.StringBuilder]::new($size)
    if ([Autostart.Restart]::GetApplicationRestartSettings($process.Handle, $line, [ref] $size, [ref] $flags) -eq 0) {
        "restart $($process.ProcessName) ($($process.Id)) -> $line (flags $flags)"
    }
    $engine = [bool] ($process.Modules.ModuleName -match "^redirector(32|64)\.dll$")
    "process $($process.ProcessName) ($($process.Id)) engine $engine"
}
foreach ($process in $running) { [void] $process.CloseMainWindow() }
Start-Sleep $CloseSeconds

$left = @(Compare-Object $before @(Get-Autostart) | ForEach-Object { "$($_.SideIndicator) $($_.InputObject)" })
"== $App, $($Direct ? 'without ppm' : 'under ppm'): $($left.Count) changes to what Windows starts by itself"
$left
$journal = Join-Path $Root "Profiles/default/system/registry.jsonl"
if (-not $Direct -and (Test-Path $journal)) {
    "== kept in the portable root"
    Select-String -Path $journal -Pattern 'CurrentVersion\\\\Run' | ForEach-Object Line
}
