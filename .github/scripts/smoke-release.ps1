# Runs a built release archive the way a user would: unpack, `ppm init` with the published
# application catalog, then `ppm run` on a
# console application, and requires that the application ran injected.
param(
    [Parameter(Mandatory)] [string] $Archive,
    [Parameter(Mandatory)] [ValidateSet("x64", "arm64")] [string] $Arch,
    [Parameter(Mandatory)] [string] $Tag,
    # The archive without the window.
    [switch] $CliOnly
)

$ErrorActionPreference = "Stop"

$root = Join-Path $env:RUNNER_TEMP "ppm-smoke-$Arch"
if (Test-Path $root) { Remove-Item $root -Recurse -Force }
Expand-Archive -Path $Archive -DestinationPath $root
$env:PPM_ROOT = $root
$ppm = Join-Path $root "ppm.exe"

# Why: the binary must report the version it is released as (v0.1.1 shipped reporting 0.1.0).
$reported = (& $ppm --version | Select-Object -Last 1).Trim()
if ($LASTEXITCODE -ne 0) { throw "ppm --version exited $LASTEXITCODE" }
if ($reported -ne "ppm $($Tag.TrimStart('v'))") { throw "ppm reports '$reported' but is released as $Tag" }

& $ppm init
if ($LASTEXITCODE -ne 0) { throw "ppm init exited $LASTEXITCODE" }
# Why: a program that did not accept the published catalog would have no applications to offer, and
# init only warns about it.
if (-not (Test-Path (Join-Path $root ".ppm/catalog.json"))) { throw "ppm did not accept the published catalog" }

# Why hostname.exe: a console application every Windows image ships in its native architecture,
# with one line of known output and no window.
$appDir = Join-Path $root "Apps/$Arch/Hostname"
New-Item -ItemType Directory -Path $appDir -Force | Out-Null
Copy-Item (Join-Path $env:SystemRoot "System32/hostname.exe") $appDir
@'
{
  "apps": {
    "hostname": {
      "name": "Hostname",
      "target_dir": "Hostname",
      "executable": "hostname.exe",
      "version_check": { "type": "github_release", "repo": "owner/repo" },
      "package": { "type": "zip" }
    }
  }
}
'@ | Set-Content -Path (Join-Path $root ".ppm/apps.json") -Encoding utf8
'{ "profiles": { "default": { "apps": ["hostname"] } } }' |
    Set-Content -Path (Join-Path $root ".ppm/profiles.json") -Encoding utf8

$output = & $ppm run hostname
if ($LASTEXITCODE -ne 0) { throw "ppm run exited $LASTEXITCODE" }
if (($output | Select-Object -Last 1).Trim() -ne $env:COMPUTERNAME) {
    throw "ppm run printed '$output', expected the host name '$env:COMPUTERNAME'"
}

$attached = Get-ChildItem (Join-Path $root ".ppm/logs") -Filter "redirector*" |
    Select-String -Pattern "redirector.dll attached to process" -SimpleMatch
if (-not $attached) { throw "the application ran, but the engine log shows no injection" }

$desktop = Join-Path $root "ppm-desktop.exe"
if ($CliOnly) {
    if (Test-Path $desktop) { throw "the command-line archive holds the window" }
    Write-Output "Command-line archive for ${Arch}: version $Tag, init, run and injection verified"
    return
}

# The window opens on the same root, stays open, and closes when asked to.
$window = Start-Process $desktop -PassThru
$deadline = (Get-Date).AddSeconds(60)
while (-not $window.MainWindowTitle) {
    if ($window.HasExited) { throw "ppm-desktop exited with $($window.ExitCode) before showing a window" }
    if ((Get-Date) -gt $deadline) { $window.Kill(); throw "ppm-desktop showed no window within 60 seconds" }
    Start-Sleep -Milliseconds 200
    $window.Refresh()
}
if ($window.MainWindowTitle -ne "ppm") { throw "ppm-desktop shows '$($window.MainWindowTitle)'" }
if (-not $window.CloseMainWindow() -or -not $window.WaitForExit(30000)) {
    $window.Kill()
    throw "ppm-desktop did not close"
}
if ($window.ExitCode -ne 0) { throw "ppm-desktop exited with $($window.ExitCode)" }

Write-Output "Release archive for ${Arch}: version $Tag, init, run, injection and the window verified"
