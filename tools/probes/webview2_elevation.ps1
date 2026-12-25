# Starts a WebView2 application under ppm, as the current user or with administrator rights dropped
# (`-Rights restricted`, from an elevated session), and reports for each of its processes the parent
# and whether the engine is loaded. Run it on a machine without the application's own data:
#     ./tools/probes/webview2_elevation.ps1 -Root <folder with ppm.exe> [-Rights restricted]
param([string] $Root, [string] $BrowserArguments, [string] $Rights)
$ErrorActionPreference = "Stop"
$Root = (Resolve-Path $Root).Path
$elevated = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole("Administrators")
"session elevated: $elevated; browser arguments: '$BrowserArguments'; rights: $Rights"
"EdgeWebView key before: $(Test-Path HKCU:\Software\Microsoft\EdgeWebView)"
if ($BrowserArguments) { $env:WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS = $BrowserArguments }

Set-Location $Root
& ./ppm.exe init
if ($LASTEXITCODE -ne 0) { throw "init: $LASTEXITCODE" }
& ./ppm.exe install antigravity-manager
if ($LASTEXITCODE -ne 0) { throw "install: $LASTEXITCODE" }
if ($Rights -eq "restricted") {
    icacls . /grant "*S-1-5-32-545:(OI)(CI)F" /T /Q | Out-Null
    # Basic-user trust level: the same account with its administrator membership disabled.
    runas /trustlevel:0x20000 "$((Resolve-Path ./ppm.exe).Path) run antigravity-manager"
    if ($LASTEXITCODE -ne 0) { throw "runas: $LASTEXITCODE" }
} else {
    Start-Process ./ppm.exe "run antigravity-manager" -NoNewWindow
}
Start-Sleep 20

$all = Get-CimInstance Win32_Process
$names = @{}
$all | ForEach-Object { $names[[int]$_.ProcessId] = $_.Name }
foreach ($process in $all | Where-Object { $_.Name -in "antigravity-tools.exe", "msedgewebview2.exe" }) {
    $modules = (Get-Process -Id $process.ProcessId).Modules.ModuleName
    $type = if ($process.CommandLine -match "--type=(\S+)") { $Matches[1] } else { "main" }
    $switches = [regex]::Matches($process.CommandLine, "--\S*elevat\S*").Value -join " "
    $parent = $names[[int]$process.ParentProcessId] ?? "(ended)"
    "{0,-24} {1,-20} pid {2,-6} parent {3} {4}  engine: {5}  switches: {6}" -f $process.Name, $type, $process.ProcessId,
        $process.ParentProcessId, $parent, [bool]($modules -match "^redirector(32|64)\.dll$"), $switches
}
"EdgeWebView key after: $(Test-Path HKCU:\Software\Microsoft\EdgeWebView)"
Get-ChildItem .ppm/logs -Filter "redirector*" | Get-Content |
    Select-String "attached to process", "Child Injected", "Hardened Child" | ForEach-Object Line
