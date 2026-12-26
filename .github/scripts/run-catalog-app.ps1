# Installs one catalog application into a fresh portable root, runs it, and fails unless it installed,
# is recognised as current afterwards, and ran with the engine in it.
param(
    [Parameter(Mandatory)] [string] $App,
    # A checkout of the ppm-catalog repository. Its entries are tested, not the published ones.
    [Parameter(Mandatory)] [string] $Catalog,
    [Parameter(Mandatory)] [string] $Root,
    [Parameter(Mandatory)] [string] $Out
)

$ErrorActionPreference = "Stop"
$Root = (Resolve-Path $Root).Path
$Catalog = (Resolve-Path $Catalog).Path
$ppm = Join-Path $Root "ppm.exe"
$probes = Join-Path $PSScriptRoot "../../tools/probes" | Resolve-Path

function Invoke-Ppm([string[]] $Arguments) {
    $output = & $ppm @Arguments 2>&1 | ForEach-Object { "$_" }
    $output | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "ppm $Arguments exited $LASTEXITCODE" }
    $output
}

# As the root's own list, the entries count before those of the published catalog.
uv run --no-project (Join-Path $Catalog "tools/catalog.py") own-list (Join-Path $Root ".ppm/apps.json")
if ($LASTEXITCODE -ne 0) { throw "catalog.py exited $LASTEXITCODE" }

Push-Location $Root
try {
    Invoke-Ppm "init" | Out-Null
    Invoke-Ppm "install", $App | Out-Null
    $again = Invoke-Ppm "install", $App
} finally {
    Pop-Location
}
# Why: only the installs need the token; the application under test must not inherit it.
$env:GITHUB_TOKEN = $null
if (-not ($again -match "already up to date")) { throw "$App was downloaded again although it is current" }

# Console applications need a command that ends by itself; PowerShell's also reports every user folder.
$consoleCommands = Get-Content (Join-Path $Catalog "tests/console-commands.json") -Raw | ConvertFrom-Json -AsHashtable
$command = $consoleCommands[$App]?.Replace('{probes}', $probes)
$spec = if ($command) { "$App=$command" } else { $App }
uv run (Join-Path $probes "app_footprint.py") $Root $Out $spec
if ($LASTEXITCODE -ne 0) { throw "app_footprint.py exited $LASTEXITCODE" }

$report = Get-Content (Join-Path $Out "report.json") -Raw | ConvertFrom-Json
$report | ConvertTo-Json -Depth 5 | Out-Host
$result = $report.apps[0]

if ($command) {
    if ($result.ended -ne "exited" -or $result.exit_code -ne 0) {
        throw "$App did not finish cleanly: $($result.ended), exit code $($result.exit_code)"
    }
} elseif (-not $result.windows) {
    throw "$App opened no window: $($result.ended), exit code $($result.exit_code)"
}

$attached = Get-ChildItem (Join-Path $Root ".ppm/logs") -Filter "redirector*" |
    Select-String -Pattern "redirector.dll attached to process" -SimpleMatch
if (-not $attached) { throw "$App ran, but the engine log shows no injection" }

if ($App -eq "powershell") {
    # HOMEDRIVE and HOMEPATH hold the two halves of a path inside the root, so neither starts with it.
    $onHost = $result.output -split "\r?\n" | Where-Object { $_ -match "^HOST" -and $_ -notmatch "HOMEDRIVE|HOMEPATH" }
    if ($onHost) { throw "user folders on the host:`n$($onHost -join "`n")" }
}
Write-Output "${App}: installed, recognised as current, and ran with the engine"
