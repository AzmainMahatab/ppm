# Checks how applications get or lose administrator rights where Windows' user account control is on,
# with `ppm run` started by an administrator who has not been asked yet and by an ordinary user:
#
#     ./tools/probes/administrator_question.ps1 -Ppm <path to ppm.exe> -Fixtures <folder> [-Desktop <ppm-desktop.exe>]
#
# The folder holds the fixture applications windowed-app.exe and demanding-app.exe that
# `cargo build -p test-probe` builds. With a desktop app built with `--features driver`, the script
# also opens applications by clicking them there. Nobody has to click: Windows' policy agrees for the
# administrator and refuses the ordinary user. Creates two accounts and changes that policy: meant
# for a disposable machine with an elevated session, such as a CI runner.
param([Parameter(Mandatory)] [string] $Ppm, [Parameter(Mandatory)] [string] $Fixtures, [string] $Desktop)
$ErrorActionPreference = "Stop"
$Ppm = (Resolve-Path $Ppm).Path
$Fixtures = (Resolve-Path $Fixtures).Path
if ($Desktop) { $Desktop = (Resolve-Path $Desktop).Path }
$everyUser = "*S-1-5-32-545:(OI)(CI)F"
$administrators = "*S-1-5-32-544:(OI)(CI)F"

$policy = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
if ((Get-ItemProperty $policy).EnableLUA -ne 1) { throw "the user account control is off on this machine" }
Set-ItemProperty $policy ConsentPromptBehaviorAdmin 0
Set-ItemProperty $policy ConsentPromptBehaviorUser 0

$work = New-Item -ItemType Directory (Join-Path $env:SystemDrive "ppm-administrator-question")
$arch = $env:PROCESSOR_ARCHITECTURE -eq "ARM64" ? "arm64" : "x64"

function New-PortableRoot([string] $Name, [string] $Access) {
    $root = New-Item -ItemType Directory (Join-Path $work $Name)
    icacls $root /inheritance:r /grant $administrators "*S-1-5-18:(OI)(CI)F" $Access /Q | Out-Null
    # Some machines' drives give every signed-in user write access, and new folders a copy of it.
    icacls $root /remove:g "*S-1-5-11" /Q | Out-Null
    Copy-Item $Ppm (Join-Path $root "ppm.exe")
    Push-Location $root
    ./ppm.exe init | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "ppm init: $LASTEXITCODE" }
    Pop-Location
    $apps = @{}
    foreach ($kind in "demanding-app", "windowed-app") {
        foreach ($administrator in $true, $false) {
            $id = "$kind-$($administrator ? 'administrator' : 'ordinary')"
            $place = New-Item -ItemType Directory (Join-Path $root "Apps/$arch/$id") -Force
            Copy-Item (Join-Path $Fixtures "$kind.exe") (Join-Path $place "$id.exe")
            $apps[$id] = @{
                name = $id; target_dir = $id; executable = "$id.exe"; administrator = $administrator
                version_check = @{ type = "github_release"; repo = "owner/repo" }; package = @{ type = "zip" }
            }
        }
    }
    @{ apps = $apps } | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $root ".ppm/apps.json")
    @{ profiles = @{ default = @{ apps = @($apps.Keys) } } } | ConvertTo-Json -Depth 6 |
        Set-Content (Join-Path $root ".ppm/profiles.json")
    $root.FullName
}

function New-Account([string] $Name) {
    $password = ConvertTo-SecureString ([guid]::NewGuid().ToString("N") + "aA1!") -AsPlainText -Force
    New-LocalUser $Name -Password $password | Out-Null
    Add-LocalGroupMember -SID "S-1-5-32-545" $Name
    [pscredential]::new($Name, $password)
}

# Runs `ppm run <id>` in $Root and returns its exit code, its messages and what the application reported.
$script:run = 0
function Invoke-Application([string] $Root, [string] $Id, [pscredential] $Account) {
    $run = ++$script:run
    $output = Join-Path $Root "output$run.txt"
    $done = Join-Path $Root "done$run.txt"
    $report = Join-Path $Root "Profiles/default/Home/$Id.txt"
    Remove-Item $report -ErrorAction Ignore
    $script = Join-Path $Root "start$run.cmd"
    "@cd /d `"$Root`"", "@ppm.exe run $Id one `"two three`" > output$run.txt 2>&1", "@echo %ERRORLEVEL% > done$run.txt" | Set-Content $script
    $as = $Account ? @{ Credential = $Account } : @{}
    Start-Process cmd.exe "/c", $script -WorkingDirectory $env:SystemRoot @as
    $limit = (Get-Date).AddSeconds(30)
    while (-not (Test-Path $done) -and (Get-Date) -lt $limit) { Start-Sleep -Milliseconds 300 }
    Start-Sleep -Milliseconds 300
    [pscustomobject]@{
        ExitCode = (Test-Path $done) ? [int] (Get-Content $done) : "none after 30 s"
        Messages = (Get-Content $output -Raw -ErrorAction Ignore) ?? ""
        Report   = (Get-Content $report -Raw -ErrorAction Ignore) ?? "did not run"
    }
}

# Clicks application $Id in the desktop app, run by $Account, and returns what the application reported.
function Open-FromDesktop([string] $Root, [string] $Id, [pscredential] $Account) {
    $report = Join-Path $Root "Profiles/default/Home/$Id.txt"
    Remove-Item $report -ErrorAction Ignore
    $done = Join-Path $Root "desktop-$Id.txt"
    $script = Join-Path $Root "desktop-$Id.ps1"
    @"
`$start = [Diagnostics.ProcessStartInfo]::new('$Root\ppm-desktop.exe')
`$start.WorkingDirectory = '$Root'
`$start.RedirectStandardInput = `$start.RedirectStandardOutput = `$true
`$start.Environment['PPM_ROOT'] = '$Root'
`$start.Environment['GPUI_KIT_DRIVER'] = 'stdin'
`$start.Environment['GPUI_KIT_DRIVER_SIZE'] = '920x640'
`$window = [Diagnostics.Process]::Start(`$start)
Start-Sleep 4
`$answers = foreach (`$command in 'click id:open-$Id', 'wait', 'screenshot $($Root.Replace('\', '/'))/desktop-$Id.png') {
    if (`$command -eq 'wait') { Start-Sleep 8; continue }
    `$window.StandardInput.WriteLine(`$command)
    `$window.StandardInput.Flush()
    `$answer = `$window.StandardOutput.ReadLineAsync()
    `$answer.Wait(5000) ? "`$command => `$(`$answer.Result)" : "`$command => no answer"
}
`$window.Kill()
`$answers | Set-Content '$done'
"@ | Set-Content $script
    Start-Process pwsh "-NoProfile", "-File", $script -WorkingDirectory $env:SystemRoot -Credential $Account
    $limit = (Get-Date).AddSeconds(40)
    while (-not (Test-Path $done) -and (Get-Date) -lt $limit) { Start-Sleep -Milliseconds 300 }
    [pscustomobject]@{
        # The desktop app does not wait for the application, so there is no exit code to compare.
        ExitCode = 0
        Messages = (Get-Content $done -Raw -ErrorAction Ignore) ?? "the desktop app did not finish"
        Report   = (Get-Content $report -Raw -ErrorAction Ignore) ?? "did not run"
    }
}

$failures = 0
function Assert-Result([string] $Case, $Result, [int] $ExitCode, [string] $Report, [string] $Message = "") {
    $right = $Result.ExitCode -eq $ExitCode -and $Result.Report -eq $Report -and $Result.Messages.Contains($Message)
    "{0}  {1}: exit code {2}; {3}" -f ($right ? "ok   " : "WRONG"), $Case, $Result.ExitCode, $Result.Report
    if (-not $right -or $Message) { "         " + $Result.Messages.Trim() }
    if (-not $right) { $script:failures++ }
}

$administrator = New-Account "ppm-administrator"
Add-LocalGroupMember -SID "S-1-5-32-544" "ppm-administrator"
$ordinary = New-Account "ppm-ordinary"
$shared = New-PortableRoot "shared" $everyUser
$asAdministrator = "administrator=true engine=true arguments=one|two three"
$asOrdinary = "administrator=false engine=true arguments=one|two three"

foreach ($kind in "demanding-app", "windowed-app") {
    Assert-Result "$kind, asks, administrator agrees" (Invoke-Application $shared "$kind-administrator" $administrator) 7 $asAdministrator
    Assert-Result "$kind, does not ask, administrator" (Invoke-Application $shared "$kind-ordinary" $administrator) 7 $asOrdinary
    Assert-Result "$kind, does not ask, ordinary user" (Invoke-Application $shared "$kind-ordinary" $ordinary) 7 $asOrdinary
    Assert-Result "$kind, does not ask, elevated ppm" (Invoke-Application $shared "$kind-ordinary" $null) 7 $asOrdinary
    Assert-Result "$kind, asks, elevated ppm" (Invoke-Application $shared "$kind-administrator" $null) 7 $asAdministrator
}
$closed = New-PortableRoot "closed" "*S-1-5-32-545:(OI)(CI)RX"
Assert-Result "folder only administrators can write to" (Invoke-Application $closed "demanding-app-ordinary" $null) 1 "did not run" "Only an administrator can write to"
Assert-Result "asks, ordinary user is refused" (Invoke-Application $shared "demanding-app-administrator" $ordinary) 1 "did not run" "administrator"
if ($Desktop) {
    Copy-Item $Desktop (Join-Path $shared "ppm-desktop.exe")
    foreach ($kind in "demanding-app", "windowed-app") {
        Assert-Result "$kind, asks, opened in the desktop app" (Open-FromDesktop $shared "$kind-administrator" $administrator) 0 "administrator=true engine=true arguments="
        Assert-Result "$kind, does not ask, opened in the desktop app" (Open-FromDesktop $shared "$kind-ordinary" $administrator) 0 "administrator=false engine=true arguments="
    }
}

if ($failures) { throw "$failures cases are wrong" }
"all cases are right"
