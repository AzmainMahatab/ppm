# Checks how applications get or lose administrator rights where Windows' user account control is on,
# with `ppm run` started by an administrator who has not been asked yet and by an ordinary user:
#
#     ./tools/probes/administrator_question.ps1 -Ppm <path to ppm.exe>
#
# Nobody has to click: Windows' policy agrees for the administrator, and for the ordinary user the
# script closes the question. Creates two accounts and changes that policy: meant for a disposable machine
# with an elevated session, such as a CI runner.
param([Parameter(Mandatory)] [string] $Ppm)
$ErrorActionPreference = "Stop"
$Ppm = (Resolve-Path $Ppm).Path
$everyUser = "*S-1-5-32-545:(OI)(CI)F"
$administrators = "*S-1-5-32-544:(OI)(CI)F"

$policy = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
if ((Get-ItemProperty $policy).EnableLUA -ne 1) { throw "the user account control is off on this machine" }
Set-ItemProperty $policy ConsentPromptBehaviorAdmin 0

# Windows and the compiler are the machine's own; only the report's place differs between the two.
$work = New-Item -ItemType Directory (Join-Path $env:SystemDrive "ppm-administrator-question")
Set-Content (Join-Path $work reporter.cs) @'
using System; using System.IO; using System.Linq; using System.Diagnostics; using System.Security.Principal;
static class Reporter {
    static int Main(string[] arguments) {
        var administrator = new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
        var engine = Process.GetCurrentProcess().Modules.Cast<ProcessModule>().Any(m => m.ModuleName.StartsWith("redirector", StringComparison.OrdinalIgnoreCase));
        File.WriteAllText(Path.Combine(Environment.GetEnvironmentVariable("USERPROFILE"), Path.GetFileNameWithoutExtension(Environment.GetCommandLineArgs()[0]) + ".txt"),
            "administrator=" + administrator + " engine=" + engine + " arguments=" + string.Join("|", arguments));
        return 7;
    }
}
'@
# Why x64 on ARM64 too: Detours cannot load a .NET Framework program for any processor there.
$compiler = Get-ChildItem "$env:WINDIR\Microsoft.NET\Framework*\v4*\csc.exe" | Select-Object -First 1
$arch = $env:PROCESSOR_ARCHITECTURE -eq "ARM64" ? "arm64" : "x64"

function New-PortableRoot([string] $Name, [string] $Access) {
    $root = New-Item -ItemType Directory (Join-Path $work $Name)
    icacls $root /inheritance:r /grant $administrators "*S-1-5-18:(OI)(CI)F" $Access /Q | Out-Null
    Copy-Item $Ppm (Join-Path $root "ppm.exe")
    Push-Location $root
    ./ppm.exe init | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "ppm init: $LASTEXITCODE" }
    Pop-Location
    $apps = @{}
    foreach ($kind in "exe", "winexe") {
        foreach ($administrator in $true, $false) {
            $id = "$kind-$($administrator ? 'administrator' : 'ordinary')"
            $place = New-Item -ItemType Directory (Join-Path $root "Apps/$arch/$id") -Force
            & $compiler /nologo /target:$kind /platform:x64 "/out:$place\$id.exe" (Join-Path $work reporter.cs)
            if ($LASTEXITCODE -ne 0) { throw "csc: $LASTEXITCODE" }
            $apps[$id] = @{
                name = $id; target_dir = $id; executable = "$id.exe"; administrator = $administrator
                version_check = @{ type = "github_release"; repo = "owner/repo" }; package = @{ type = "zip" }
            }
        }
    }
    @{ apps = $apps } | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $root ".ppm/apps.json")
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
function Invoke-Application([string] $Root, [string] $Id, [pscredential] $Account, [switch] $Refuse) {
    $run = ++$script:run
    $output = Join-Path $Root "output$run.txt"
    $done = Join-Path $Root "done$run.txt"
    $report = Join-Path $Root "Home/$Id.txt"
    Remove-Item $report -ErrorAction Ignore
    $script = Join-Path $Root "start$run.cmd"
    "@cd /d `"$Root`"", "@ppm.exe run $Id one `"two three`" > output$run.txt 2>&1", "@echo %ERRORLEVEL% > done$run.txt" | Set-Content $script
    $as = $Account ? @{ Credential = $Account } : @{}
    Start-Process cmd.exe "/c", $script -WorkingDirectory $env:SystemRoot @as
    $limit = (Get-Date).AddSeconds(30)
    while (-not (Test-Path $done) -and (Get-Date) -lt $limit) {
        Start-Sleep -Milliseconds 300
        if ($Refuse) { Get-Process consent -ErrorAction Ignore | Stop-Process -Force }
    }
    Start-Sleep -Milliseconds 300
    [pscustomobject]@{
        ExitCode = (Test-Path $done) ? [int] (Get-Content $done) : "none after 30 s"
        Messages = (Get-Content $output -Raw -ErrorAction Ignore) ?? ""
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
$asAdministrator = "administrator=True engine=True arguments=one|two three"
$asOrdinary = "administrator=False engine=True arguments=one|two three"

foreach ($kind in "exe", "winexe") {
    Assert-Result "$kind, asks, administrator agrees" (Invoke-Application $shared "$kind-administrator" $administrator) 7 $asAdministrator
    Assert-Result "$kind, does not ask, administrator" (Invoke-Application $shared "$kind-ordinary" $administrator) 7 $asOrdinary
    Assert-Result "$kind, does not ask, ordinary user" (Invoke-Application $shared "$kind-ordinary" $ordinary) 7 $asOrdinary
    Assert-Result "$kind, does not ask, elevated ppm" (Invoke-Application $shared "$kind-ordinary" $null) 7 $asOrdinary
    Assert-Result "$kind, asks, elevated ppm" (Invoke-Application $shared "$kind-administrator" $null) 7 $asAdministrator
}
$closed = New-PortableRoot "closed" "*S-1-5-32-545:(OI)(CI)RX"
Assert-Result "folder only administrators can write to" (Invoke-Application $closed "exe-ordinary" $null) 1 "did not run" "Only an administrator can write to"
# Last: a question that stays open would block the starts after it.
Assert-Result "asks, ordinary user is refused" (Invoke-Application $shared "exe-administrator" $ordinary -Refuse) 1 "did not run" "needs administrator rights"

if ($failures) { throw "$failures cases are wrong" }
"all cases are right"
