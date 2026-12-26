# Acts out many kinds of application inside ppm and lists what each one leaves on the host.
#
#     ./tools/probes/app_kinds/survey.ps1 -Ppm <path to ppm.exe> -Out <folder>
#
# Meant for a disposable machine: the gaps it looks for are writes to the real user's profile.
param([Parameter(Mandatory)] [string] $Ppm, [Parameter(Mandatory)] [string] $Out)
$ErrorActionPreference = "Stop"
$root = New-Item -ItemType Directory "$env:SystemDrive\ppm-survey\root" -Force
$work = (New-Item -ItemType Directory "$env:SystemDrive\ppm-survey\work" -Force).FullName
New-Item -ItemType Directory $Out -Force | Out-Null
Copy-Item $Ppm "$root\ppm.exe"
Copy-Item "$PSScriptRoot\kind.ps1" $work
$env:PPM_ROOT = $root
& "$root\ppm.exe" init | Out-Null

$powershell = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
$framework = "Framework64", "FrameworkArm64" | ForEach-Object { "$env:SystemRoot\Microsoft.NET\$_\v4.0.30319\csc.exe" } | Where-Object { Test-Path $_ } | Select-Object -First 1
Copy-Item "$PSScriptRoot\Native.cs" $work
Push-Location $work
& $framework /nologo /target:library /out:native.dll Native.cs
Pop-Location

$certificate = New-SelfSignedCertificate -Subject "CN=ppm-survey" -CertStoreLocation Cert:\CurrentUser\My
Export-PfxCertificate $certificate "$work\survey.pfx" -Password (ConvertTo-SecureString survey -AsPlainText -Force) | Out-Null
Remove-Item "Cert:\CurrentUser\My\$($certificate.Thumbprint)" -DeleteKey

# Runs the script in Windows PowerShell on the host, for what only that one can ask.
function Get-FromHost([string] $Script) {
    "Add-Type -Path '$work\native.dll'; Add-Type -AssemblyName System.Security; Add-Type -AssemblyName System.Core; $Script" | Set-Content "$work\ask.ps1"
    (& $powershell -NoProfile -ExecutionPolicy Bypass -File "$work\ask.ps1" 2>&1 | ForEach-Object { "$_" } | Select-Object -First 3) -join " "
}

function Get-HostRegistry([string] $File) {
    reg export HKCU $File /y | Out-Null
    $keys = [Collections.Generic.HashSet[string]]::new()
    $current = ""
    foreach ($line in [IO.File]::ReadLines($File)) {
        if ($line.StartsWith("[")) { $current = $line } elseif ($line) { [void] $keys.Add("$current $line") }
    }
    , $keys
}

$hostChecks = @{
    "encrypt-for-user"  = "try { 'host user can decrypt it: ' + [Text.Encoding]::UTF8.GetString([Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes('$work\blob.bin'), `$null, 'CurrentUser')) } catch { 'host user cannot decrypt it' }"
    "key-container-old" = "`$p = New-Object Security.Cryptography.CspParameters 24, 'Microsoft Enhanced RSA and AES Cryptographic Provider', 'ppm-survey'; `$p.Flags = 'UseExistingKey'; try { [void] (New-Object Security.Cryptography.RSACryptoServiceProvider `$p); 'key is on the host' } catch { 'no key on the host' }"
    "key-container-new" = "'key is on the host: ' + [Security.Cryptography.CngKey]::Exists('ppm-survey')"
    "certificate"       = "`$s = New-Object Security.Cryptography.X509Certificates.X509Store 'My', 'CurrentUser'; `$s.Open('ReadOnly'); 'on the host: ' + `$s.Certificates.Find('FindBySubjectName', 'ppm-survey', `$false).Count"
    "password-vault"    = "[void] [Windows.Security.Credentials.PasswordVault, Windows.Security.Credentials, ContentType = WindowsRuntime]; try { 'on the host: ' + (New-Object Windows.Security.Credentials.PasswordVault).FindAllByResource('ppm-survey').Count } catch { 'not on the host' }"
    "wmi-task"          = "'on the host: ' + [bool] (Get-ScheduledTask ppm-survey -ErrorAction Ignore)"
    "registry-transacted" = "'key is on the host: ' + [Native]::KeyExists('Software\ppm-survey\registry-transacted')"
    "wininet-cookie"    = "'host reads: ' + [Native]::GetCookie()"
}

$kinds = "nothing", "encrypt-for-user", "key-container-old", "key-container-new", "certificate", "password-vault", "wmi-process", "wmi-process-cim", "wmi-task", "winexec",
    "recent-documents", "wininet-cookie", "browser-control", "registry-transacted", "registry-private-hive", "registry-copy", "registry-rename", "registry-ansi-delete", "registry-notify",
    "system-setting", "win-ini", "own-com-class", "own-com-server", "windows-installer", "toast", "background-transfer"
$before = Get-HostRegistry "$work\before.reg"
foreach ($kind in $kinds) {
    $start = Get-Date
    $answer = (& "$root\ppm.exe" run $powershell -NoProfile -ExecutionPolicy Bypass -File "$work\kind.ps1" $kind $work 2>&1 | ForEach-Object { "$_" }) -join " "
    Start-Sleep -Milliseconds 700
    $files = Get-ChildItem $env:USERPROFILE -Recurse -File -Force -ErrorAction Ignore | Where-Object { $_.LastWriteTime -ge $start -and $_.FullName -notmatch "ntuser|UsrClass" } | ForEach-Object { $_.FullName.Replace($env:USERPROFILE, "~") }
    $after = Get-HostRegistry "$work\after.reg"
    $values = $after | Where-Object { -not $before.Contains($_) }
    $before = $after
    $lines = @("## $kind", "   answer: $answer")
    if ($hostChecks[$kind]) { $lines += "   host:   $(Get-FromHost $hostChecks[$kind])" }
    $lines += $files | Select-Object -First 12 | ForEach-Object { "   file:   $_" }
    $lines += $values | Select-Object -First 10 | ForEach-Object { "   value:  $($_.Substring(0, [Math]::Min(220, $_.Length)))" }
    $lines | Tee-Object "$Out/survey.txt" -Append
}

"## programs that bring their own way of finding the home folder"
$checks = [ordered]@{
    "python" = @("-c", "import pathlib, tempfile, winreg; print(pathlib.Path.home(), tempfile.gettempdir())")
    "node"   = @("-e", "const os=require('os'); console.log(os.homedir(), os.userInfo().homedir, os.tmpdir())")
    "java"   = @("-XshowSettings:properties", "-version")
    "bash"   = @("-c", "for i in 1 2 3; do (echo fork `$i | cat); done; echo home `$HOME; cd ~ && pwd; touch ~/ppm-survey-bash && ls ~ | head -3")
    "pwsh"   = @("-NoProfile", "-Command", "`$HOME; [Environment]::GetFolderPath('ApplicationData')")
}
foreach ($name in $checks.Keys) {
    $path = $name -eq "bash" ? "$env:ProgramFiles\Git\bin\bash.exe" : (Get-Command $name -ErrorAction Ignore).Source
    if (-not $path) { "   ${name}: not on this machine"; continue }
    $arguments = $checks[$name]
    $answer = (& "$root\ppm.exe" run $path @arguments 2>&1 | ForEach-Object { "$_" } | Where-Object { $name -ne "java" -or $_ -match "user.home|java.io.tmpdir" }) -join " | "
    "   ${name}: $answer"
}
Copy-Item "$root\.ppm\logs" $Out -Recurse
exit 0
