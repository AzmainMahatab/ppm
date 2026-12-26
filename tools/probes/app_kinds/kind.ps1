# One kind of application, acted out inside ppm: survey.ps1 starts it and looks at the host afterwards.
param([string] $Kind, [string] $Work)
$ErrorActionPreference = "Stop"
Add-Type -Path (Join-Path $Work "native.dll")
Add-Type -AssemblyName System.Security
$key = "Software\ppm-survey\$Kind"

# Starts this same script again through $Start and returns what the child reported.
function Get-ChildReport([scriptblock] $Start) {
    $file = Join-Path $Work "child-$Kind.txt"
    $command = "$PSHOME\powershell.exe -NoProfile -ExecutionPolicy Bypass -File $PSCommandPath child-report $Work"
    $started = & $Start $command
    for ($i = 0; $i -lt 60 -and -not (Test-Path "$Work\child-report.txt"); $i++) { Start-Sleep -Milliseconds 250 }
    if (-not (Test-Path "$Work\child-report.txt")) { return "child did not report ($started)" }
    Start-Sleep -Milliseconds 300
    Move-Item "$Work\child-report.txt" $file -Force
    "child: $(Get-Content $file)"
}

$answer = switch ($Kind) {
    "nothing" { "ran" }
    "child-report" { "engine=$([Native]::HasEngine()) home=$([Environment]::GetFolderPath('UserProfile'))" | Set-Content "$Work\child-report.txt"; exit }
    "encrypt-for-user" {
        $blob = [Security.Cryptography.ProtectedData]::Protect([Text.Encoding]::UTF8.GetBytes("secret"), $null, "CurrentUser")
        [IO.File]::WriteAllBytes("$Work\blob.bin", $blob); "encrypted $($blob.Length) bytes"
    }
    "key-container-old" {
        $p = New-Object Security.Cryptography.CspParameters 24, "Microsoft Enhanced RSA and AES Cryptographic Provider", "ppm-survey"
        $r = New-Object Security.Cryptography.RSACryptoServiceProvider 2048, $p; $r.PersistKeyInCsp = $true; $r.CspKeyContainerInfo.UniqueKeyContainerName
    }
    "key-container-new" {
        Add-Type -AssemblyName System.Core
        $k = [Security.Cryptography.CngKey]::Create([Security.Cryptography.CngAlgorithm]::ECDsaP256, "ppm-survey"); $k.UniqueName
    }
    "certificate" {
        # As an application does that imports a certificate with its key from a file.
        $c = New-Object Security.Cryptography.X509Certificates.X509Certificate2 "$Work\survey.pfx", "survey", "PersistKeySet,UserKeySet"
        $s = New-Object Security.Cryptography.X509Certificates.X509Store "My", "CurrentUser"; $s.Open("ReadWrite"); $s.Add($c); $s.Close(); $s.Open("ReadOnly")
        $found = $s.Certificates.Find("FindBySubjectName", "ppm-survey", $false)
        "listed: $($found.Count), key: $($found[0].HasPrivateKey)"
    }
    "password-vault" {
        [void] [Windows.Security.Credentials.PasswordVault, Windows.Security.Credentials, ContentType = WindowsRuntime]
        $v = New-Object Windows.Security.Credentials.PasswordVault
        $v.Add((New-Object Windows.Security.Credentials.PasswordCredential "ppm-survey", "user", "secret"))
        "stored: $($v.FindAllByResource('ppm-survey').Count)"
    }
    "wmi-process" { Get-ChildReport { param($c) $r = ([wmiclass] "Win32_Process").Create($c); "code $($r.ReturnValue)" } }
    "wmi-process-cim" { Get-ChildReport { param($c) $r = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = $c }; "code $($r.ReturnValue)" } }
    "wmi-task" {
        Register-ScheduledTask -TaskName ppm-survey -Action (New-ScheduledTaskAction -Execute cmd.exe) | Out-String
    }
    "winexec" { Get-ChildReport { param($c) [Native]::Exec($c) } }
    "recent-documents" { "x" | Set-Content "$Work\ppm-survey-document.txt"; [Native]::Recent("$Work\ppm-survey-document.txt"); Start-Sleep 3; "asked" }
    "wininet-cookie" { "set $([Native]::SetCookie()), read back: $([Native]::GetCookie())"; Start-Sleep 2 }
    "browser-control" {
        Add-Type -AssemblyName System.Windows.Forms
        $b = New-Object Windows.Forms.WebBrowser; $b.ScriptErrorsSuppressed = $true
        $b.Navigate("https://example.com/")
        $end = (Get-Date).AddSeconds(15)
        while ($b.ReadyState -ne "Complete" -and (Get-Date) -lt $end) { [Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 50 }
        "state $($b.ReadyState), title $($b.DocumentTitle)"; Start-Sleep 2
    }
    "registry-transacted" { [Native]::Transacted($key) }
    "registry-private-hive" { [Native]::PrivateHive("$Work\private.hiv") }
    "registry-copy" { [Native]::CopyTree($key) }
    "registry-rename" { [Native]::Rename($key) }
    "registry-ansi-delete" { [Native]::AnsiDelete($key) }
    "registry-notify" { [Native]::Notify($key) }
    "system-setting" { "set $([Native]::KeyboardDelay(3))" }
    "win-ini" { "set $([Native]::ProfileString())" }
    "own-com-class" {
        $id = "{5D9A1C70-3C55-4E0B-9B0B-7F1E1B7A0001}"
        $k = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey("Software\Classes\CLSID\$id\InprocServer32")
        $k.SetValue("", "$env:SystemRoot\System32\scrrun.dll"); $k.SetValue("ThreadingModel", "Both"); $k.Close()
        $k = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey("Software\Classes\PpmSurvey.Object\CLSID"); $k.SetValue("", $id); $k.Close()
        "program id finds: $([Type]::GetTypeFromProgID('PpmSurvey.Object').GUID)"
        # scrrun.dll does not know the class, so CLASS_E_CLASSNOTAVAILABLE shows that Windows loaded it.
        try { [Activator]::CreateInstance([Type]::GetTypeFromCLSID($id)) } catch { "0x{0:X8}" -f $_.Exception.InnerException.HResult; "0x{0:X8}" -f $_.Exception.HResult }
    }
    "own-com-server" {
        $id = "{5D9A1C70-3C55-4E0B-9B0B-7F1E1B7A0002}"
        $k = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey("Software\Classes\CLSID\$id\LocalServer32")
        $k.SetValue("", "$PSHOME\powershell.exe -NoProfile -ExecutionPolicy Bypass -File $PSCommandPath child-report $Work"); $k.Close()
        Get-ChildReport { $job = [PowerShell]::Create().AddScript("[Activator]::CreateInstance([Type]::GetTypeFromCLSID('$id'))"); [void] $job.BeginInvoke(); Start-Sleep 4; "$($job.Streams.Error)" }
    }
    "windows-installer" {
        $i = New-Object -ComObject WindowsInstaller.Installer; "version $([__ComObject].InvokeMember('Version', 'GetProperty', $null, $i, $null))"
    }
    "toast" {
        [void] [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
        [void] [Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom, ContentType = WindowsRuntime]
        $x = New-Object Windows.Data.Xml.Dom.XmlDocument; $x.LoadXml("<toast><visual><binding template='ToastGeneric'><text>ppm-survey</text></binding></visual></toast>")
        $n = [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier("ppm-survey")
        $n.Show((New-Object Windows.UI.Notifications.ToastNotification $x)); "shown, setting $($n.Setting)"; Start-Sleep 2
    }
    "background-transfer" {
        Import-Module BitsTransfer
        $j = Start-BitsTransfer https://example.com/ "$Work\bits.html" -Asynchronous; "state $($j.JobState)"; $j | Remove-BitsTransfer
    }
}
"engine=$([Native]::HasEngine()); $($answer -join '; ')"
