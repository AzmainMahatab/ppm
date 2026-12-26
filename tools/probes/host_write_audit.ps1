# Runs one installed application under ppm, or ppm's own window, on a disposable machine and lists,
# from Windows' own security audit, every write its processes made outside the portable root, and
# how each of its processes was started. Unlike a scan of time stamps, an audit names the process
# behind a write.
#
#     ./tools/probes/host_write_audit.ps1 -Root <portable root> [-App <id>] [-Arguments <text>] [-Rights restricted]
#
# Without -App the window is watched. The program is closed as a user would, so what it saves on its
# way out is seen too. The script also writes to the watched places itself, and fails if the audit
# does not show those writes.
#
# Needs an elevated session and changes the machine's audit policy and the audit rules of the user's
# profile, ProgramData and HKCU, so it is meant for a CI runner or a virtual machine.
param(
    [Parameter(Mandatory)] [string] $Root,
    [string] $App = "",
    [string] $Arguments = "",
    [ValidateSet("full", "restricted")] [string] $Rights = "full",
    [int] $Seconds = 20,
    [int] $CloseSeconds = 8
)
$ErrorActionPreference = "Stop"
$Root = (Resolve-Path $Root).Path

# Subcategories by GUID: their names are localized.
$subcategories = @{
    "Process Creation" = "{0CCE922B-69AE-11D9-BED3-505054503030}"
    "File System"      = "{0CCE921D-69AE-11D9-BED3-505054503030}"
    "Registry"         = "{0CCE921E-69AE-11D9-BED3-505054503030}"
}
foreach ($id in $subcategories.Values) {
    auditpol /set /subcategory:$id /success:enable | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "auditpol: $LASTEXITCODE" }
}
$policy = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit"
New-Item $policy -Force | Out-Null
Set-ItemProperty $policy ProcessCreationIncludeCmdLine_Enabled 1 -Type DWord
wevtutil sl Security /ms:536870912

$everyone = [Security.Principal.SecurityIdentifier]::new("S-1-1-0")
foreach ($path in $env:USERPROFILE, $env:ProgramData) {
    $acl = Get-Acl $path -Audit
    $acl.AddAuditRule([Security.AccessControl.FileSystemAuditRule]::new(
            $everyone, "WriteData,AppendData,Delete", "ContainerInherit,ObjectInherit", "None", "Success"))
    Set-Acl $path $acl
}
# Why Classes is named: it is a hive of its own, which rules on the rest of HKCU do not reach.
foreach ($path in "HKCU:\", "HKCU:\Software\Classes") {
    $acl = Get-Acl $path -Audit
    $acl.AddAuditRule([Security.AccessControl.RegistryAuditRule]::new(
            $everyone, "SetValue,CreateSubKey,Delete", "ContainerInherit", "None", "Success"))
    Set-Acl $path $acl
}

$since = Get-Date
# One place of each kind, new and existing folders, so that a rule that did not take hold is noticed.
$control = "ppm-audit-control"
$controlFiles = $env:USERPROFILE, [Environment]::GetFolderPath("MyDocuments"), $env:APPDATA, $env:LOCALAPPDATA,
    (Join-Path $env:USERPROFILE "AppData\LocalLow"), $env:ProgramData |
    ForEach-Object { Join-Path $_ "$control.txt" }
$controlKeys = "Environment", "Control Panel\Desktop", "Software", "Software\Classes", "Software\Microsoft\Windows\CurrentVersion"
foreach ($path in $controlFiles) {
    Set-Content $path "control"
    Remove-Item $path
}
foreach ($key in $controlKeys) {
    New-ItemProperty "HKCU:\$key" $control -Value 1 | Out-Null
    Remove-ItemProperty "HKCU:\$key" $control
}

$program = Join-Path $Root ($App ? "ppm.exe" : "ppm-desktop.exe")
$command = $App ? "run $App $Arguments" : $Arguments
if ($Rights -eq "restricted") {
    icacls $Root /grant "*S-1-5-32-545:(OI)(CI)F" /T /Q | Out-Null
    # Basic-user trust level: the same account with its administrator membership disabled.
    runas /trustlevel:0x20000 "$program $command"
    if ($LASTEXITCODE -ne 0) { throw "runas: $LASTEXITCODE" }
} else {
    $start = $command ? @{ ArgumentList = $command } : @{}
    Start-Process $program @start -WorkingDirectory $Root -NoNewWindow
}
Start-Sleep $Seconds

function Read-AuditEvent([int[]] $Id, [datetime] $From = $since) {
    try {
        $events = Get-WinEvent -FilterHashtable @{ LogName = "Security"; Id = $Id; StartTime = $From }
    } catch {
        # Why: a time span without events is an answer here, which Get-WinEvent reports as an error.
        if ($_.FullyQualifiedErrorId -notlike "NoMatchingEventsFound*") { throw }
        return
    }
    $events | Sort-Object RecordId |
        ForEach-Object {
            $fields = @{ Event = $_.Id }
            foreach ($data in ([xml] $_.ToXml()).Event.EventData.Data) { $fields[$data.Name] = $data.'#text' }
            $fields
        }
}

# Why the drive is left out: the audit names a file by its volume device (\Device\HarddiskVolume3\...)
# on some drives and by its letter on others.
$belowDrive = $Root.Substring(2)
function Test-UnderRoot([string] $Path) {
    ($Path -replace "^(\\Device\\HarddiskVolume\d+|[A-Za-z]:)", "").StartsWith($belowDrive, "OrdinalIgnoreCase")
}

# The application's tree: everything started from the root, and everything those started. A process
# started by a service on their behalf names them only as its parent at run time, not as its creator.
# Why several names for one number: Windows reuses the number of a process that has ended.
$tree = @{}
function Show-ProcessStart($Starts) {
    $parents = @{}
    Get-CimInstance Win32_Process | ForEach-Object { $parents[[int] $_.ProcessId] = [int] $_.ParentProcessId }
    foreach ($start in $Starts) {
        $id = [Convert]::ToInt32($start.NewProcessId, 16)
        $creator = [Convert]::ToInt32($start.ProcessId, 16)
        $parent = $parents[$id] ?? 0
        if (-not ($tree[$creator] -or $tree[$parent] -or (Test-UnderRoot $start.NewProcessName))) { continue }
        $name = Split-Path $start.NewProcessName -Leaf
        $process = Get-Process -Id $id -ErrorAction Ignore |
            Where-Object ProcessName -eq (Split-Path $start.NewProcessName -LeafBase)
        $engine = if ($process) { [bool] ($process.Modules.ModuleName -match "^redirector(32|64)\.dll$") } else { "ended" }
        $tree[$id] = @($tree[$id]) + $name
        $command = "$($start.CommandLine)"
        "{0,-26} pid {1,-6} creator {2} ({3}) parent {4} elevation {5} engine {6}`n      {7}" -f $name, $id, $creator,
            (Split-Path "$($start.ParentProcessName)" -Leaf), $parent, $start.TokenElevationType, $engine,
            $command.Substring(0, [Math]::Min(400, $command.Length))
    }
}

"== processes"
$starts = @(Read-AuditEvent 4688)
Show-ProcessStart $starts

if ($tree.Count -eq 0) {
    $starts | ForEach-Object NewProcessName | Sort-Object -Unique
    throw "none of the $($starts.Count) audited process starts belongs to $Root"
}

$window = Add-Type -PassThru -Namespace Audit -Name Window -MemberDefinition @'
[DllImport("user32.dll")] public static extern IntPtr GetLastActivePopup(IntPtr window);
[DllImport("user32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
public static extern bool PostMessageW(IntPtr window, uint message, IntPtr w, IntPtr l);
'@
$WM_CLOSE = 0x0010
$closing = Get-Date
# Why several rounds: a first-run dialog has to go before the window behind it accepts being closed.
foreach ($round in 1..3) {
    Get-Process | Where-Object { $_.MainWindowHandle -ne 0 -and $tree[$_.Id] -contains "$($_.ProcessName).exe" } |
        ForEach-Object {
            $target = $window::GetLastActivePopup($_.MainWindowHandle)
            $sent = $window::PostMessageW($target, $WM_CLOSE, [IntPtr]::Zero, [IntPtr]::Zero)
            "round ${round}: closing a window of $($_.ProcessName) (pid $($_.Id)): $sent"
        }
    Start-Sleep ([Math]::Ceiling($CloseSeconds / 3))
}
"still running: " + (@(Get-Process | Where-Object { $tree[$_.Id] -contains "$($_.ProcessName).exe" } | ForEach-Object ProcessName) -join ", ")
"== processes started while closing"
Show-ProcessStart @(Read-AuditEvent 4688 $closing)

$writes = @(Read-AuditEvent 4663, 4657)
"== control"
$own = @($writes | Where-Object { [Convert]::ToInt32($_.ProcessId, 16) -eq $PID })
# The audit names the Classes hive `<user>_Classes`.
$expected = @($controlFiles | ForEach-Object { $_.Substring(2) }) + ($controlKeys -replace "^Software\\Classes", "_Classes")
$missed = @($expected | Where-Object {
        $place = $_
        -not ($own | Where-Object {
                "$($_.ObjectName)".EndsWith($place, "OrdinalIgnoreCase") -and
                ($_.ObjectType -eq "File" -or $_.ObjectValueName -eq $control)
            })
    })
"$($expected.Count - $missed.Count) of $($expected.Count) control writes seen"
if ($missed) { throw "the audit missed its own writes to: $($missed -join ', ')" }

"== host writes"
$writes | ForEach-Object {
    $id = [Convert]::ToInt32($_.ProcessId, 16)
    # Why the number alone can decide: Windows leaves the name out of some events. Such a write is
    # shown, although the number may by then belong to another program.
    $name = $_.ProcessName ? (Split-Path $_.ProcessName -Leaf) : "(unnamed, pid $id)"
    $ours = $_.ProcessName ? ($tree[$id] -contains $name) : $tree.ContainsKey($id)
    if ($ours -and -not (Test-UnderRoot "$($_.ObjectName)")) {
        "{0,-24} {1} {2} {3}" -f $name, $_.ObjectName, $_.ObjectValueName, $_.AccessMask
    }
} | Group-Object | Sort-Object Name | ForEach-Object { "{0,4} {1}" -f $_.Count, $_.Name }

"== engine log"
Get-ChildItem (Join-Path $Root ".ppm/logs") -Filter "redirector*" | Get-Content |
    Select-String "attached to process", "Child Injected", "Hardened Child", " ERROR " | ForEach-Object Line
Get-Process | Where-Object { $tree[$_.Id] } | Stop-Process -Force
