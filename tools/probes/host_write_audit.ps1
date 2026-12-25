# Runs one installed application under ppm on a disposable machine and lists, from Windows' own
# security audit, every write its processes made outside the portable root, and how each of its
# processes was started. Unlike a scan of time stamps, an audit names the process behind a write.
#
#     ./tools/probes/host_write_audit.ps1 -Root <portable root> -App <id> [-Rights restricted]
#
# Needs an elevated session and changes the machine's audit policy and the audit rules of the user's
# AppData, ProgramData and HKCU\Software, so it is meant for a CI runner or a virtual machine.
param(
    [Parameter(Mandatory)] [string] $Root,
    [Parameter(Mandatory)] [string] $App,
    [ValidateSet("full", "restricted")] [string] $Rights = "full",
    [int] $Seconds = 20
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
$folders = @("Roaming", "Local", "LocalLow" | ForEach-Object { Join-Path $env:USERPROFILE "AppData\$_" }) +
    $env:ProgramData
foreach ($path in $folders) {
    $acl = Get-Acl $path -Audit
    $acl.AddAuditRule([Security.AccessControl.FileSystemAuditRule]::new(
            $everyone, "WriteData,AppendData,Delete", "ContainerInherit,ObjectInherit", "None", "Success"))
    Set-Acl $path $acl
}
$acl = Get-Acl HKCU:\Software -Audit
$acl.AddAuditRule([Security.AccessControl.RegistryAuditRule]::new(
        $everyone, "SetValue,CreateSubKey,Delete", "ContainerInherit", "None", "Success"))
Set-Acl HKCU:\Software $acl

$since = Get-Date
$ppm = Join-Path $Root "ppm.exe"
if ($Rights -eq "restricted") {
    icacls $Root /grant "*S-1-5-32-545:(OI)(CI)F" /T /Q | Out-Null
    # Basic-user trust level: the same account with its administrator membership disabled.
    runas /trustlevel:0x20000 "$ppm run $App"
    if ($LASTEXITCODE -ne 0) { throw "runas: $LASTEXITCODE" }
} else {
    Start-Process $ppm "run $App" -WorkingDirectory $Root -NoNewWindow
}
Start-Sleep $Seconds

function Read-AuditEvent([int[]] $Id) {
    Get-WinEvent -FilterHashtable @{ LogName = "Security"; Id = $Id; StartTime = $since } | Sort-Object RecordId |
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
$parents = @{}
Get-CimInstance Win32_Process | ForEach-Object { $parents[[int] $_.ProcessId] = [int] $_.ParentProcessId }
# Why several names for one number: Windows reuses the number of a process that has ended.
$tree = @{}
"== processes"
$starts = @(Read-AuditEvent 4688)
foreach ($start in $starts) {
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

if ($tree.Count -eq 0) {
    $starts | ForEach-Object NewProcessName | Sort-Object -Unique
    throw "none of the $($starts.Count) audited process starts belongs to $Root"
}

"== host writes"
Read-AuditEvent 4663, 4657 | ForEach-Object {
    $id = [Convert]::ToInt32($_.ProcessId, 16)
    $name = Split-Path $_.ProcessName -Leaf
    if ($tree[$id] -contains $name -and -not (Test-UnderRoot $_.ObjectName)) {
        "{0,-24} {1} {2} {3}" -f $name, $_.ObjectName, $_.ObjectValueName, $_.AccessMask
    }
} | Group-Object | Sort-Object Name | ForEach-Object { "{0,4} {1}" -f $_.Count, $_.Name }

"== engine log"
Get-ChildItem (Join-Path $Root ".ppm/logs") -Filter "redirector*" | Get-Content |
    Select-String "attached to process", "Child Injected", "Hardened Child", " ERROR " | ForEach-Object Line
Get-Process | Where-Object { $tree[$_.Id] } | Stop-Process -Force
