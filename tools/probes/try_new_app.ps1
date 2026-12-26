# Throwaway: installs a catalog application, audits its writes, then runs it again for a picture.
param([string] $App, [string] $Arch, [string] $How, [int] $Seconds = 60)
$ErrorActionPreference = "Stop"
New-Item -ItemType Directory out -Force | Out-Null
$root = (Resolve-Path portable).Path
uv run --no-project catalog/tools/catalog.py own-list "$root/.ppm/apps.json"
if ($LASTEXITCODE -ne 0) { throw "catalog.py exited $LASTEXITCODE" }
Push-Location $root
./ppm.exe init
./ppm.exe install $App
if ($LASTEXITCODE -ne 0) { throw "ppm install exited $LASTEXITCODE" }
Pop-Location
$env:GITHUB_TOKEN = $null
$place = (Get-ChildItem "$root\Apps\$Arch" -Directory | Where-Object Name -In "Zoom", "Teams").FullName

$folders = $env:APPDATA, $env:LOCALAPPDATA, $env:ProgramData, "$HOME\Documents", "$HOME\Desktop", "$HOME\Downloads"
function Get-HostState {
    Get-ScheduledTask | ForEach-Object { "task $($_.TaskPath)$($_.TaskName)" }
    Get-Service | ForEach-Object { "service $($_.Name)" }
    Get-ChildItem $folders -Force -ErrorAction Ignore | ForEach-Object { "folder $($_.FullName)" }
    foreach ($key in "HKCU:\Software", "HKCU:\Software\Microsoft", "HKCU:\Software\Microsoft\Office", "HKCU:\Software\Classes") {
        Get-ChildItem $key -ErrorAction Ignore | ForEach-Object { "key $($_.Name)" }
    }
    $run = Get-Item "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -ErrorAction Ignore
    if ($run) { $run.GetValueNames() | ForEach-Object { "run $_ = $($run.GetValue($_))" } }
}
$before = @(Get-HostState)
./tools/probes/host_write_audit.ps1 -Root $root -App $App -Rights $How -Seconds $Seconds *>&1 | Tee-Object out/audit.txt

Start-Process "$root/ppm.exe" -ArgumentList "run", $App -WorkingDirectory $root -NoNewWindow
Start-Sleep 35
"== processes"
Get-Process | Where-Object { $_.Path -and $_.Path.StartsWith("$root\Apps") } | ForEach-Object {
    "$($_.ProcessName) $($_.Id) engine $([bool] ($_.Modules.ModuleName -match '^redirector(32|64)\.dll$')) window '$($_.MainWindowTitle)'"
}
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
$bounds = [Windows.Forms.SystemInformation]::VirtualScreen
$picture = [Drawing.Bitmap]::new($bounds.Width, $bounds.Height)
[Drawing.Graphics]::FromImage($picture).CopyFromScreen($bounds.Location, [Drawing.Point]::Empty, $bounds.Size)
$picture.Save("$PWD\out\screen.png")
"== new on the host"
Get-HostState | Where-Object { $_ -notin $before }
"== who wrote to Mozilla and Clipboard"
Get-WinEvent -FilterHashtable @{ LogName = "Security"; Id = 4663, 4657, 4688 } | ForEach-Object {
    $fields = @{}
    foreach ($data in ([xml] $_.ToXml()).Event.EventData.Data) { $fields[$data.Name] = $data.'#text' }
    if ($_.Id -eq 4688) { if ($fields.NewProcessName -match "firefox|default-browser|Mozilla") { "start $($fields.NewProcessName) by $($fields.ParentProcessName) $($fields.CommandLine)" } }
    elseif ($fields.ObjectName -match "Mozilla|Clipboard") { "write $($fields.ObjectName) by $($fields.ProcessName)" }
} | Group-Object | ForEach-Object Name | Select-Object -First 14
"== new in Home"
Get-ChildItem "$root\Home\AppData\Roaming", "$root\Home\AppData\Local", "$root\Home\Documents" -Force -ErrorAction Ignore | ForEach-Object FullName
"== written beside the program"
Get-ChildItem $place -Recurse -File | Where-Object LastWriteTime -gt (Get-Date).AddSeconds(-$Seconds - 40) | Select-Object -First 10 | ForEach-Object FullName
"== application errors"
Get-WinEvent -FilterHashtable @{ LogName = "Application"; Level = 2; StartTime = (Get-Date).AddMinutes(-5) } -ErrorAction Ignore | Where-Object Message -match "Apps.$Arch" | Select-Object -First 3 | ForEach-Object { $_.Message.Substring(0, [Math]::Min(420, $_.Message.Length)) }
"done"
