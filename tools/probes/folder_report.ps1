# Run by a portable PowerShell (`ppm run powershell -NoProfile -File tools/probes/folder_report.ps1`):
# prints where each per-user folder resolves inside the virtualized process, through every API
# family applications use. A path outside the portable root is a folder the engine misses.

$root = $env:PPM_ROOT

function Write-Folder([string]$api, [string]$name, [string]$path) {
    $place = if (-not $path) { 'none' } elseif ($path.StartsWith($root, 'OrdinalIgnoreCase')) { 'root' } else { 'HOST' }
    '{0,-5} {1,-22} {2,-18} {3}' -f $place, $api, $name, $path
}

Add-Type -Namespace Probe -Name Shell -MemberDefinition @'
[DllImport("shell32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
public static extern int SHGetKnownFolderPath(ref Guid id, uint flags, IntPtr token, out IntPtr path);
[DllImport("shell32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
public static extern int SHGetFolderPathW(IntPtr window, int folder, IntPtr token, uint flags, System.Text.StringBuilder path);
[DllImport("shell32.dll", CharSet = CharSet.Ansi, ExactSpelling = true)]
public static extern int SHGetFolderPathA(IntPtr window, int folder, IntPtr token, uint flags, System.Text.StringBuilder path);
[DllImport("shell32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
public static extern bool SHGetSpecialFolderPathW(IntPtr window, System.Text.StringBuilder path, int folder, bool create);
[DllImport("shell32.dll", ExactSpelling = true)]
public static extern int SHGetKnownFolderIDList(ref Guid id, uint flags, IntPtr token, out IntPtr list);
[DllImport("shell32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
public static extern bool SHGetPathFromIDListW(IntPtr list, System.Text.StringBuilder path);
[DllImport("shell32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, PreserveSig = true)]
public static extern int SHParseDisplayName(string name, IntPtr context, out IntPtr list, uint attributes, out uint found);
'@

$known = [ordered]@{
    Profile        = '5E6C858F-0E22-4760-9AFE-EA3317B67173'
    LocalAppData   = 'F1B32785-6FBA-4FCF-9D55-7B8E7F157091'
    LocalAppDataLow = 'A520A1A4-1780-4FF6-BD18-167343C5AF16'
    RoamingAppData = '3EB685DB-65F9-4CF6-A03A-E3EF65729F3D'
    Documents      = 'FDD39AD0-238F-46AF-ADB4-6C85480369C7'
    Desktop        = 'B4BFCC3A-DB2C-424C-B029-7FE99A87C641'
    Downloads      = '374DE290-123F-4565-9164-39C4925E467B'
    Pictures       = '33E28130-4E1E-4676-835A-98395C3BC3BB'
    Music          = '4BD8D571-6D19-48D3-BE97-422220080E43'
    Videos         = '18989B1D-99B5-455B-841C-AB7C74E4DDFC'
    SavedGames     = '4C5C32FF-BB9D-43B0-B5B4-2D72E54EAAA4'
    Screenshots    = 'B7BEDE81-DF94-4682-A7D8-57A52620B86F'
    Recent         = 'AE50C081-EBD2-438A-8655-8A092E34987A'
    Startup        = 'B97D20BB-F46A-4C97-BA10-5E3608430854'
    Programs       = 'A77F5D77-2E2B-44C3-A6A2-ABA601054A51'
}
$csidl = [ordered]@{
    Desktop = 0x10; Documents = 0x05; Pictures = 0x27; Music = 0x0D; Videos = 0x0E
    RoamingAppData = 0x1A; LocalAppData = 0x1C; Profile = 0x28; Recent = 0x08; Startup = 0x07
}

foreach ($name in $known.Keys) {
    $id = [Guid]$known[$name]; $out = [IntPtr]::Zero
    $code = [Probe.Shell]::SHGetKnownFolderPath([ref]$id, 0x4000, [IntPtr]::Zero, [ref]$out)
    $path = if ($code -eq 0) { [Runtime.InteropServices.Marshal]::PtrToStringUni($out) } else { '' }
    Write-Folder 'SHGetKnownFolderPath' $name $path

    $list = [IntPtr]::Zero; $buffer = [Text.StringBuilder]::new(260)
    $code = [Probe.Shell]::SHGetKnownFolderIDList([ref]$id, 0x4000, [IntPtr]::Zero, [ref]$list)
    if ($code -eq 0) { [void][Probe.Shell]::SHGetPathFromIDListW($list, $buffer) }
    Write-Folder 'SHGetKnownFolderIDList' $name $buffer.ToString()
}
foreach ($name in $csidl.Keys) {
    foreach ($api in 'SHGetFolderPathW', 'SHGetFolderPathA') {
        $buffer = [Text.StringBuilder]::new(260)
        [void][Probe.Shell]::$api([IntPtr]::Zero, $csidl[$name], [IntPtr]::Zero, 0, $buffer)
        Write-Folder $api $name $buffer.ToString()
    }
    $buffer = [Text.StringBuilder]::new(260)
    [void][Probe.Shell]::SHGetSpecialFolderPathW([IntPtr]::Zero, $buffer, $csidl[$name], $false)
    Write-Folder 'SHGetSpecialFolderPathW' $name $buffer.ToString()
}
foreach ($name in 'USERPROFILE', 'HOME', 'APPDATA', 'LOCALAPPDATA', 'TEMP', 'TMP', 'HOMEDRIVE', 'HOMEPATH', 'OneDrive') {
    Write-Folder 'environment' $name ([Environment]::GetEnvironmentVariable($name))
}
Write-Folder '.NET' 'GetTempPath' ([IO.Path]::GetTempPath())
Write-Folder 'PowerShell' '$PROFILE' $PROFILE
