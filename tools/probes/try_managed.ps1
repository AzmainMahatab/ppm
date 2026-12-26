# Throwaway: a .NET Framework program for any processor under the released ppm.
$ErrorActionPreference = "Stop"
gh release download v0.2.0 --repo AzmainMahatab/ppm --pattern "*-windows-$($env:PROCESSOR_ARCHITECTURE -eq 'ARM64' ? 'arm64' : 'x64')-cli.zip" --output old.zip
Expand-Archive old.zip old
Set-Content managed.cs 'class M { static int Main() { System.Console.WriteLine("ran as " + System.Runtime.InteropServices.RuntimeEnvironment.GetSystemVersion() + " " + System.Environment.GetEnvironmentVariable("PROCESSOR_ARCHITECTURE")); return 7; } }'
$csc = Get-ChildItem "$env:WINDIR\Microsoft.NET\Framework*\v4*\csc.exe" | Select-Object -First 1
foreach ($platform in "anycpu", "anycpu32bitpreferred", "x64", "x86") {
    & $csc /nologo /platform:$platform "/out:old\$platform.exe" managed.cs
    "$platform alone"; & "old\$platform.exe"
}
Set-Location old
./ppm.exe init | Out-Null
foreach ($platform in "anycpu", "anycpu32bitpreferred", "x64", "x86") { "$platform under ppm 0.2.0"; ./ppm.exe run "$PWD\$platform.exe"; "exit code $LASTEXITCODE" }
$global:LASTEXITCODE = 0
