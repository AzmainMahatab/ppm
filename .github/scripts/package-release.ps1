# Packs the built programs of one architecture into its two release archives, each with a checksum
# file beside it: the full one, and one without the window for those who only use the command line.
param(
    # The folder with the built ppm.exe and ppm-desktop.exe.
    [Parameter(Mandatory)] [string] $Programs,
    [Parameter(Mandatory)] [ValidateSet("x64", "arm64")] [string] $Arch,
    [Parameter(Mandatory)] [ValidatePattern("^v\d+\.\d+\.\d+")] [string] $Tag
)

$ErrorActionPreference = "Stop"

$cli = @((Join-Path $Programs "ppm.exe"), "README.md", "ARCHITECTURE.md")
$archives = [ordered]@{
    "ppm-$Tag-windows-$Arch.zip"     = $cli + (Join-Path $Programs "ppm-desktop.exe")
    "ppm-$Tag-windows-$Arch-cli.zip" = $cli
}
foreach ($name in $archives.Keys) {
    Compress-Archive -Path $archives[$name] -DestinationPath $name -Force
    $hash = (Get-FileHash -Path $name -Algorithm SHA256).Hash.ToLower()
    # Why LF and not Out-File: `sha256sum -c` reads a CR as part of the file name.
    [IO.File]::WriteAllText("$PWD/$name.sha256", "$hash  $name`n")
    Write-Output "$name $([math]::Round((Get-Item $name).Length / 1MB, 1)) MB"
}
