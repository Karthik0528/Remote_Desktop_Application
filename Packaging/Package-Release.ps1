<#
.SYNOPSIS
    Packages RemoteDesktop Host, Controller, and Signalling builds for Release distribution.

.DESCRIPTION
    Builds and publishes framework-dependent or self-contained win-x64 binaries into
    dist/RemoteDesktop-<Version>-win-x64, includes documentation and SHA-256 checksums,
    and compresses a zip archive. Does NOT register background services, auto-startup keys,
    or unattended access.
#>
[CmdletBinding()]
param(
    [string]$Version = "1.0.0",
    [string]$Runtime = "win-x64",
    [switch]$SelfContained,
    [string]$OutputRoot = ""
)

$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($OutputRoot)) {
    $OutputRoot = Join-Path $RepoRoot "dist"
}

$BundleName = "RemoteDesktop-$Version-$Runtime"
$StageRoot = Join-Path $OutputRoot $BundleName
$ZipPath = Join-Path $OutputRoot "$BundleName.zip"
$ScFlag = if ($SelfContained.IsPresent) { "true" } else { "false" }

Write-Host "Packaging $BundleName (SelfContained=$ScFlag)..." -ForegroundColor Cyan

if (Test-Path $StageRoot) {
    Remove-Item -Recurse -Force $StageRoot
}
if (Test-Path $ZipPath) {
    Remove-Item -Force $ZipPath
}

New-Item -ItemType Directory -Force -Path $StageRoot | Out-Null

$Targets = @(
    @{ Name = "Host"; Project = (Join-Path $RepoRoot "Host\Host.csproj") },
    @{ Name = "Controller"; Project = (Join-Path $RepoRoot "Controller\Controller.csproj") },
    @{ Name = "Signalling"; Project = (Join-Path $RepoRoot "Signalling\Signalling.csproj") }
)

foreach ($target in $Targets) {
    $dest = Join-Path $StageRoot $target.Name
    Write-Host "Publishing $($target.Name) -> $dest" -ForegroundColor Gray
    & dotnet publish $target.Project `
        --configuration Release `
        --runtime $Runtime `
        --self-contained $ScFlag `
        -p:Version=$Version `
        -p:AssemblyVersion="$Version.0" `
        -p:FileVersion="$Version.0" `
        --output $dest

    if ($LASTEXITCODE -ne 0) {
        throw "dotnet publish failed for $($target.Name) with exit code $LASTEXITCODE."
    }
}

$DocsDest = Join-Path $StageRoot "Documentation"
New-Item -ItemType Directory -Force -Path $DocsDest | Out-Null
Copy-Item (Join-Path $RepoRoot "README.md") -Destination $StageRoot -Force
Copy-Item (Join-Path $RepoRoot "Documentation\INSTALL_AND_UNINSTALL.md") -Destination $DocsDest -Force

$ChecksumsPath = Join-Path $StageRoot "SHA256SUMS.txt"
$Checksums = Get-ChildItem -Path $StageRoot -Recurse -File |
    Where-Object { $_.FullName -ne $ChecksumsPath } |
    Sort-Object FullName |
    ForEach-Object {
        $hash = (Get-FileHash -Algorithm SHA256 -Path $_.FullName).Hash.ToLowerInvariant()
        $rel = $_.FullName.Substring($StageRoot.Length + 1).Replace('\', '/')
        "$hash  $rel"
    }
$Checksums | Set-Content -Path $ChecksumsPath -Encoding UTF8

Compress-Archive -Path "$StageRoot\*" -DestinationPath $ZipPath -CompressionLevel Optimal

Write-Host "Release bundle created:" -ForegroundColor Green
Write-Host "  Folder: $StageRoot"
Write-Host "  Archive: $ZipPath"
Write-Host "  Checksums: $ChecksumsPath"
