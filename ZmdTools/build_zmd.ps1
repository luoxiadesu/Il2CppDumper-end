# build_zmd.ps1 - Build customized Il2CppDumper for Endfield (zmd)
# Output: <repo_root>\build_out\Il2CppDumper.exe (ignored by git)
#
# Usage (from PowerShell):
#   powershell -ExecutionPolicy Bypass -File ZmdTools\build_zmd.ps1
# Optional parameters:
#   -Configuration Release|Debug (default Release)
#   -NuGetProxy "http://127.0.0.1:7890" (optional, only if NuGet restore needs a proxy)

[CmdletBinding()]
param(
    [string]$Configuration = "Release",
    [string]$NuGetProxy = ""
)

$ErrorActionPreference = "Stop"
$scriptDir = $PSScriptRoot
$repoRoot = Split-Path -Parent $scriptDir
$csproj = Join-Path $repoRoot "Il2CppDumper\Il2CppDumper.csproj"
$outDir = Join-Path $repoRoot "build_out"

if (-not (Test-Path -LiteralPath $csproj)) {
    throw "Cannot find project file: $csproj"
}

$dotnet = Get-Command dotnet -ErrorAction SilentlyContinue
if (-not $dotnet) {
    throw "dotnet SDK not found in PATH. Install .NET 9 SDK (or edit Il2CppDumper.csproj TargetFramework to match your SDK)."
}

if ($NuGetProxy -ne "") {
    $env:HTTPS_PROXY = $NuGetProxy
    $env:HTTP_PROXY = $NuGetProxy
    Write-Host "Using proxy for NuGet restore: $NuGetProxy"
}

Write-Host "Building Il2CppDumper ($Configuration)..."
Write-Host "  Project: $csproj"
Write-Host "  Output : $outDir"

& dotnet build $csproj -c $Configuration -o $outDir
if ($LASTEXITCODE -ne 0) {
    throw "dotnet build failed with exit code $LASTEXITCODE"
}

$exe = Join-Path $outDir "Il2CppDumper.exe"
Write-Host ""
Write-Host "Build succeeded: $exe" -ForegroundColor Green
Write-Host ""
Write-Host "Next steps:"
Write-Host "  1. Metadata-only one-click restore:"
Write-Host "     python ZmdTools\zmd_metadata_restore.py --out-dir D:\zmd_out"
Write-Host "  2. Full one-click pipeline (restore + auto CR/MR + dump + TVM filter):"
Write-Host "     python ZmdTools\zmd_metadata_restore.py --dumper --out-dir D:\zmd_out"
Write-Host "     (or run ZmdTools\zmd_metadata_restore.bat --dumper)"
