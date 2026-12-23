[CmdletBinding()]
param(
    [string]$Target = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RootDir = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$BinDir = Join-Path $RootDir "desktop\src-tauri\binaries"

if ([string]::IsNullOrWhiteSpace($Target)) {
    $hostLine = (& rustc -vV) | Where-Object { $_ -match "^host:\s+" } | Select-Object -First 1
    if (-not $hostLine) {
        throw "Unable to determine Rust host target triple via rustc -vV."
    }
    $Target = ($hostLine -replace "^host:\s+", "").Trim()
}

Write-Host "[stage-sidecars] Building aegis-cli and aegis-daemon for target $Target..." -ForegroundColor Cyan
& cargo build --release -p aegis-cli -p aegis-daemon --manifest-path (Join-Path $RootDir "Cargo.toml") --target $Target
if ($LASTEXITCODE -ne 0) {
    throw "cargo build failed with exit code $LASTEXITCODE"
}

$SrcDir = Join-Path $RootDir "target\$Target\release"
New-Item -ItemType Directory -Force -Path $BinDir | Out-Null

foreach ($bin in @("aegis-wb", "aegis-daemon")) {
    $src = Join-Path $SrcDir "$bin.exe"
    $dst = Join-Path $BinDir "$bin-$Target.exe"
    if (-not (Test-Path $src)) {
        throw "Missing compiled binary at $src"
    }
    Copy-Item -Path $src -Destination $dst -Force
    Write-Host "[stage-sidecars] Staged $dst" -ForegroundColor Green
}
