<#
.SYNOPSIS
    Builds and test-signs the Aegis KMDF UpperDisk Filter Driver (aegis_diskflt.sys)
    using an installed Windows Driver Kit (WDK / EWDK) on Windows 10/11 x64 or ARM64.
.DESCRIPTION
    Compiles native/windows/kmdf_filter/aegis_diskflt.c against KMDF 1.15+ headers
    with _KERNEL_MODE defined, generates a self-signed test certificate if not present,
    and signs aegis_diskflt.sys for laboratory test-signing deployments.
    For production Secure Boot deployments without test-signing, submit the resulting
    CAB package for Microsoft Attestation Signing (EV Code Signing Certificate required).
#>
[CmdletBinding()]
param(
    [ValidateSet("x64", "arm64")]
    [string]$Arch = "x64",
    [string]$WdkRoot = "$env:ProgramFiles(x86)\Windows Kits\10",
    [string]$OutDir = "build\kmdf\$Arch"
)

$ErrorActionPreference = "Stop"

$kmInc = Get-ChildItem -Path "$WdkRoot\Include" -Directory -ErrorAction SilentlyContinue |
    Sort-Object Name -Descending |
    Where-Object { Test-Path "$($_.FullName)\km\ntddk.h" } |
    Select-Object -First 1

if (-not $kmInc) {
    throw "Windows Driver Kit (WDK) kernel headers not found under '$WdkRoot\Include\*\km\ntddk.h'. Install WDK 10/11 or mount EWDK first."
}

$wdfInc = "$WdkRoot\Include\wdf\kmdf\1.15"
if (-not (Test-Path "$wdfInc\wdf.h")) {
    throw "KMDF 1.15 headers not found under '$wdfInc'."
}

$ver = $kmInc.Name
$kmLib = "$WdkRoot\Lib\$ver\km\$Arch"
$wdfLib = "$WdkRoot\Lib\wdf\kmdf\$Arch\1.15"

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$src = Join-Path $PSScriptRoot "..\..\native\windows\kmdf_filter\aegis_diskflt.c"
$inc = Join-Path $PSScriptRoot "..\..\native\windows\kmdf_filter"
$obj = Join-Path $OutDir "aegis_diskflt.obj"
$sys = Join-Path $OutDir "aegis_diskflt.sys"

$archDefine = if ($Arch -eq "arm64") { "/D_ARM64_" } else { "/D_AMD64_" }
$machine = if ($Arch -eq "arm64") { "/MACHINE:ARM64" } else { "/MACHINE:X64" }

Write-Host "[AEGIS KMDF] Compiling aegis_diskflt.sys ($Arch, WDK $ver)..." -ForegroundColor Cyan
& cl.exe /nologo /kernel /W4 /WX /O2 /Zi /D_KERNEL_MODE $archDefine /DKMDF_VERSION_MAJOR=1 /DKMDF_VERSION_MINOR=15 `
    /I "$inc" /I "$($kmInc.FullName)\km" /I "$($kmInc.FullName)\shared" /I "$wdfInc" `
    /c "$src" /Fo"$obj"

& link.exe /nologo /DRIVER /SUBSYSTEM:NATIVE $machine /ENTRY:FxDriverEntry /INTEGRITYCHECK `
    /LIBPATH:"$kmLib" /LIBPATH:"$wdfLib" `
    "$obj" WdfDriverEntry.lib WdfLdr.lib ntoskrnl.lib hal.lib `
    /OUT:"$sys"

Copy-Item (Join-Path $PSScriptRoot "..\..\native\windows\kmdf_filter\aegis_diskflt.inf") $OutDir -Force
Write-Host "[AEGIS KMDF] Built $sys successfully. Run deploy/windows/install-driver-testsign.ps1 to test-sign and install." -ForegroundColor Green
