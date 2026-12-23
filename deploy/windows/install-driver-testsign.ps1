<#
.SYNOPSIS
    Aegis Forensic Write Blocker — Windows Test-Signing & Automount Hardening Script.
.DESCRIPTION
    Hardens a Windows 10/11 DFIR workstation (or WinFE) by disabling automatic volume mounting,
    scrubbing stale mount points, enabling USBSTOR WriteProtect, and optionally installing the
    Aegis KMDF UpperDisk Filter Driver (aegis_diskflt.inf) in test-signing mode.
#>
[CmdletBinding()]
param(
    [switch]$EnableTestSigning,
    [switch]$InstallFilterDriver,
    [string]$InfPath = ".\native\windows\kmdf_filter\aegis_diskflt.inf"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

Write-Host "[Aegis DFIR] Disabling Windows automount and scrubbing stale mount entries..." -ForegroundColor Cyan
@"
automount disable
automount scrub
exit
"@ | diskpart.exe

Write-Host "[Aegis DFIR] Setting StorageDevicePolicies\WriteProtect = 1..." -ForegroundColor Cyan
$regPath = "HKLM:\SYSTEM\CurrentControlSet\Control\StorageDevicePolicies"
if (-not (Test-Path $regPath)) {
    New-Item -Path $regPath -Force | Out-Null
}
Set-ItemProperty -Path $regPath -Name "WriteProtect" -Type DWord -Value 1

if ($EnableTestSigning) {
    Write-Host "[Aegis DFIR] Enabling Windows Test-Signing for KMDF driver validation..." -ForegroundColor Yellow
    bcdedit.exe /set testsigning on
}

if ($InstallFilterDriver) {
    if (-not (Test-Path $InfPath)) {
        throw "KMDF filter INF not found at $InfPath"
    }
    Write-Host "[Aegis DFIR] Installing KMDF UpperDisk filter via pnputil..." -ForegroundColor Cyan
    pnputil.exe /add-driver $InfPath /install
}

Write-Host "[Aegis DFIR] Hardening complete. Reboot required if KMDF filter or test-signing was enabled." -ForegroundColor Green
