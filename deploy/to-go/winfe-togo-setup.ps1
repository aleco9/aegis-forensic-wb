<#
.SYNOPSIS
    Aegis Forensic Write Blocker — WinFE (Windows Forensic Environment) "To Go" Setup Script.
.DESCRIPTION
    Configures WinPE / WinFE SAN Policy = 4 (OfflineAll) so attached evidence disks are never
    automatically mounted or written to during field triage.
#>
[CmdletBinding()]
param(
    [string]$TargetDir = ".\dist\aegis-winfe-togo"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

New-Item -ItemType Directory -Force -Path "$TargetDir\bin" | Out-Null
New-Item -ItemType Directory -Force -Path "$TargetDir\scripts" | Out-Null

Copy-Item ".\deploy\windows\install-driver-testsign.ps1" "$TargetDir\scripts\" -Force
if (Test-Path ".\target\release\aegis-wb.exe") {
    Copy-Item ".\target\release\aegis-wb.exe" "$TargetDir\bin\" -Force
}

@"
@echo off
echo [Aegis WinFE] Enforcing SAN Policy=OfflineAll and disabling automount...
(
  echo san policy=offlineall
  echo automount disable
  echo automount scrub
  echo exit
) | diskpart.exe
echo [Aegis WinFE] Running empirical Daubert self-test...
bin\aegis-wb.exe validate-daubert
"@ | Set-Content -Path "$TargetDir\start-aegis-winfe.cmd" -Encoding ASCII

Write-Host "[Aegis WinFE] Portable package prepared at $TargetDir" -ForegroundColor Green
