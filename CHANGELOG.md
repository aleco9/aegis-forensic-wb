# Changelog

All notable changes to **Aegis Forensic Write Blocker (`aegis-forensic-wb`)** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.3] - 2026-12-23

### Fixed (Critical Forensic Security Fix)
- **Real OS-Level Windows Write-Blocking Enforcement & Zero-Lie Verification (`native/windows/vds_ioctl_hal.cpp`, `crates/aegis-core/src/adapters/mod.rs`, `crates/aegis-core/src/service.rs`, `desktop/src-tauri/build.rs`)**:
  - Fixed P0 false-positive bug where non-boot physical devices were displayed as `WRITE_BLOCKED` even when the OS still allowed writes. Added honest `DeviceProtectionState::Unprotected` (`SIN PROTECCIÓN (ESCRITURA ABIERTA)`) state so Aegis NEVER reports a disk as protected unless the OS kernel actually confirms read-only enforcement.
  - Embedded Windows UAC `requireAdministrator` manifest in `desktop/src-tauri/build.rs` so Windows 10/11 grants Administrator privileges required for physical disk write-blocking.
  - Upgraded `aegis_hal_set_read_only` on Windows to apply `IOCTL_DISK_SET_DISK_ATTRIBUTES` (`Persist=TRUE` with automatic fallback to `Persist=FALSE` for removable USB flash drives), `IOCTL_DISK_UPDATE_PROPERTIES`, `FSCTL_LOCK_VOLUME` + `FSCTL_DISMOUNT_VOLUME` on every mounted drive letter (`D:\`, etc.) so Windows Explorer immediately refuses file copies (`ERROR_WRITE_PROTECT`), `StorageDevicePolicies\WriteProtect` registry synchronization for USB mass storage, and post-enforcement verification via `IOCTL_DISK_IS_WRITABLE`.
  - Updated `AegisForensicEngine::scan_devices()` and `block_all_external()` to actively enforce write-blocking on physical OS devices (not only virtual witness devices).
- **USB Brand Recognition & Volume Label / Filesystem Display (`native/windows/vds_ioctl_hal.cpp`)**:
  - Filtered generic `"USB"` vendor strings and added known-brand detection (`SanDisk`, `Kingston`, `Samsung`, etc.) plus `GetVolumeInformationA` to display real drive volume labels and filesystems (e.g., `D:\ [EVIDENCIA · exFAT]`).

## [1.0.2] - 2026-12-23

### Improved
- **Intuitive Auto-Block Protection Banner with System Disk (`C:\` / `D:\`) Exception (`desktop/src/App.tsx`, `desktop/src/i18n/translations.ts`)**: Added a prominent plain-language banner clearly informing the user that every newly connected device (USB, SATA, NVMe) will be automatically write-blocked, explicitly noting the exception for the host Windows system disk (`C:\` or `D:\` as detected), switching to a high-visibility warning if Auto-Block is disabled.
- **At-a-Glance 3-Card Storage Status Strip (`desktop/src/App.tsx`)**: Added an intuitive summary strip (System Drive Exception / Protected Read-Only / Authorized Destinations RW) for immediate comprehension of system state.

## [1.0.1] - 2026-12-23

### Fixed & Improved
- **Windows Zero-Console Daemon Launch (`desktop/src-tauri/src/lib.rs`, `crates/aegis-core/src/diagnostics.rs`)**: Applied `CREATE_NO_WINDOW` (`0x08000000`) when spawning `aegis-daemon.exe` and `reg.exe` on Windows so launching the DFIR Console never opens a blank Windows Terminal window.
- **Full Windows Hardware Discovery & Real Capacity Without Elevation (`native/windows/vds_ioctl_hal.cpp`, `native/include/aegis_hal.h`)**: Added `vendor` and `firmware_revision` fields across the C ABI, Rust FFI, and Desktop UI; added `GENERIC_READ` + `IOCTL_DISK_GET_DRIVE_GEOMETRY_EX` + `StorageDeviceSeekPenaltyProperty` + native COM WMI (`Win32_DiskDrive` via `IWbemLocator`, zero child processes) + logical drive letter mapping so real storage capacity (fixing `0 B`), brand, full model, serial, firmware, and drive letters display accurately even without Administrator privileges.
- **Contextual External Media Protection Button & Live Hot-Plug Detection (`desktop/src/App.tsx`)**: Replaced the always-red emergency button with a calm emerald status indicator (`Todos los Medios Externos Protegidos (N/N)`) when all external media are already read-only, activating in pulsing red (`Re-Bloquear Destinos Activos (N)`) only when at least one destination drive is unlocked for Read/Write; added automatic 3-second hot-plug polling with toast notifications when new devices are connected.
- **Guided 2-Step Forensic Confirmation Modal (`desktop/src/App.tsx`, `desktop/src/i18n/translations.ts`)**: Redesigned the Read/Write authorization modal with a Target Device verification summary card, Step 1 live character counter + standard forensic reason quick-fill button, Step 2 plain-language instructions + highlighted safety code + 1-click "Copiar código" button + non-misleading placeholder + live verification badge and button guard.

## [1.0.0] - 2026-12-23

### Added
- **KMDF Pass-Through Binary Buffer Parser (`native/windows/kmdf_filter/`)**:
  - Added strict zero-allocation parsers (`aegis_kmdf_parse_ioctl_buffer`, `aegis_kmdf_evaluate_ioctl_buffer`) for `SCSI_PASS_THROUGH(_DIRECT)`, `ATA_PASS_THROUGH(_DIRECT)`, and `STORAGE_PROTOCOL_COMMAND` (SCSI/ATA/NVMe) with explicit 32-bit WoW64 vs 64-bit ABI verification, `DATA_OUT` transfer-direction fail-closed guards, SAT (`0xA1`/`0x85`) unwrapping, and NVMe Admin vs NVM I/O segregation.
  - Blocked additional disk layout/format IOCTLs (`SET_DRIVE_LAYOUT`, `FORMAT_TRACKS`, `CREATE_DISK`, `DELETE_DRIVE_LAYOUT`) and bumped `aegis_diskflt.inf` to `12/23/2026,1.0.0.0`.
- **Forensic Self-Diagnostics (`aegis-wb doctor` & `GET /api/v1/doctor`)**:
  - Added `aegis_core::diagnostics` executing 7 strictly read-only system checks (`native_hal_ffi`, `storage_enumeration`, `data_dir_and_policy`, `audit_ledger_integrity`, `os_write_block_layer`, `daemon_and_sidecars`, `forensic_reporting_bridge`) with deterministic exit codes (`0` pass/warn, `1` fail, `2` strict warn).
- **Unified Desktop + Sidecar Packaging & Multi-OS Installers**:
  - Bundled `aegis-wb` and `aegis-daemon` sidecars into Tauri v2 desktop builds (`tauri.bundle.conf.json`, `scripts/stage-sidecars.{sh,ps1}`), isolated daemon `AEGIS_DATA_DIR` (`data_dir/daemon`), clean `RunEvent::Exit` lifecycle shutdown, `.deb` non-fatal `postinst`/`prerm` hooks, `scripts/install-from-source.sh`, and Multi-OS GitHub Actions release pipeline (`Windows x64/ARM64`, `macOS Intel/Apple Silicon`, `Linux .deb amd64/arm64`).
- **Deterministic Documentation Pipeline (`python-forensics` v1.0.0)**:
  - Added `aegis-doc` (`doc_builder.py`) converting Markdown ASTs cleanly to styled Letter PDFs (cross-OS Unicode TTF font discovery and XML-escaped inline text) and DOCX documents.
- **Forensic Manual (`R4`) & Comparative Superiority Whitepaper (`R5`)**:
  - Added `docs/06-manual/manual-usuario-operacion-forense.md` (covering Multi-OS installation, Gatekeeper/SmartScreen bypasses, GUI/CLI/Daemon, Daubert workflow, USB "To Go", Troubleshooting, and ES/EN glossary) and `docs/07-whitepaper/estudio-comparativo-superioridad.md` (comparing Aegis v1.0.0 vs SAFE Block, Sherlock Pro, Thumbscrew/Registry, CAINE/PALADIN, and Tableau Hardware).

## [0.1.0] - 2026-12-23

### Added
- **C/C++20 Native Core (`native/`)**:
  - Cross-platform NIST CFTT Storage Command Classifier for USB (SCSI CDBs), SATA (ATA opcodes), and NVMe (NVM/Admin opcodes) with bilingual ES/EN Plain-English forensic explanations.
  - Platform HAL shims for macOS (`IOKit`/`DiskArbitration`/`statfs`), Linux (`ioctl(BLKROSET)`/`sysfs`), and Windows (`IOCTL_DISK_SET_DISK_ATTRIBUTES`/`IOCTL_STORAGE_QUERY_PROPERTY`).
  - Windows KMDF UpperDisk Filter Driver (`aegis_diskflt.c`, `.h`, `.inf`) intercepting `IRP_MJ_WRITE`, TRIM/UNMAP, and pass-through commands.
  - CTest unit test suites (`test_command_classifier`, `test_kmdf_filter_logic`).
- **Rust Workspace (`crates/`)**:
  - `aegis-hal-ffi`: Safe C++20 FFI bridge compiled via `cc::Build`.
  - `aegis-core`: Hexagonal architecture with 6 design patterns (Ports & Adapters, Strategy, Chain of Responsibility, State, Command, Observer), SHA-256 hash-chain Audit Ledger, single-pass concurrent Multi-Hasher (SHA-256/BLAKE3/MD5/SHA-1), Read-Only Raw Bitstream Imager, and 3-stage NIST CFTT / Daubert Empirical Witness Validator.
  - `aegis-daemon`: Loopback HTTP/JSON + SSE control plane (`127.0.0.1:17420`) with persistent `trusted_devices.json`.
  - `aegis-cli`: `aegis-wb` command-line interface.
- **Desktop Application (`desktop/`)**:
  - Tauri v2 + TypeScript + React + Tailwind DFIR Operations Console & System Tray app, bilingual ES/EN (Spanish judicial default), dual UTC + Local timestamps, interactive 3-stage Daubert Wizard, Multi-Hash Verifier & Raw Imager, and live Refusal Log stream.
- **Python Forensic Reporting & NIST CFTT Harness (`python-forensics/`)**:
  - Court-ready PDF (`reportlab`) & DOCX (`python-docx`) report generators for Daubert Validation Actas and ISO/IEC 27037 Chain of Custody logs.
  - End-to-end NIST CFTT test harness invoking `aegis-wb`.
- **Full SDLC Documentation (`docs/`)** and **Portable "To Go" Deployment Profiles (`deploy/`)**.
- **Multi-OS GitHub Actions CI/CD** (`ubuntu-latest`, `macos-latest`, `windows-latest`).
