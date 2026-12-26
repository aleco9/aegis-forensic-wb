# Changelog

All notable changes to **Aegis Forensic Write Blocker (`aegis-forensic-wb`)** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.2] - 2026-12-26

### Fixed & Improved (macOS FSKit/NTFS Support & 6-Digit OTP PIN Confirmation)
- **macOS FSKit-Compatible `diskutil` Remount & Native NTFS Diagnostic (`native/macos/diskarb_hal.cpp`)**:
  - Replaced `/sbin/mount -u` as the primary external remount path with user-space DiskArbitration `/usr/sbin/diskutil unmount` + `/usr/sbin/diskutil mount [readOnly]` via `posix_spawn` (no shell), supporting macOS 15+ FSKit (`exFAT`, `FAT32`/`msdos`, `APFS`, `HFS+`) without repeated administrator password prompts.
  - Added explicit detection of Apple's built-in read-only `ntfs` driver on macOS so attempting to enable Read/Write on an NTFS USB drive immediately explains in plain Spanish that macOS only reads NTFS natively (recommending `exFAT`/`FAT32` for Mac write access) instead of throwing a cryptic mount error.
  - Improved generic USB controller naming (`VendorCo` / `ProductCode`) to human-readable labels.
- **6-Digit Numeric OTP PIN Confirmation & 1-Click Quick Reasons (`crates/aegis-core/src/service.rs`, `crates/aegis-daemon/src/main.rs`, `desktop/src-tauri/src/lib.rs`, `desktop/src/App.tsx`)**:
  - Added backend-issued, single-use 6-digit numeric PIN challenges (`issue_authorization_pin` / `POST /api/v1/devices/auth-pin`) with 10-minute expiry while keeping `AUTHORIZE-RW-<device_id>` backwards-compatible for CLI automation.
  - Redesigned the 2-step confirmation modal with 3 one-click reason chips in Step 1 and 6 auto-advancing numeric OTP boxes in Step 2, plus a proactive macOS NTFS informational banner in both the Device Inspector and modal.

## [1.1.1] - 2026-12-25

### Fixed & Improved (macOS APFS Consolidation, Native Elevation & Intuitive UX)
- **macOS APFS System Container Consolidation & Disk Image Filtering (`native/macos/diskarb_hal.cpp`, `native/CMakeLists.txt`)**:
  - Consolidated all internal macOS APFS system volumes (`/`, `/System/Volumes/*`, `/private/var/vm`, `Apple Fabric` / internal disks) into a single `TRUSTED_SYSTEM` drive (`disk0`), eliminating false red `UNPROTECTED` alerts on internal system mounts.
  - Filtered out mounted virtual `.dmg` installer Disk Images (`Disk Image` / `Virtual Interface`) so they do not clutter the physical evidence topology, and enriched external `/Volumes/*` descriptors with volume labels, filesystem types, and USB brand inference.
- **Native macOS Touch ID / Administrator Elevation Fallback (`native/macos/diskarb_hal.cpp`)**:
  - Added safe `osascript` elevation via `posix_spawn` (no shell interpolation, strict `/Volumes/` prefix & control-character validation, skipped in `CI` / `AEGIS_NONINTERACTIVE`) so users launching from `/Applications` can write-block external USB volumes with Touch ID / Administrator authorization while strictly refusing any write-block toggle on internal macOS system volumes.
- **Intuitive UX Redesign (`desktop/src/App.tsx`, `desktop/src/i18n/translations.ts`, `desktop/src/services/api.ts`)**:
  - Separated real hardware from Lab Simulation (`showSimulation` OFF by default) with a dedicated toolbar toggle and notice banner when simulation mode is enabled.
  - Added a clear Empty State with a 3-step visual guide when no external USB/drive is connected, a dedicated non-alarming **Internal Computer Disk** section (`TRUSTED_SYSTEM`), plain-language ES/EN labels and Inspector summaries, and a compact expandable SSD Garbage Collection forensic note.

## [1.1.0] - 2026-12-25

### Added & Improved (Competitive Hardening & Master-Detail DFIR Console)
- **Master-Detail DFIR Console & Live Forensic Inspector (`desktop/src/App.tsx`, `desktop/src/i18n/translations.ts`, `desktop/src/services/api.ts`)**:
  - Upgraded the storage topology view to a high-density Master-Detail table + right-hand Forensic Device Inspector (with 1-click toggle to Cards view) and expanded the top KPI strip to 4 cards (adding **Escrituras Rechazadas / Writes Refused**).
  - Added live **Verificar Bloqueo Real (Self-Test)** (LBA 0 read preview + OS read-only + non-destructive write-refusal verification sealed in the SHA-256 audit ledger) and **Leer SMART (Solo Lectura)** passive health/temperature inspection directly inside the Inspector, plus a **DriverHealth** telemetry footer bar.
- **Per-Device Persistent Hardware Policy (`S:<serial>|<size_bytes>`) (`crates/aegis-core/src/domain/mod.rs`, `crates/aegis-core/src/service.rs`, `crates/aegis-cli/src/main.rs`)**:
  - Added deterministic physical hardware identity computation (`compute_hardware_identity`) with anti-collision guards for generic USB card readers (`EPHEMERAL:<id>`), optional **"Remember policy"** persistence (`--remember` in CLI / checkbox in 2-step modal) across reconnections, and automatic revocation on `block_device()` or emergency `block_all_external()`.
- **Native HAL v1.1 Across Windows, macOS & Linux (`native/include/aegis_hal.h`, `native/windows/vds_ioctl_hal.cpp`, `native/macos/diskarb_hal.cpp`, `native/linux/blockdev_hal.cpp`)**:
  - Added real macOS `aegis_hal_set_read_only` enforcement via `posix_spawn("/sbin/mount", "-u", "-o", "rdonly,noatime", ...)` with `MNT_RDONLY` verification (replacing the prior `-4` stub).
  - Added physical vs logical sector alignment (`512n`/`512e`/`4Kn`), GPT/MBR partition layout summary, honest `hpa_dco_status` (`UNKNOWN_USB_BRIDGE`, `N/A_NVME`, `UNVERIFIED`), `aegis_hal_get_driver_health`, non-destructive `aegis_hal_verify_write_block`, strictly passive `aegis_hal_read_smart`, and `aegis_hal_get_block_size_bytes` (fixing raw block-device imaging when `metadata().len() == 0`).
  - Hardened `deploy/linux/99-aegis-forensic-wb.rules` with `findmnt -n -o SOURCE /` root-disk guard.
- **KMDF Control IOCTL ABI v1.1 & NVMe Fail-Closed Unification (`native/windows/kmdf_filter/`, `native/common/command_classifier.cpp`, `deploy/windows/build-kmdf-driver.ps1`)**:
  - Unified NVMe `0x06` (`IDENTIFY`) so it is allowed ONLY under NVMe Admin (`sub_opcode == 1`) and fail-closed under NVM I/O (`sub_opcode == 0`).
  - Added KMDF control IOCTLs (`AEGIS_IOCTL_FILTER_GET_STATUS`, `AEGIS_IOCTL_FILTER_SET_POLICY`) with `DO_SYSTEM_BOOT_PARTITION` / `EvtDeviceUsageNotification` boot/paging-disk kernel guard and WDK/EWDK build script (`deploy/windows/build-kmdf-driver.ps1`).
- **Daemon API Security Hardening (`crates/aegis-daemon/src/main.rs`, `desktop/src-tauri/src/lib.rs`)**:
  - Replaced permissive CORS with restricted localhost/Tauri origin allowlist and enforced Bearer / `X-Aegis-Token` authentication (`AEGIS_API_TOKEN` or `0600` `daemon.token`) on all mutating `POST` routes, plus new `POST /api/v1/devices/verify` and `GET /api/v1/devices/{id}/smart` endpoints.
- **Competitive Analysis Whitepaper (`docs/07-whitepaper/analisis-writeblocker-in-vs-aegis-v1.1.0.md`)**:
  - Published full forensic & engineering benchmark comparing `writeblocker.in` (FFWB/DTWB) vs Aegis `v1.1.0`.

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
