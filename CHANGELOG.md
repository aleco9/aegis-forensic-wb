# Changelog

All notable changes to **Aegis Forensic Write Blocker (`aegis-forensic-wb`)** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
