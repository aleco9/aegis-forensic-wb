# Contributing to Aegis Forensic Write Blocker (`aegis-forensic-wb`)

Thank you for contributing to **Aegis Forensic Write Blocker**. Because this software is designed for Digital Forensics and Incident Response (DFIR) workflows aligned with NIST CFTT, ISO/IEC 27037, and Daubert admissibility standards, all contributions must adhere to strict verification practices.

## Engineering Standards

1. **C/C++20 (`native/`)**: Must compile cleanly with `-Wall -Wextra` (GCC/Clang) and `/W4` (MSVC) under C++20, and pass all CTest targets (`test_command_classifier`, `test_kmdf_filter_logic`).
2. **Rust (`crates/` & `desktop/src-tauri/`)**: Must pass `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace`.
3. **Frontend (`desktop/`)**: Must pass `npm run typecheck`, `npm run lint`, `npm test`, and `npm run build`.
4. **Python (`python-forensics/`)**: Must pass `uv run ruff check .` and `uv run pytest`.
5. **No Physical Disk Writes in Tests**: Every automated test must use `VirtualBlockDeviceAdapter` or temporary files.

## Pull Request Checklist

- [ ] Requirements traceability (`docs/01-requirements/SRS-IEEE-29148.md`) updated if behavior changed.
- [ ] All unit and integration tests pass locally (`make verify`).
- [ ] Dual-license compatibility (`MIT OR Apache-2.0`) preserved.
