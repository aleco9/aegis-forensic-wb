# Aegis Forensic Write Blocker (`aegis-forensic-wb`)

[![CI Multi-OS Matrix](https://github.com/aleco9/aegis-forensic-wb/actions/workflows/ci.yml/badge.svg)](https://github.com/aleco9/aegis-forensic-wb/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-emerald.svg)](LICENSE-MIT)

**Aegis Forensic Write Blocker** es una suite multiplataforma de bloqueo de escritura por software para Informática Forense y Respuesta a Incidentes (DFIR) — inspirada en *Sherlock Forensics Pro* y *ForensicSoft SAFE Block* — con soporte para medios **USB (SCSI), SATA (ATA), NVMe y Medios Testigo Virtuales**, diseñada siguiendo estándares **NIST CFTT**, **ISO/IEC 27037**, **ISO/IEC 27041** y el criterio probatorio **Daubert**.

---

## Arquitectura Políglota y Componentes

| Capa | Tecnología | Responsabilidad |
| :--- | :--- | :--- |
| **Native HAL & Classifier (`native/`)** | **C / C++20 + CMake + CTest** | Clasificador Fail-Closed NIST CFTT (SCSI/ATA/NVMe con explicaciones bilingües ES/EN), HAL nativos (`Windows Win32 IOCTLs + KMDF UpperDisk Filter`, `Linux ioctl(BLKROSET)/sysfs`, `macOS IOKit/DiskArbitration`). |
| **Core Engine (`crates/aegis-core`, `aegis-hal-ffi`)** | **Rust (Hexagonal + 6 Patrones)** | Ports & Adapters, Strategy, Chain of Responsibility, State (`DeviceProtectionStateMachine`), Command, Observer (`ForensicEventBus`), Cadena Hash SHA-256 Append-Only, Multi-Hasher concurrente (`SHA-256 + BLAKE3 + MD5 + SHA-1`), Imager Raw y Validador Daubert en 3 etapas. |
| **Control Plane & CLI (`crates/aegis-daemon`, `aegis-cli`)** | **Rust (Axum + Clap)** | Daemon HTTP/JSON + SSE en loopback (`127.0.0.1:17420`) y binario CLI `aegis-wb`. |
| **Consola DFIR & System Tray (`desktop/`)** | **Tauri v2 + TypeScript + React + Tailwind** | Interfaz oscura de alto contraste, bilingüe ES/EN (Español judicial por defecto), reloj dual UTC+Local, doble confirmación L/E, alerta SSD Garbage Collection & HPA/DCO, asistente Daubert interactivo. |
| **Reportes Judiciales & E2E (`python-forensics/`)** | **Python 3.11+ (`uv`, `reportlab`, `python-docx`)** | Generación de Actas Daubert/NIST CFTT y Bitácoras de Cadena de Custodia en PDF y DOCX + arnés E2E `pytest`. |
| **Despliegue "To Go" (`deploy/`)** | **udev · systemd · LaunchDaemon · PowerShell · WinFE** | Perfiles portátiles para Live Linux y Windows Forensic Environment (WinFE). |

---

## Documentación Completa del Ciclo de Vida (SDLC)

- [00 — Grounding Documental e Investigación Forense (Gemini Notebook `forense`)](docs/00-research/forensic-write-blocking-grounding.md)
- [01 — Especificación de Requerimientos SRS IEEE 29148](docs/01-requirements/SRS-IEEE-29148.md)
- [02 — Análisis de Dominio DDD, Casos de Uso y STRIDE](docs/02-analysis/domain-and-oo-analysis.md)
- [03 — Arquitectura de Software C4 (Niveles 1–4)](docs/03-architecture-and-design/software-architecture-c4.md)
- [03 — Catálogo de 6 Patrones de Diseño](docs/03-architecture-and-design/design-patterns-catalog.md)
- [03 — Diagramas UML de Estados y Secuencia](docs/03-architecture-and-design/uml-sequence-and-state-diagrams.md)
- [03 — Architecture Decision Records (ADR-001..004)](docs/03-architecture-and-design/adr/ADR-001-rust-cpp20-hybrid-core.md)
- [04 — Protocolo de Validación NIST CFTT / Daubert](docs/04-forensic-validation/nist-cftt-daubert-protocol.md)
- [05 — Guía DevOps y Perfiles Portátiles "To Go"](docs/05-devops-and-to-go/deployment-and-live-usb-guide.md)

---

## Compilación y Verificación Rápida

```bash
# 1. C/C++20 Native HAL & KMDF Policy Tests
cmake -S native -B build/native -DCMAKE_BUILD_TYPE=Release
cmake --build build/native --config Release
ctest --test-dir build/native --output-on-failure -C Release

# 2. Rust Workspace (FFI, Core, Daemon, CLI, Tauri backend)
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# 3. Desktop Frontend (TypeScript + React + Tailwind + Vitest)
cd desktop && npm ci && npm run typecheck && npm run lint && npm test && npm run build

# 4. Python Court-Ready PDF/DOCX Reports & NIST CFTT E2E Harness
cd ../python-forensics && uv sync --dev && uv run ruff check . && uv run pytest -v
```

---

## Aviso Pericial sobre SSD / NVMe Garbage Collection

> **Limitación Física Obligatoria (NIST CFTT / ISO 27037):** Ningún bloqueador de escritura por software (ni hardware que suministre alimentación eléctrica) puede detener la Recolección de Basura (*Garbage Collection*) o nivelación de desgaste autónoma ejecutada por el controlador interno de un SSD energizado. Aegis bloquea explícitamente comandos TRIM/UNMAP/Deallocate enviados por el SO y documenta esta limitación en todas las actas periciales.

## Licencia

Doble licencia permisiva bajo **MIT** o **Apache-2.0** a elección del usuario (`LICENSE-MIT`, `LICENSE-APACHE`).
