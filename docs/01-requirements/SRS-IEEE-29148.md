# Especificación de Requerimientos de Software (SRS — IEEE/ISO/IEC 29148)

**Sistema:** Aegis Forensic Write Blocker (`aegis-forensic-wb`)  
**Versión:** 0.1.0  
**Estándares de Referencia:** IEEE 29148, NIST CFTT (Software Write Blockers), ISO/IEC 27037, ISO/IEC 27041, Criterio Daubert.

## 1. Personas (Usuarios Objetivo)

1. **Perito Informático Forense (DFIR Examiner):** Adquiere evidencias digitales en campo o laboratorio, valida el bloqueador antes de cada diligencia y emite actas judiciales PDF/DOCX.
2. **Respondedor de Incidentes (IR Triage Analyst):** Opera en modo portátil ("To Go" / Live Linux / WinFE) requiriendo bloqueo automático inmediato de medios externos.
3. **Auditor de Calidad / Perito Contraparte (QA & Court Auditor):** Verifica la cadena hash SHA-256 de la bitácora y reproduce la validación empírica NIST CFTT.

## 2. Requerimientos Funcionales (`RF-001` a `RF-030`)

| ID | Descripción | Módulo Implementador |
| :--- | :--- | :--- |
| **RF-001** | Descubrir dispositivos de almacenamiento USB, SATA, NVMe y Virtuales sin emitir comandos mutantes. | `native/*_hal.cpp`, `aegis-core` |
| **RF-002** | Aplicar bloqueo de escritura por software en Windows vía `IOCTL_DISK_SET_DISK_ATTRIBUTES` (`DISK_ATTRIBUTE_READ_ONLY`). | `native/windows/vds_ioctl_hal.cpp` |
| **RF-003** | Proveer controlador KMDF UpperDisk Filter (`aegis_diskflt.c/.h/.inf`) que intercepte `IRP_MJ_WRITE`, TRIM/UNMAP y pass-through SCSI/ATA/NVMe. | `native/windows/kmdf_filter/` |
| **RF-004** | Aplicar bloqueo de escritura en Linux mediante `ioctl(BLKROSET)` / `BLKROGET` y reglas `udev` (`99-aegis-forensic-wb.rules`). | `native/linux/blockdev_hal.cpp`, `deploy/linux/` |
| **RF-005** | Descubrir y reportar estado de solo lectura en macOS vía `IOKit`, `DiskArbitration` y `statfs` + `LaunchDaemon`. | `native/macos/diskarb_hal.cpp`, `deploy/macos/` |
| **RF-006** | Clasificar comandos SCSI (USB): permitir INQUIRY/READ CAPACITY/READ y bloquear WRITE(6/10/12/16), WRITE SAME, UNMAP, FORMAT UNIT, SANITIZE. | `native/common/command_classifier.cpp` |
| **RF-007** | Clasificar comandos ATA (SATA): permitir IDENTIFY/SMART/READ NATIVE MAX y bloquear WRITE, DATA SET MANAGEMENT (TRIM), SET MAX HPA, DCO SET. | `native/common/command_classifier.cpp` |
| **RF-008** | Clasificar comandos NVMe: permitir READ/IDENTIFY/SMART Log Page y bloquear WRITE (0x01), WRITE ZEROES (0x08), Dataset Management (0x09), FORMAT NVM (0x80), SANITIZE (0x84). | `native/common/command_classifier.cpp` |
| **RF-009** | Aplicar política **Fail-Closed** rechazando cualquier opcode desconocido o no listado en la lista blanca de solo lectura. | `native/common/command_classifier.cpp` |
| **RF-010** | Generar explicaciones forenses bilingües (Español/Inglés) en lenguaje claro (*Plain-English*) para cada comando clasificado. | `native/common/command_classifier.cpp` |
| **RF-011** | Impedir en todo momento el bloqueo de escritura del disco de arranque del sistema operativo (`TrustedSystem`). | `DeviceProtectionStateMachine` |
| **RF-012** | Exigir doble confirmación (justificación >= 8 caracteres + token `AUTHORIZE-RW-<device_id>`) para autorizar un destino L/E. | `DeviceProtectionStateMachine`, `desktop/src/App.tsx` |
| **RF-013** | Proveer interruptor global "Auto-Bloquear Nuevos Dispositivos" persistido en `trusted_devices.json`. | `JsonPolicyStore`, `AegisForensicEngine` |
| **RF-014** | Proveer botón de emergencia "Bloquear Todo Medio Externo" desde Consola DFIR y System Tray. | `desktop/src-tauri`, `desktop/src/App.tsx` |
| **RF-015** | Registrar cada bloqueo, rechazo y cambio de política en una bitácora append-only encadenada con SHA-256 (`prev_hash` -> `entry_hash`). | `HashChainAuditLedger` |
| **RF-016** | Verificar criptográficamente la integridad de toda la cadena de auditoría detectando cualquier alteración o eliminación. | `HashChainAuditLedger::verify_chain_integrity` |
| **RF-017** | Registrar marcas de tiempo duales (UTC ISO-8601 + Hora Local) en todos los eventos y reportes. | `DualTimestamp` |
| **RF-018** | Calcular hashes concurrentes en una sola pasada (SHA-256 + BLAKE3 + MD5 + SHA-1). | `MultiHasher` |
| **RF-019** | Adquirir imágenes bitstream Raw en modo solo lectura con registro de sectores defectuosos (*bad sectors*) y verificación hash automática. | `RawBitstreamImager` |
| **RF-020** | Ejecutar validación empírica automatizada en 3 etapas (Daubert / NIST CFTT) usando `VirtualBlockDeviceAdapter`. | `DaubertValidator` |
| **RF-021** | Exponer CLI completa `aegis-wb` (`status`, `scan`, `block`, `authorize-dest`, `inspect-cmd`, `validate-daubert`, `hash`, `acquire-raw`, `audit-verify`, `export-log`). | `crates/aegis-cli` |
| **RF-022** | Exponer daemon local HTTP/JSON + SSE exclusivamente en loopback (`127.0.0.1:17420`). | `crates/aegis-daemon` |
| **RF-023** | Proveer aplicación de escritorio Tauri v2 + React + Tailwind de alto contraste con soporte bilingüe (Español judicial por defecto). | `desktop/` |
| **RF-024** | Filtrar la topología de almacenamiento por bus (`Todos`, `USB`, `SATA`, `NVMe`, `Virtual`). | `desktop/src/App.tsx` |
| **RF-025** | Mostrar alertas visuales de HPA/DCO y advertencia legal obligatoria sobre SSD Garbage Collection. | `desktop/src/App.tsx` |
| **RF-026** | Permitir configurar metadatos del Perito, Matrícula, Laboratorio, Expediente e Indicio. | `ExaminerProfile`, `desktop/src/App.tsx` |
| **RF-027** | Generar Acta de Validación Empírica (Daubert / NIST CFTT / ISO 27041) en formatos PDF y DOCX (ES/EN). | `python-forensics/` |
| **RF-028** | Generar Bitácora Pericial de Rechazos y Cadena de Custodia (ISO 27037) en formatos PDF y DOCX (ES/EN). | `python-forensics/` |
| **RF-029** | Ejecutar arnés de pruebas E2E NIST CFTT en Python invocando el binario real `aegis-wb`. | `python-forensics/tests/test_nist_cftt_e2e.py` |
| **RF-030** | Proveer scripts de despliegue portátil "To Go" para Live Linux (udev/systemd) y Windows WinFE. | `deploy/` |

## 3. Requerimientos No Funcionales (`RNF-001` a `RNF-015`)

- **RNF-001 (Seguridad de Memoria):** Núcleo de negocio y servidor HTTP escritos en Rust seguro; frontera FFI encapsulada en `aegis-hal-ffi`.
- **RNF-002 (Seguridad de Pruebas):** Ninguna prueba automatizada emitirá escrituras contra discos físicos reales; uso obligatorio de `VirtualBlockDeviceAdapter`.
- **RNF-003 (Aislamiento de Red):** `aegis-daemon` enlaza únicamente a `127.0.0.1:17420` (sin exposición externa).
- **RNF-004 (Portabilidad Multiplataforma):** Compilación y pruebas automatizadas en `ubuntu-latest`, `macos-latest` y `windows-latest`.
- **RNF-005 (Rendimiento Hash):** Cálculo multi-hash en una sola lectura secuencial con paralelismo por hilo (`std::thread::scope`).
- **RNF-006 (Trazabilidad Forense):** Cada registro de auditoría incluye secuencia monotónica, UUID, UTC+Local y hash encadenado SHA-256.
- **RNF-007 (Determinismo):** `VirtualBlockDeviceAdapter` genera sectores testigo deterministas para reproducibilidad Daubert.
- **RNF-008 (Usabilidad DFIR):** Interfaz oscura de alto contraste con distintivos de color inequívocos (Verde RO / Rojo pulsante RW / Azul Sistema).
- **RNF-009 (Internacionalización):** Español judicial por defecto con cambio instantáneo a Inglés técnico.
- **RNF-010 (Mantenibilidad):** Arquitectura Hexagonal + 6 Patrones de Diseño documentados y probados unitariamente.
- **RNF-011 (Calidad Estática):** Cero advertencias en `clippy -D warnings`, `tsc --noEmit`, `eslint --max-warnings=0`, `ruff check`, `-Wall -Wextra`.
- **RNF-012 (Licenciamiento):** Doble licencia permisiva `MIT OR Apache-2.0`.
- **RNF-013 (Privacidad):** Exclusión estricta de configuraciones locales (`.agents/`) en `.gitignore`.
- **RNF-014 (Auditabilidad de Dependencias):** Generación automatizada de SBOM en CI.
- **RNF-015 (Resiliencia I/O):** El adquisidor Raw tolera sectores defectuosos rellenando con ceros y registrando cada offset fallido.

## 4. Matriz de Trazabilidad (RTM Resumen)

| Grupo RF | Componente | Verificación Automatizada |
| :--- | :--- | :--- |
| `RF-001..RF-010` | `native/`, `aegis-hal-ffi` | `ctest` (`test_command_classifier`, `test_kmdf_filter_logic`), `cargo test -p aegis-hal-ffi` |
| `RF-011..RF-020` | `crates/aegis-core` | `cargo test -p aegis-core` |
| `RF-021..RF-022` | `crates/aegis-cli`, `crates/aegis-daemon` | `pytest` E2E (`test_nist_cftt_e2e.py`) |
| `RF-023..RF-026` | `desktop/` | `npm test` (Vitest), `cargo test -p aegis-desktop` |
| `RF-027..RF-030` | `python-forensics/`, `deploy/` | `uv run pytest`, GitHub Actions CI matrix |
