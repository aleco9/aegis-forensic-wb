# Análisis de Dominio, Diseño Orientado a Objetos y Modelo de Amenazas STRIDE

## 1. Contextos Delimitados (DDD Bounded Contexts)

1. **Storage Protection Context (`aegis-hal-ffi` + `native/`):** Descubrimiento de dispositivos físicos, clasificación de comandos SCSI/ATA/NVMe y aplicación de atributos RO a nivel de SO/Kernel.
2. **Forensic Policy & State Context (`aegis-core::patterns`):** Máquina de estados de protección de dispositivos, cadena de inspección de comandos y bus de eventos.
3. **Custody & Cryptographic Integrity Context (`aegis-core::audit`, `crypto`, `validation`):** Cadena hash SHA-256 append-only, cálculo concurrente multi-hash, adquisición Raw y validación empírica Daubert.
4. **Judicial Reporting Context (`python-forensics`):** Generación de actas periciales PDF/DOCX admisibles en juicio.

## 2. Casos de Uso Principales (`UC-01` a `UC-10`)

- **UC-01:** Escanear topología de almacenamiento (USB/SATA/NVMe/Virtual) sin mutar el medio.
- **UC-02:** Bloquear automáticamente nuevos dispositivos externos al conectarlos.
- **UC-03:** Bloquear de emergencia todos los medios externos conectados.
- **UC-04:** Autorizar un medio como Destino Lectura/Escritura mediante doble confirmación y motivo obligatorio.
- **UC-05:** Interceptar y clasificar un comando SCSI/ATA/NVMe en tiempo real con explicación bilingüe.
- **UC-06:** Ejecutar Validación Empírica en 3 Etapas (Daubert / NIST CFTT) sobre medio testigo virtual.
- **UC-07:** Calcular Multi-Hash concurrente (SHA-256/BLAKE3/MD5/SHA-1) de un archivo o imagen.
- **UC-08:** Adquirir imagen Raw bitstream en modo solo lectura con registro de sectores defectuosos.
- **UC-09:** Verificar la integridad de la cadena criptográfica SHA-256 de la bitácora de auditoría.
- **UC-10:** Exportar Acta de Validación y Bitácora de Cadena de Custodia en JSON, PDF y DOCX.

## 3. Modelo de Dominio (Mermaid)

```mermaid
classDiagram
    class StorageDevice {
        +String device_id
        +BusType bus_type
        +DeviceProtectionState state
        +bool is_boot_disk
        +bool is_ssd
        +bool hpa_detected
        +bool dco_detected
    }
    class CommandClassification {
        +CommandProtocol protocol
        +u8 opcode
        +CommandVerdict verdict
        +bool is_mutating
        +String explanation_es
        +String explanation_en
    }
    class AuditEntry {
        +u64 sequence
        +DualTimestamp timestamp
        +String prev_hash
        +String entry_hash
    }
    class DaubertValidationReport {
        +String report_id
        +bool bit_for_bit_identical
        +bool audit_chain_valid
        +bool overall_passed
    }
    StorageDevice "1" --> "*" AuditEntry : generates
    CommandClassification "1" --> "1" AuditEntry : recorded_in
    DaubertValidationReport "1" --> "1" StorageDevice : validates_witness
```

## 4. Modelo de Amenazas STRIDE

| Categoría STRIDE | Amenaza Identificada | Mitigación Implementada |
| :--- | :--- | :--- |
| **Spoofing** | Autorización accidental o suplantada de un disco de evidencia como destino L/E. | Token exacto `AUTHORIZE-RW-<device_id>` + justificación obligatoria + registro del perfil del perito. |
| **Tampering** | Alteración posterior de la bitácora de rechazos para ocultar escrituras. | Cadena hash SHA-256 append-only (`prev_hash` -> `entry_hash`) con verificación determinista (`audit-verify`). |
| **Repudiation** | Impugnación en juicio de la integridad de las pruebas adquiridas. | Validación empírica en 3 etapas Daubert/NIST CFTT + marcas de tiempo duales UTC/Local + actas PDF/DOCX. |
| **Information Disclosure** | Exposición remota de la API local del daemon de control. | `aegis-daemon` enlaza estrictamente a `127.0.0.1:17420` (loopback). |
| **Denial of Service** | Bloqueo accidental del disco de sistema del SO causando cuelgue del equipo. | Invariante de seguridad en `DeviceProtectionStateMachine` y HAL impide bloquear `is_boot_disk == true`. |
| **Elevation of Privilege** | Envío de opcodes no documentados (vendor-specific) para evadir el bloqueador. | Clasificador **Fail-Closed**: todo opcode fuera de la lista blanca de solo lectura es rechazado. |
