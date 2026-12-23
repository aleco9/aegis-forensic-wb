# Grounding Documental e Investigación Forense — Bloqueo de Escritura por Software

> **Fuente Principal de Grounding:** Gemini Notebook **`forense`** (proyecto de investigación documental vinculado al espacio de trabajo).

## 1. Síntesis Bibliográfica y Fuentes Citadas (Gemini Notebook `forense`)

El diseño técnico y procesal de **Aegis Forensic Write Blocker (`aegis-forensic-wb`)** se fundamenta en el análisis de la literatura pericial y estándares recopilados en el cuaderno **`forense`**:

1. **Estación Forense Digital** *(Gemini Notebook `forense`)*: Establece la arquitectura de estaciones de adquisición (FRED/forensic workstations), la separación estricta entre discos de sistema, medios de evidencia en modo solo lectura y destinos autorizados de adquisición, así como el uso de perfiles portátiles ("To Go" / WinFE / Live Linux).
2. **Practical Forensic Imaging_compressed.pdf** *(Bruce Nikkel — Gemini Notebook `forense`)*: Detalla los protocolos de adquisición bitstream sector-a-sector, el manejo forense de sectores defectuosos (*bad sectors* con relleno de ceros y registro de offset), la verificación concurrente mediante múltiples funciones hash (SHA-256, MD5, SHA-1) y la detección de áreas ocultas **HPA (Host Protected Area)** y **DCO (Device Configuration Overlay)** en medios ATA/SATA.
3. **File System Forensic Analysis.pdf** *(Brian Carrier — Gemini Notebook `forense`)*: Fundamenta por qué el sistema operativo huésped altera metadatos críticos (timestamps `atime`, journals NTFS/ext4/APFS, superbloques y espacio no asignado) si monta un volumen en modo lectura/escritura sin bloqueo previo a nivel de bloque o filtro de controlador.
4. **Digital Forensics Explained 2ED.pdf** *(Greg Gogolin — Gemini Notebook `forense`)*: Define los principios de cadena de custodia criptográfica (ISO/IEC 27037), la documentación pericial reproducible y los criterios de admisibilidad probatoria bajo el estándar **Daubert** y las pruebas **NIST CFTT (Computer Forensics Tool Testing)**.
5. **Digital Forensics Workbook_compressed.pdf** *(Gemini Notebook `forense`)*: Aporta la metodología empírica de validación en 3 etapas con medios testigo (*Empirical Witness Media Validation*): línea base pre-prueba, intento controlado de escritura/modificación y verificación criptográfica bit-a-bit post-prueba.
6. **SSD Forensics 2014.pdf** *(Gemini Notebook `forense`)* y **Solid State Forensics.pdf** *(Gemini Notebook `forense`)*: Demuestran el comportamiento interno de las controladoras NAND Flash (FTL — *Flash Translation Layer*), los comandos **TRIM / UNMAP / NVMe Deallocate** y la limitación física fundamental de la **Recolección de Basura autónoma (*Garbage Collection*)** y nivelación de desgaste (*Wear-Leveling*).

## 2. Limitación Física Crítica: SSD / NVMe Autonomous Garbage Collection

Conforme a *SSD Forensics 2014.pdf* y *Solid State Forensics.pdf* (Notebook **`forense`**):

- **Bloqueo de comandos del host:** Aegis intercepta y rechaza comandos explícitos de desasignación enviados por el sistema operativo (`ATA DATA SET MANAGEMENT / TRIM 0x06`, `SCSI UNMAP 0x42`, `NVMe Dataset Management / Deallocate 0x09`).
- **Limitación física insalvable:** **Ningún bloqueador de escritura por software —ni bloqueador de hardware que suministre alimentación eléctrica al dispositivo— puede impedir que el firmware interno de una unidad SSD/NVMe energizada ejecute procesos autónomos de *Garbage Collection* o *Wear-Leveling* sobre páginas previamente marcadas como inválidas.**
- **Mitigación Procesal en Aegis:** La consola DFIR muestra una advertencia legal permanente para medios SSD/NVMe y cada Acta Pericial (PDF/DOCX) incluye una cláusula de divulgación obligatoria alineada con **NIST CFTT** e **ISO/IEC 27037** para garantizar transparencia total ante el tribunal.

## 3. Principios de Diseño Derivados

| Principio | Estándar / Fuente (`forense`) | Implementación en Aegis |
| :--- | :--- | :--- |
| **Fail-Closed por Defecto** | NIST CFTT / *Practical Forensic Imaging* | Opcodes SCSI/ATA/NVMe desconocidos se rechazan automáticamente (`AEGIS_VERDICT_BLOCK_UNKNOWN_FAIL_CLOSED`). |
| **Protección de Disco de Arranque** | *Estación Forense Digital* | `DeviceProtectionStateMachine` impide bloquear el volumen raíz del SO. |
| **Doble Confirmación L/E** | ISO/IEC 27037 / *Digital Forensics Explained* | Pasar a `AuthorizedDestination` exige justificación (>= 8 caracteres) + token `AUTHORIZE-RW-<device_id>`. |
| **Bitácora Inmutable SHA-256** | ISO/IEC 27037 / Daubert | `HashChainAuditLedger` encadena cada evento con `prev_hash` y `entry_hash` verificable. |
| **Validación Empírica Testigo** | *Digital Forensics Workbook* / ISO 27041 | `DaubertValidator` ejecuta 3 etapas sobre imagen testigo virtual sin tocar discos físicos. |
