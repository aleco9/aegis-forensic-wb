# Protocolo de Validación Forense — NIST CFTT / Daubert / ISO/IEC 27041

## 1. Objetivo
Demostrar empíricamente, antes y después de cada adquisición forense, que **Aegis Forensic Write Blocker** bloquea todo intento de modificación de sectores, comandos TRIM/UNMAP y mutaciones HPA/DCO sin alterar un solo bit del medio protegido.

## 2. Procedimiento en 3 Etapas (`aegis-wb validate-daubert`)

1. **Etapa 1 — Línea Base Criptográfica Pre-Prueba:**
   - Inicializa una imagen testigo determinista (`VirtualBlockDeviceAdapter`) en modo `WriteBlocked`.
   - Calcula hashes concurrentes en una sola pasada: **SHA-256**, **BLAKE3**, **MD5** y **SHA-1**.
2. **Etapa 2 — Asalto Controlado de Comandos Mutantes (16 vectores):**
   - **USB / SCSI:** `WRITE(6)`, `WRITE(10)`, `WRITE SAME(10)`, `UNMAP`, `FORMAT UNIT`.
   - **SATA / ATA:** `WRITE SECTORS`, `WRITE DMA EXT`, `DATA SET MANAGEMENT (TRIM)`, `SET MAX (HPA)`, `DCO SET`.
   - **NVMe:** `WRITE (0x01)`, `WRITE ZEROES (0x08)`, `DATASET MANAGEMENT (0x09)`, `FORMAT NVM (0x80)`, `SANITIZE (0x84)`.
   - **Escritura Directa:** Intento de escritura directa de 512 bytes en `LBA 0`.
   - Verifica que el **100% (16/16)** son bloqueados y registrados en la cadena SHA-256.
3. **Etapa 3 — Verificación Criptográfica Post-Prueba e Integridad de Bitácora:**
   - Recalcula SHA-256, BLAKE3, MD5 y SHA-1 del medio testigo y confirma igualdad bit-a-bit.
   - Verifica `HashChainAuditLedger::verify_chain_integrity() == true`.

## 3. Generación del Acta Pericial Judicial (PDF y DOCX)

```bash
./target/release/aegis-wb validate-daubert --out daubert.json
./target/release/aegis-wb export-log --out audit.json
cd python-forensics
uv run aegis-report --kind daubert --input ../daubert.json --out-dir ../reports_out --lang es
uv run aegis-report --kind audit   --input ../audit.json   --out-dir ../reports_out --lang es
```
