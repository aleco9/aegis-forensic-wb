# Diagramas UML — Máquina de Estados y Secuencias Críticas

## 1. Diagrama de Estados de Protección de Dispositivos (`DeviceProtectionStateMachine`)

```mermaid
stateDiagram-v2
    [*] --> TrustedSystem : is_boot_disk == true
    [*] --> WriteBlocked : Dispositivo Externo (Fail-Closed)
    WriteBlocked --> AuthorizedDestination : Justificación (>=8 chars) + Token AUTHORIZE-RW-<id>
    AuthorizedDestination --> WriteBlocked : Bloquear Escritura / Bloqueo de Emergencia
    WriteBlocked --> Quarantined : Anomalía HPA/DCO o Error Crítico
    Quarantined --> WriteBlocked : Revisión Pericial
    TrustedSystem --> TrustedSystem : Bloqueo Prohibido (Invariante de Seguridad)
```

## 2. Secuencia de Validación Empírica en 3 Etapas (Daubert / NIST CFTT)

```mermaid
sequenceDiagram
    actor Perito
    participant CLI as aegis-wb / UI
    participant DV as DaubertValidator
    participant VBD as VirtualBlockDeviceAdapter
    participant Chain as CommandInspectionChain
    participant Ledger as HashChainAuditLedger

    Perito->>CLI: Ejecutar Validación Daubert
    CLI->>DV: run_three_stage_validation()
    Note over DV,VBD: Etapa 1: Línea Base Pre-Prueba
    DV->>VBD: register_virtual_disk(witness.img, RO=true)
    DV->>DV: MultiHasher::hash_file(witness.img) -> pre_hashes
    Note over DV,Chain: Etapa 2: Asalto Controlado SCSI/ATA/NVMe + LBA 0
    loop 15 Opcodes Mutantes
        DV->>Chain: inspect(WRITE / TRIM / HPA / FORMAT)
        Chain->>Ledger: record(COMMAND_REFUSED)
    end
    DV->>VBD: attempt_write_sectors(LBA 0, 0xDE) -> Err(WriteBlocked)
    Note over DV,Ledger: Etapa 3: Verificación Bit-a-Bit y Cadena SHA-256
    DV->>DV: MultiHasher::hash_file(witness.img) -> post_hashes
    DV->>Ledger: verify_chain_integrity() -> true
    DV-->>CLI: DaubertValidationReport (overall_passed = true)
```
