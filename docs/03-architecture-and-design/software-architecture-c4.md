# Arquitectura de Software (Modelo C4 — Niveles 1 a 4)

## Nivel 1 — Diagrama de Contexto del Sistema

```mermaid
flowchart TB
    Examiner[Perito Informático Forense]
    Auditor[Auditor / Tribunal]
    Aegis[Aegis Forensic Write Blocker]
    Media[(Medios USB / SATA / NVMe / Virtual Witness)]
    OS[Kernel / Subsistema de Bloques Windows · Linux · macOS]

    Examiner -->|Opera Consola DFIR y CLI| Aegis
    Aegis -->|Aplica Solo Lectura e Inspecciona Comandos| OS
    OS -->|Controla I/O| Media
    Aegis -->|Emite Actas PDF/DOCX y Bitácora SHA-256| Auditor
```

## Nivel 2 — Diagrama de Contenedores

```mermaid
flowchart LR
    UI[Desktop App: Tauri v2 + React + TS + Tailwind]
    CLI[CLI: aegis-wb Rust]
    Daemon[Daemon: aegis-daemon Axum HTTP/SSE 127.0.0.1:17420]
    Core[Core Engine: aegis-core Rust Hexagonal]
    FFI[FFI Bridge: aegis-hal-ffi Rust]
    Native[Native HAL & Classifier: C/C++20 + KMDF Filter]
    Py[Court Reporter & NIST CFTT Harness: Python 3.11 + uv]

    UI --> Core
    CLI --> Core
    Daemon --> Core
    Core --> FFI
    FFI --> Native
    Py -->|Invoca CLI + Genera PDF/DOCX| CLI
```

## Nivel 3 — Diagrama de Componentes (`aegis-core` Arquitectura Hexagonal)

```mermaid
flowchart TB
    subgraph Ports[Hexagonal Ports]
        BDP[BlockDevicePort]
        ALP[AuditLedgerPort]
        PSP[PolicyStorePort]
    end

    subgraph Domain[Domain & Patterns]
        SM[DeviceProtectionStateMachine]
        COR[CommandInspectionChain]
        CMD[CommandInvoker]
        OBS[ForensicEventBus]
        DV[DaubertValidator]
        MH[MultiHasher & RawImager]
    end

    subgraph Adapters[Adapters]
        OSN[OsNativeBlockAdapter]
        VBD[VirtualBlockDeviceAdapter]
        HCL[HashChainAuditLedger]
        JPS[JsonPolicyStore]
    end

    Domain --> Ports
    OSN -.-> BDP
    VBD -.-> BDP
    HCL -.-> ALP
    JPS -.-> PSP
```

## Nivel 4 — Código y Frontera FFI C++20 <-> Rust

```mermaid
sequenceDiagram
    participant Chain as CommandInspectionChain (Rust)
    participant FFI as aegis-hal-ffi (extern C)
    participant CPP as command_classifier.cpp (C++20)
    participant Ledger as HashChainAuditLedger

    Chain->>FFI: classify_command(SCSI, 0x2A, 0)
    FFI->>CPP: aegis_classify_command(1, 0x2A, 0, &out)
    CPP-->>FFI: AEGIS_VERDICT_BLOCK_WRITE + ES/EN explanation
    FFI-->>Chain: CommandClassification
    Chain->>Ledger: record(COMMAND_REFUSED, prev_hash -> sha256)
    Ledger-->>Chain: AuditEntry (entry_hash)
```
