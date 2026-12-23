# Catálogo de Patrones de Diseño (6 Patrones Implementados)

Cada patrón implementado en `crates/aegis-core` responde a un requerimiento arquitectónico concreto de seguridad probatoria y testabilidad.

## 1. Hexagonal Architecture (Ports & Adapters)
- **Propósito:** Desacoplar el núcleo DFIR del hardware físico para permitir validación segura y determinista en CI/CD.
- **Código:** `crates/aegis-core/src/ports/mod.rs`, `crates/aegis-core/src/adapters/mod.rs`.

## 2. Strategy Pattern (`WriteBlockerStrategy`)
- **Propósito:** Intercambiar en tiempo de ejecución entre `OsNativeStrategy` (discos físicos) y `VirtualBlockDeviceStrategy` (imágenes testigo virtuales).
- **Código:** `crates/aegis-core/src/patterns/mod.rs` (`StrategyContext`).

```mermaid
classDiagram
    class WriteBlockerStrategy {
        <<interface>>
        +name() str
        +port() BlockDevicePort
    }
    class OsNativeStrategy
    class VirtualBlockDeviceStrategy
    WriteBlockerStrategy <|.. OsNativeStrategy
    WriteBlockerStrategy <|.. VirtualBlockDeviceStrategy
```

## 3. Chain of Responsibility (`CommandInspectionChain`)
- **Propósito:** Encadenar etapas especializadas de inspección (`WriteInspectionHandler` -> `TrimUnmapInspectionHandler` -> `HpaDcoInspectionHandler` -> `AuditTrailInspectionHandler`).
- **Código:** `crates/aegis-core/src/patterns/mod.rs`.

## 4. State Pattern (`DeviceProtectionStateMachine`)
- **Propósito:** Garantizar transiciones seguras entre `TrustedSystem`, `WriteBlocked`, `AuthorizedDestination` y `Quarantined`, prohibiendo bloquear el disco de arranque y exigiendo doble confirmación para L/E.
- **Código:** `crates/aegis-core/src/patterns/mod.rs`.

## 5. Command Pattern (`PolicyCommand` + `CommandInvoker`)
- **Propósito:** Encapsular operaciones de política (`BlockDeviceCommand`, `AuthorizeDestinationCommand`) con historial auditable.
- **Código:** `crates/aegis-core/src/patterns/mod.rs`.

## 6. Observer Pattern (`ForensicEventBus`)
- **Propósito:** Difundir eventos forenses en tiempo real hacia suscriptores (SSE en `aegis-daemon`, telemetría en consola y pruebas).
- **Código:** `crates/aegis-core/src/patterns/mod.rs`.
