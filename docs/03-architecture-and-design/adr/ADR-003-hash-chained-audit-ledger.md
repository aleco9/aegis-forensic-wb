# ADR-003: Bitácora Forense Inmutable con Cadena Hash SHA-256 (ISO/IEC 27037)

- **Estado:** Aceptado
- **Fecha:** 2026-12-23

## Contexto
Los registros de texto plano pueden ser editados o truncados sin dejar rastro, debilitando la defensa pericial de la cadena de custodia ante impugnaciones judiciales.

## Decisión
Implementar `HashChainAuditLedger` en formato JSONL append-only donde cada entrada calcula `entry_hash = SHA-256(campos_canónicos || prev_hash)` partiendo de un hash génesis de 64 ceros.

## Consecuencias
- **Positivas:** Cualquier modificación retroactiva de un evento invalida inmediatamente `verify_chain_integrity()`.
- **Negativas:** La bitácora no puede compactarse sin generar un nuevo corte auditado.
