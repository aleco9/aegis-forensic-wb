# ADR-001: Arquitectura Híbrida Rust + C/C++20 para Núcleo Forense y HAL

- **Estado:** Aceptado
- **Fecha:** 2026-12-23

## Contexto
Un bloqueador de escritura multiplataforma requiere acceso directo a APIs C/C++ de bajo nivel del sistema operativo (Win32 IOCTLs y WDK KMDF en Windows, `ioctl(BLKROSET)` en Linux, `DiskArbitration`/`IOKit` en macOS), al mismo tiempo que exige seguridad de memoria, concurrencia confiable y cero vulnerabilidades de corrupción de memoria en el motor lógico y de auditoría.

## Decisión
Implementar el clasificador de comandos NIST CFTT y los adaptadores HAL de bajo nivel en C/C++20 (`native/`), exponiendo una ABI C estable (`aegis_hal.h`) compilada e integrada directamente en Rust vía `cc::Build` (`crates/aegis-hal-ffi`).

## Consecuencias
- **Positivas:** Compilación nativa sin dependencias externas en tiempo de ejecución; pruebas unitarias en CTest y Rust sobre la misma base de código.
- **Negativas:** Requiere cadena de compilación C++20 (`clang++`/`g++`/`MSVC`) durante la compilación.
