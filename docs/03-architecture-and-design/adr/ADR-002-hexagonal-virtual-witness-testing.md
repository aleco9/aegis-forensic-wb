# ADR-002: Arquitectura Hexagonal y Adaptador Virtual Determinista para CI/CD y Daubert

- **Estado:** Aceptado
- **Fecha:** 2026-12-23

## Contexto
Probar un bloqueador de escritura contra discos físicos reales en entornos de desarrollo o runners de CI/CD conlleva riesgo catastrófico de pérdida de datos y falta de reproducibilidad.

## Decisión
Adoptar Arquitectura Hexagonal (`BlockDevicePort`) con un `VirtualBlockDeviceAdapter` respaldado por archivos testigo deterministas que replica fielmente la semántica de lectura/escritura por sectores y el estado `WriteBlocked`.

## Consecuencias
- **Positivas:** Validación empírica Daubert/NIST CFTT 100% segura, reproducible y ejecutable en Windows, Linux y macOS en GitHub Actions.
- **Negativas:** Las operaciones físicas sobre `PhysicalDriveN` o `/dev/sdX` requieren privilegios elevados y pruebas manuales en hardware dedicado de laboratorio.
