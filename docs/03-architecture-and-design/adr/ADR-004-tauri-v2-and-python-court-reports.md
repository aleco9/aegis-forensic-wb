# ADR-004: Consola de Escritorio Tauri v2 + Generación Judicial PDF/DOCX en Python

- **Estado:** Aceptado
- **Fecha:** 2026-12-23

## Contexto
Los peritos requieren una consola de escritorio ligera (sin el peso de Electron), con acceso directo al motor Rust e ícono en bandeja del sistema, y reportes judiciales maquetados en PDF y DOCX.

## Decisión
Usar **Tauri v2 + React + TypeScript + Tailwind** enlazado directamente a `aegis-core`, y un paquete **Python 3.11+ (`uv`)** con `reportlab` y `python-docx` para reportes judiciales y pruebas E2E NIST CFTT.

## Consecuencias
- **Positivas:** Binario de escritorio compacto, tipado estricto de extremo a extremo y generación de documentos judiciales listos para firma pericial.
- **Negativas:** Requiere librerías WebKitGTK en Linux durante la compilación del frontend nativo.
