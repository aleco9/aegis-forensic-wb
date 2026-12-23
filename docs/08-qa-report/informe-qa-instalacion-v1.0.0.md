# Informe Oficial de Certificación QA Multi-OS — Aegis Forensic Write Blocker (v1.0.0)

**Versión Certificada:** `v1.0.0` (Commit `11b631d`)  
**Fecha de Certificación (UTC):** `2026-12-23`  
**Ejecución CI de Verificación (`ci.yml`):** Run ID `51262637126` (`ubuntu-latest`, `windows-latest`, `macos-latest` — APROBADO)  
**Ejecución CI de Release (`release.yml`):** Run ID `51268158078` (7/7 jobs aprobados: `windows-x64`, `windows-arm64`, `macos-intel`, `linux-deb` `amd64`/`arm64`, `source-bundle`, `publish-release`)  
**Ejecución Local Nativa:** Host `aarch64-apple-darwin` (Apple Silicon macOS)

---

## 1. Resumen Ejecutivo y Declaración de Seguridad sobre Discos Físicos

El presente informe documenta los resultados empíricos de la certificación de aseguramiento de calidad (**QA**) multiplataforma de **Aegis Forensic Write Blocker (`aegis-forensic-wb` v1.0.0)** tras la actualización de endurecimiento (`11b631d`). Se validaron instaladores nativos, firmas ad-hoc, encabezados binarios PE/ELF/Mach-O, autodiagnóstico `aegis-wb doctor`, validación empírica en 3 etapas `validate-daubert`, suites unitarias/E2E y la integridad criptográfica **SHA-256** de los 17 artefactos de distribución publicados en GitHub Release `v1.0.0` y consolidados en `dist-installers/`.

> **INVARIANTE DE SEGURIDAD FÍSICA (*Physical Disk Safety Invariant*):** Durante la totalidad de las pruebas unitarias, de integración, de CI y de QA de instalación multi-OS, **NO se ejecutó ninguna escritura sin procesar (*raw write*), formateo, comando TRIM/UNMAP ni mutación de tabla de particiones contra ningún disco físico real**. Toda inspección mediante `aegis-wb doctor` operó estrictamente en modo solo lectura (*read-only*) sobre el bus de almacenamiento del sistema operativo, mientras que toda prueba de mutación controlada de `aegis-wb validate-daubert` se ejecutó exclusivamente contra el medio testigo virtual determinista (`daubert_witness_media.img`, `524,288 bytes`).

---

## 2. Resumen de Suites de Pruebas Automatizadas (Código Base `v1.0.0`)

Todas las capas políglotas del proyecto superaron al 100% sus baterías de pruebas automatizadas en la revisión certificada (`11b631d`):

| Capa / Arnés | Herramienta / Comando | Resultado | Alcance Verificado |
| :--- | :--- | :---: | :--- |
| **Native C / C++20 HAL & KMDF** | `ctest --output-on-failure` | **2 / 2 PASS** | `test_command_classifier` (SCSI/ATA/NVMe Fail-Closed) y `test_kmdf_filter_logic` (parsers binarios `SCSI_PASS_THROUGH`, `ATA_PASS_THROUGH`, `STORAGE_PROTOCOL_COMMAND`, ABI 32-bit WoW64 vs 64-bit, guardia `DATA_OUT`, pruebas de regresión sección 11 para dirección SCSI/ATA, desenvolvimiento SAT `0xA1`/`0x85` y segregación NVMe Admin vs NVM I/O). |
| **Rust Workspace (5 Crates)** | `cargo test --workspace` | **23 / 23 PASS** | `aegis-hal-ffi`, `aegis-core` (hexagonal, 6 patrones, `diagnostics`, `HashChainAuditLedger`, `MultiHasher`, `RawBitstreamImager`, `DaubertValidator`), `aegis-daemon` (HTTP + SSE + `/api/v1/doctor`), `aegis-cli` (`aegis-wb` + `doctor`) y `aegis-desktop` (descubrimiento de sidecars y aislamiento `data_dir/daemon`). |
| **Frontend Consola DFIR** | `vitest` (`npm test`) | **5 / 5 PASS** | Renderizado bilingüe ES/EN, flujos de doble confirmación L/E, pestañas Daubert/Multi-Hash/Bitácora (`App.test.tsx`). |
| **Reportes y E2E NIST CFTT** | `uv run pytest -v` | **5 / 5 PASS** | `test_doc_builder.py` (4/4: AST Markdown, diacríticos españoles, escapado XML, contraste de código inline en encabezados oscuros `test_pdf_table_header_inline_code_contrasts_against_dark_header_bg`, generación PDF/DOCX y CLI `aegis-doc`) y `test_nist_cftt_e2e.py` (1/1: flujo completo CLI `aegis-wb` + generación PDF/DOCX Daubert & Audit). |

---

## 3. Resultados Empíricos de QA de Instalación Multi-OS

### 3.1 Matriz Consolidada de Certificación por Plataforma

| Plataforma y Arquitectura | Entorno / Run | Verificación Binaria / Firma | Instalación / Montaje | `doctor` | `validate-daubert` | Estado |
| :--- | :--- | :--- | :--- | :---: | :---: | :---: |
| **Linux Ubuntu `amd64`** | CI `51268158078` | ELF 64-bit PIE `x86-64` | `dpkg -i` + `dpkg -r` | `WARN` (`5/7 PASS`, `0 FAIL`) | `PASS` (`16/16` blq., `bit_for_bit=true`) | **APROBADO** |
| **Linux Ubuntu `arm64`** | CI `51268158078` | ELF 64-bit PIE `ARM aarch64` | `dpkg -i` + `dpkg -r` | `WARN` (`5/7 PASS`, `0 FAIL`) | `PASS` (`16/16` blq., `bit_for_bit=true`) | **APROBADO** |
| **Windows 10/11 `x64`** | CI `51268158078` (`NT 10.0.26100`) | PE `Machine=0x8664` (compilado e instalado) | NSIS `/S` + `uninstall.exe /S` | `WARN` (`5/7 PASS`, `0 FAIL`) | Cubierto en CI `51262637126` | **APROBADO** |
| **Windows 10/11 `ARM64`** | CI `51268158078` (`NT 10.0.26100`) | PE `Machine=0xAA64` (compilado y payload 7z) | Extracción `7z` de NSIS `.exe` | N/A (host CI x64) | Cubierto en compilación ARM64 | **APROBADO** |
| **macOS Intel `x86_64`** | CI `51268158078` (`macos-15-intel`) | `codesign --verify --deep --strict` + `lipo x86_64` | `.dmg` CRC32 `$BB963808` montado/eyectado | `WARN` (`5/7 PASS`, `0 FAIL`) | `PASS` (`16/16` blq., `bit_for_bit=true`) | **APROBADO** |
| **macOS Apple Silicon `arm64`** | Local (`aarch64-apple-darwin`) | `codesign --verify --deep --strict` + `lipo arm64` | `.dmg` CRC32 `$9DD536BB` montado/eyectado | `WARN` (`6/7 PASS`, `0 FAIL`) | `PASS` (`16/16` blq., `bit_for_bit=true`) | **APROBADO** |

*(Nota sobre `overall_status: WARN` en `aegis-wb doctor`: En todos los entornos QA, la calificación `WARN` con `failed: 0` responde exclusivamente a advertencias esperadas por diseño de seguridad: ausencia de privilegios `root` / `LaunchDaemon` / endurecimiento `WriteProtect` en runners limpios, o ausencia opcional de `uv` en `PATH` en imágenes de CI. Ningún chequeo crítico registró `FAIL`.)*

---

### 3.2 Detalle Empírico — Linux Ubuntu `amd64` y `arm64` (`.deb`)

- **Paquete `amd64` (`Aegis-Forensic-Write-Blocker-1.0.0-linux-amd64.deb`, `7,131,598 bytes`, `Installed-Size: 22661`):**
  - Dependencias verificadas: `libwebkit2gtk-4.1-0, libgtk-3-0, libappindicator3-1`.
  - Instalación mediante `sudo dpkg -i`: desempaquetado y configuración completa del paquete `aegis-forensic-write-blocker` versión `1.0.0`, incluyendo scripts `postinst` y `prerm`.
  - Archivos verificados en el sistema de destino: `/usr/bin/aegis-desktop` (`16,138,448 bytes`), `/usr/bin/aegis-daemon` (`4,407,152 bytes`, ELF 64-bit `x86-64`), `/usr/bin/aegis-wb` (`2,349,432 bytes`, ELF 64-bit `x86-64`), `/etc/udev/rules.d/99-aegis-forensic-wb.rules` (`683 bytes`), `/lib/systemd/system/aegis-wb-daemon.service` (`576 bytes`) y recursos bajo `/usr/lib/Aegis Forensic Write Blocker/deploy/`.
  - `aegis-wb doctor` (`report_id: 032b2c45-d3b5-4ad0-9b6c-3f167dcaae4e`, `2026-12-23T06:44:29Z`): `5 PASS`, `2 WARN` (`os_write_block_layer` con `udev_rule=true`, `systemd_unit=true`, `udevadm=true`, `is_root=false`; y `forensic_reporting_bridge` sin `uv`), `0 FAIL`.
  - `aegis-wb validate-daubert` (`report_id: DAUBERT-29353162-9cc6-4d9a-b3f0-936318aa69c5`): **APROBADO**, `bit_for_bit_identical: true`, `audit_chain_valid: true`, `16/16` comandos bloqueados y `15` registros en cadena SHA-256. Desinstalación limpia verificada vía `sudo dpkg -r aegis-forensic-write-blocker`.

- **Paquete `arm64` (`Aegis-Forensic-Write-Blocker-1.0.0-linux-arm64.deb`, `7,234,092 bytes`, `Installed-Size: 21870`):**
  - Instalación `sudo dpkg -i` verificada en runner `ubuntu-24.04-arm`.
  - Archivos ELF verificados: `/usr/bin/aegis-desktop` (`15,534,584 bytes`), `/usr/bin/aegis-daemon` (`4,333,368 bytes`, ELF 64-bit `ARM aarch64`) y `/usr/bin/aegis-wb` (`2,213,696 bytes`, ELF 64-bit `ARM aarch64`), junto con `/etc/udev/rules.d/99-aegis-forensic-wb.rules` y `/lib/systemd/system/aegis-wb-daemon.service`.
  - `aegis-wb doctor` (`report_id: 010c1a19-df95-4420-9e51-d835ab2d07b8`, `2026-12-23T06:44:23Z`): `5 PASS`, `2 WARN`, `0 FAIL`.
  - `aegis-wb validate-daubert` (`report_id: DAUBERT-0d2d697e-5293-4d92-8f99-511eccb6ca46`): **APROBADO**, `bit_for_bit_identical: true`, `audit_chain_valid: true`, `16/16` comandos bloqueados. Desinstalación limpia verificada vía `sudo dpkg -r aegis-forensic-write-blocker`.

---

### 3.3 Detalle Empírico — Windows 10/11 `x64` y `ARM64`

- **Windows `x64` (`Microsoft Windows NT 10.0.26100.0`, `runnervm8z2it`):**
  - Verificación de encabezado PE en binarios compilados (`target\x86_64-pc-windows-msvc\release\`): `aegis-desktop.exe`, `aegis-wb.exe` y `aegis-daemon.exe` reportaron `Machine=0x8664`.
  - Instalación silenciosa real: `Aegis-Forensic-Write-Blocker-1.0.0-windows-x64-setup.exe /S` desplegó en `C:\Users\runneradmin\AppData\Local\Aegis Forensic Write Blocker\` los ejecutables `aegis-desktop.exe`, `aegis-wb.exe`, `aegis-daemon.exe`, `uninstall.exe` y los scripts `deploy\windows\{aegis_diskflt.inf, install-driver-testsign.ps1}`, `deploy\linux\` y `deploy\macos\`.
  - Re-verificación de encabezado PE sobre los ejecutables instalados: `Machine=0x8664` en los 3 binarios.
  - Ejecución de `aegis-wb.exe doctor` sobre la copia instalada (`report_id: 78ddccdc-f3e6-41ef-850f-e478f67a8444`, `2026-12-23T06:47:54Z`): `5 PASS` (`native_hal_ffi` 5/5 comprobaciones, `storage_enumeration` con `2` discos físicos + `3` medios testigo virtuales + `boot_disk_identified: true`, `data_dir_and_policy`, `audit_ledger_integrity`, `daemon_and_sidecars`), `2 WARN` (`WriteProtect=false`/`aegis_diskflt=false` esperado sin instalación de driver; `uv` no presente), `0 FAIL`.
  - Desinstalación silenciosa ejecutada con éxito mediante `uninstall.exe /S`.

- **Windows `ARM64` (`Microsoft Windows NT 10.0.26100.0`, compilación cruzada MSVC ARM64):**
  - Verificación PE en binarios compilados (`target\aarch64-pc-windows-msvc\release\`): `aegis-desktop.exe`, `aegis-wb.exe` y `aegis-daemon.exe` reportaron `Machine=0xAA64`.
  - Debido a que el *wrapper* externo del instalador NSIS generado por Tauri utiliza stub `x86` (`0x014C`), se extrajo el contenido del instalador `Aegis-Forensic-Write-Blocker-1.0.0-windows-arm64-setup.exe` con `7z` hacia `aegis-arm64-nsis-extract` y se verificó el encabezado PE de los tres ejecutables extraídos: `aegis-daemon.exe`, `aegis-desktop.exe` y `aegis-wb.exe` confirmaron `Machine=0xAA64` nativo ARM64.

---

### 3.4 Detalle Empírico — macOS Intel `x86_64` y Apple Silicon `arm64`

- **macOS Intel `x86_64` (`macos-15-intel`, Run `51268158078`):**
  - Firma ad-hoc verificada con `codesign --verify --deep --strict`: `valid on disk`, `satisfies its Designated Requirement` para `.app` y sidecars `aegis-daemon` y `aegis-wb`. Verificación `lipo`: arquitectura `x86_64`.
  - Imagen `Aegis-Forensic-Write-Blocker-1.0.0-macos-x64.dmg` creada vía `hdiutil` (CRC32 `$BB963808` verificado) y montada en `/private/tmp/aegis-qa-mnt-intel`.
  - `aegis-wb doctor` (`report_id: 7fcefce4-6aa7-4962-9916-1fbe2ba3025f`, `2026-12-23T06:54:42Z`): `5 PASS`, `2 WARN`, `0 FAIL` (`6` discos físicos + `3` testigos virtuales, `boot_disk_identified: true`).
  - `aegis-wb validate-daubert` (`report_id: DAUBERT-036a550b-61b2-4d89-9631-f94e9b0f35f7`): **APROBADO**, `bit_for_bit_identical: true`, `16/16` comandos mutantes bloqueados, `15` entradas SHA-256; hash testigo Pre/Post `2b76d55d5c4bb78c546f53ca874b3d38deccbdff3c1172579d6bb6959148bf7f`. Volumen desmontado (`"disk2" ejected`).

- **macOS Apple Silicon `arm64` (Local en `aarch64-apple-darwin`):**
  - Firma ad-hoc (`codesign --force --deep --sign -`) y verificación estricta (`codesign --verify --deep --strict`) aprobada; `lipo` confirmó `arm64` en `aegis-desktop`, `aegis-wb` y `aegis-daemon`.
  - Imagen `Aegis-Forensic-Write-Blocker-1.0.0-macos-arm64.dmg` creada con `hdiutil` (CRC32 `$9DD536BB` verificado), montada en `/private/tmp/aegis-qa-mnt-arm64` y re-verificada con `codesign --verify --deep --strict`.
  - `aegis-wb doctor` (`report_id: a7ce397d-7306-4a26-9507-39b37e47f2d9`, `2026-12-23T06:41:25Z`): `6 PASS` (incluyendo `forensic_reporting_bridge: PASS` con `uv` detectado y `11` dispositivos físicos + `3` testigos virtuales con `boot_disk_identified: true`), `1 WARN` (`os_write_block_layer` no-root/desarrollo), `0 FAIL`.
  - `aegis-wb validate-daubert` (`report_id: DAUBERT-b8efd18d-f7b0-45e0-8dad-e022db725ab4`): **APROBADO**, `bit_for_bit_identical: true`, `16/16` comandos mutantes bloqueados, `15` entradas SHA-256; hash testigo Pre/Post `2b76d55d5c4bb78c546f53ca874b3d38deccbdff3c1172579d6bb6959148bf7f`. Volumen desmontado (`"disk4" ejected`).

---

## 4. Inventario Criptográfico de Artefactos (`SHA256SUMS.txt` en `dist-installers/`)

Los 17 artefactos compilados y empaquetados para GitHub Release `v1.0.0` (commit `11b631d`) fueron verificados localmente mediante `shasum -a 256`:

| Artefacto | Tamaño / Plataforma | Hash SHA-256 Verificado |
| :--- | :--- | :--- |
| `Aegis-Forensic-Write-Blocker-1.0.0-linux-amd64.deb` | `7,131,598 B` · Linux `amd64` | `c81b3f71615fb332a7ff2a5fed814420d2e4c424bda01c590735cb7a34ef3aa5` |
| `Aegis-Forensic-Write-Blocker-1.0.0-linux-arm64.deb` | `7,234,092 B` · Linux `arm64` | `c47c2f0ff4988d7ba09c1815299724e15b6deb627e6e382d08c9b86efa28453a` |
| `Aegis-Forensic-Write-Blocker-1.0.0-macos-arm64.app.tar.gz` | `6,110,410 B` · macOS Apple Silicon | `cc34a7814cedc46d00c16ae0e9658ff48b2f4e641f48fc31f025256d59ee9c0d` |
| `Aegis-Forensic-Write-Blocker-1.0.0-macos-arm64.dmg` | `6,892,289 B` · macOS Apple Silicon | `390f2623e78d9d575a919f5c2523fb890c755405d5aff230d4b6d4dec17adeb6` |
| `Aegis-Forensic-Write-Blocker-1.0.0-macos-x64.app.tar.gz` | `6,588,485 B` · macOS Intel `x86_64` | `0a73b673a9bceca5f449b4c27674a2569afaca0d2daffd465178b8a614230ebd` |
| `Aegis-Forensic-Write-Blocker-1.0.0-macos-x64.dmg` | `7,449,070 B` · macOS Intel `x86_64` | `ebcb3bdda608f2c40b5c29bf347999e923f54b6039ff83eaf310d7a541940ba2` |
| `Aegis-Forensic-Write-Blocker-1.0.0-windows-arm64-setup.exe` | `3,180,673 B` · Windows 10/11 ARM64 | `5f043dd2b998be819058176bddf916743f7d02d874ea0f4f59703ae66fc87c0c` |
| `Aegis-Forensic-Write-Blocker-1.0.0-windows-x64-setup.exe` | `3,609,930 B` · Windows 10/11 x64 | `4c593a7a0138e42b962782041232b26b8677fe4e042628eee30b481721873bb8` |
| `Aegis-Forensic-Write-Blocker-1.0.0-windows-x64.msi` | `6,017,024 B` · Windows 10/11 x64 | `e17a23fe05c40e11554b1166f5f75d8a4349008d6159bccd0e84a2d67464951e` |
| `aegis-forensic-wb-1.0.0-source.tar.gz` | `242,300 B` · Código fuente | `5242722dc3772d248a5d952e5456e7144c1b7fc5eb450a4b160488b63f404372` |
| `aegis-wb-linux-aarch64` | `2,213,696 B` · CLI Linux ARM64 | `d5d2bf99b91f07c81f9e9bcecbe92461b27174daaeaeb571492cde312d43469b` |
| `aegis-wb-linux-x86_64` | `2,349,432 B` · CLI Linux x86_64 | `8776337d9a3bc693b7ed18cb1e692f377f1d9adcdd9366ab731fd5600f575513` |
| `aegis-wb-macos-aarch64` | `1,990,064 B` · CLI macOS ARM64 | `bd5cb3a424dfd8976f00f68b4bc429b1e5322d489544314023b538f98f46c27a` |
| `aegis-wb-macos-x86_64` | `2,124,376 B` · CLI macOS x86_64 | `b0c6fdeae813942eee7e71fb04bb908eb8c0acee1b0ae5d1e79e5637473f2163` |
| `aegis-wb-windows-aarch64.exe` | `1,442,816 B` · CLI Windows ARM64 | `cbe1fb7dbd105a2895aadd3f4be179c15be77816c1f482b1cab74f39dbd2dd51` |
| `aegis-wb-windows-x86_64.exe` | `1,736,704 B` · CLI Windows x64 | `ac0c39d195f0e9d5500f0755a441cbe7103777afcb801077d8aa8d1705755048` |
| `install-from-source.sh` | `3,337 B` · Script fuente | `5d7bdfad835f6069a814c5a9729f8c013847dbac996de1629857f3f92b382b32` |

*(Verificación reproducible mediante `shasum -a 256 -c SHA256SUMS.txt` dentro de `dist-installers/`.)*

---

## 5. Conclusión de Certificación QA

Con base en la evidencia empírica recopilada en las ejecuciones CI `51262637126` y `51268158078`, la compilación y verificación local en `aarch64-apple-darwin`, la aprobación del 100% de las pruebas `ctest` (`2/2`), `cargo test --workspace` (`23/23`), `vitest` (`5/5`) y `pytest` (`5/5`), y la ausencia absoluta de escrituras sobre discos físicos reales, **se certifica la aptitud técnica y de distribución multiplataforma de `aegis-forensic-wb` v1.0.0**.
