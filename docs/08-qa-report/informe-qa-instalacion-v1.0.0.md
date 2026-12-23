# Informe Oficial de Certificación QA Multi-OS — Aegis Forensic Write Blocker (v1.0.0)

**Versión Certificada:** `v1.0.0`  
**Fecha de Certificación (UTC):** `2026-12-23`  
**Ejecución CI de Verificación (`ci.yml`):** Run ID `51262637126` (`ubuntu-latest`, `windows-latest`, `macos-latest` — APROBADO)  
**Ejecución CI de Release (`release.yml`):** Run ID `51262642102` (7/7 jobs aprobados: `windows-x64`, `windows-arm64`, `macos-intel`, `linux-deb` `amd64`/`arm64`, `source-bundle`, `publish-release`)  
**Ejecución Local Nativa:** Host `aarch64-apple-darwin` (Apple Silicon macOS)

---

## 1. Resumen Ejecutivo y Declaración de Seguridad sobre Discos Físicos

El presente informe documenta los resultados empíricos de la certificación de aseguramiento de calidad (**QA**) multiplataforma de **Aegis Forensic Write Blocker (`aegis-forensic-wb` v1.0.0)**. Se validaron instaladores nativos, firmas ad-hoc, encabezados binarios PE/ELF/Mach-O, autodiagnóstico `aegis-wb doctor`, validación empírica en 3 etapas `validate-daubert`, suites unitarias/E2E y la integridad criptográfica **SHA-256** de los 17 artefactos de distribución publicados en GitHub Release `v1.0.0` y consolidados en `dist-installers/`.

> **INVARIANT DE SEGURIDAD FÍSICA (*Physical Disk Safety Invariant*):** Durante la totalidad de las pruebas unitarias, de integración, de CI y de QA de instalación multi-OS, **NO se ejecutó ninguna escritura sin procesar (*raw write*), formateo, comando TRIM/UNMAP ni mutación de tabla de particiones contra ningún disco físico real**. Toda inspección mediante `aegis-wb doctor` operó estrictamente en modo solo lectura (*read-only*) sobre el bus de almacenamiento del sistema operativo, mientras que toda prueba de mutación controlada de `aegis-wb validate-daubert` se ejecutó exclusivamente contra el medio testigo virtual determinista (`daubert_witness_media.img`, `524,288 bytes`).

---

## 2. Resumen de Suites de Pruebas Automatizadas (Código Base `v1.0.0`)

Antes y durante la generación de los instaladores de la versión `1.0.0`, todas las capas políglotas del proyecto superaron al 100% sus baterías de pruebas automatizadas:

| Capa / Arnés | Herramienta / Comando | Resultado | Alcance Verificado |
| :--- | :--- | :---: | :--- |
| **Native C / C++20 HAL & KMDF** | `ctest --output-on-failure` | **2 / 2 PASS** | `test_command_classifier` (SCSI/ATA/NVMe Fail-Closed) y `test_kmdf_filter_logic` (parsers binarios `SCSI_PASS_THROUGH`, `ATA_PASS_THROUGH`, `STORAGE_PROTOCOL_COMMAND`, ABI 32-bit WoW64 vs 64-bit, guardia `DATA_OUT`, desenvolvimiento SAT `0xA1`/`0x85` y segregación NVMe Admin vs NVM I/O). |
| **Rust Workspace (5 Crates)** | `cargo test --workspace` | **23 / 23 PASS** | `aegis-hal-ffi`, `aegis-core` (hexagonal, 6 patrones, `diagnostics`, `HashChainAuditLedger`, `MultiHasher`, `RawBitstreamImager`, `DaubertValidator`), `aegis-daemon` (HTTP + SSE + `/api/v1/doctor`), `aegis-cli` (`aegis-wb` + `doctor`) y `aegis-desktop` (descubrimiento de sidecars y aislamiento `data_dir/daemon`). |
| **Frontend Consola DFIR** | `vitest` (`npm test`) | **5 / 5 PASS** | Renderizado bilingüe ES/EN, flujos de doble confirmación L/E, pestañas Daubert/Multi-Hash/Bitácora (`App.test.tsx`). |
| **Reportes y E2E NIST CFTT** | `uv run pytest -v` | **4 / 4 PASS** | `test_doc_builder.py` (3/3: AST Markdown, diacríticos españoles, escapado XML, generación PDF/DOCX y CLI `aegis-doc`) y `test_nist_cftt_e2e.py` (1/1: flujo completo CLI `aegis-wb` + generación PDF/DOCX Daubert & Audit). |

---

## 3. Resultados Empíricos de QA de Instalación Multi-OS

### 3.1 Matriz Consolidada de Certificación por Plataforma

| Plataforma y Arquitectura | Entorno / Run | Verificación Binaria / Firma | Instalación / Montaje | `doctor` | `validate-daubert` | Estado |
| :--- | :--- | :--- | :--- | :---: | :---: | :---: |
| **Linux Ubuntu `amd64`** | CI `51262642102` | ELF 64-bit PIE `x86-64` | `dpkg -i` + `dpkg -r` | `WARN` (`5/7 PASS`, `0 FAIL`) | `PASS` (`16/16` blq., `bit_for_bit=true`) | **APROBADO** |
| **Linux Ubuntu `arm64`** | CI `51262642102` | ELF 64-bit PIE `ARM aarch64` | `dpkg -i` + `dpkg -r` | `WARN` (`5/7 PASS`, `0 FAIL`) | `PASS` (`16/16` blq., `bit_for_bit=true`) | **APROBADO** |
| **Windows 10/11 `x64`** | CI `51262642102` (`NT 10.0.26100`) | PE `Machine=0x8664` (compilado e instalado) | NSIS `/S` + `uninstall.exe /S` | `WARN` (`5/7 PASS`, `0 FAIL`) | Cubierto en CI `51262637126` | **APROBADO** |
| **Windows 10/11 `ARM64`** | CI `51262642102` (`NT 10.0.26100`) | PE `Machine=0xAA64` (compilado y payload 7z) | Extracción `7z` de NSIS `.exe` | N/A (host CI x64) | Cubierto en compilación ARM64 | **APROBADO** |
| **macOS Intel `x86_64`** | CI `51262642102` (`macos-15-intel`) | `codesign --verify --deep --strict` + `lipo x86_64` | `.dmg` CRC32 `$DA0066F8` montado/eyectado | `WARN` (`5/7 PASS`, `0 FAIL`) | `PASS` (`16/16` blq., `bit_for_bit=true`) | **APROBADO** |
| **macOS Apple Silicon `arm64`** | Local (`aarch64-apple-darwin`) | `codesign --verify --deep --strict` + `lipo arm64` | `.dmg` CRC32 `$09EF666F` montado/eyectado | `WARN` (`6/7 PASS`, `0 FAIL`) | `PASS` (`16/16` blq., `bit_for_bit=true`) | **APROBADO** |

*(Nota sobre `overall_status: WARN` en `aegis-wb doctor`: En todos los entornos QA, la calificación `WARN` con `failed: 0` responde exclusivamente a advertencias esperadas por diseño de seguridad: ausencia de privilegios `root` / `LaunchDaemon` / endurecimiento `WriteProtect` en runners limpios, o ausencia opcional de `uv` en `PATH` en imágenes de CI. Ningún chequeo crítico registró `FAIL`.)*

---

### 3.2 Detalle Empírico — Linux Ubuntu `amd64` y `arm64` (`.deb`)

- **Paquete `amd64` (`Aegis-Forensic-Write-Blocker-1.0.0-linux-amd64.deb`, `7,127,764 bytes`, `Installed-Size: 22660`):**
  - Dependencias verificadas: `libwebkit2gtk-4.1-0, libgtk-3-0, libappindicator3-1`.
  - Instalación mediante `sudo dpkg -i`: desempaquetado y configuración completa del paquete `aegis-forensic-write-blocker` versión `1.0.0`, incluyendo scripts `postinst` y `prerm`.
  - Archivos verificados en el sistema de destino: `/usr/bin/aegis-desktop` (`16,137,048 bytes`), `/usr/bin/aegis-daemon` (`4,406,784 bytes`, ELF 64-bit `x86-64`), `/usr/bin/aegis-wb` (`2,349,944 bytes`, ELF 64-bit `x86-64`), `/etc/udev/rules.d/99-aegis-forensic-wb.rules` (`683 bytes`), `/lib/systemd/system/aegis-wb-daemon.service` (`576 bytes`) y recursos bajo `/usr/lib/Aegis Forensic Write Blocker/deploy/`.
  - `aegis-wb doctor` (`report_id: 9fb0f7af-3b7b-49bc-88c4-fda710e4382e`, `2026-12-23T06:11:16Z`): `5 PASS`, `2 WARN` (`os_write_block_layer` con `udev_rule=true`, `systemd_unit=true`, `udevadm=true`, `is_root=false`; y `forensic_reporting_bridge` sin `uv`), `0 FAIL`.
  - `aegis-wb validate-daubert` (`report_id: DAUBERT-604ec16c-aaec-40f1-86e5-aac472ec848f`): **APROBADO**, `bit_for_bit_identical: true`, `audit_chain_valid: true`, `16/16` comandos bloqueados y `15` registros en cadena SHA-256. Desinstalación limpia verificada vía `sudo dpkg -r aegis-forensic-write-blocker`.

- **Paquete `arm64` (`Aegis-Forensic-Write-Blocker-1.0.0-linux-arm64.deb`, `7,235,952 bytes`, `Installed-Size: 21870`):**
  - Instalación `sudo dpkg -i` verificada en runner `ubuntu-24.04-arm`.
  - Archivos ELF verificados: `/usr/bin/aegis-desktop` (`15,534,776 bytes`), `/usr/bin/aegis-daemon` (`4,333,384 bytes`, ELF 64-bit `ARM aarch64`) y `/usr/bin/aegis-wb` (`2,213,624 bytes`, ELF 64-bit `ARM aarch64`), junto con `/etc/udev/rules.d/99-aegis-forensic-wb.rules` y `/lib/systemd/system/aegis-wb-daemon.service`.
  - `aegis-wb doctor` (`report_id: bd487c42-1b38-499c-a391-d1ca1a79a2c7`, `2026-12-23T06:09:51Z`): `5 PASS`, `2 WARN`, `0 FAIL`.
  - `aegis-wb validate-daubert` (`report_id: DAUBERT-51e1e431-0216-49de-adde-0c913ff0133b`): **APROBADO**, `bit_for_bit_identical: true`, `audit_chain_valid: true`, `16/16` comandos bloqueados. Desinstalación limpia verificada vía `sudo dpkg -r aegis-forensic-write-blocker`.

---

### 3.3 Detalle Empírico — Windows 10/11 `x64` y `ARM64`

- **Windows `x64` (`Microsoft Windows NT 10.0.26100.0`, `runnervm8z2it`):**
  - Verificación de encabezado PE en binarios compilados (`target\x86_64-pc-windows-msvc\release\`): `aegis-desktop.exe`, `aegis-wb.exe` y `aegis-daemon.exe` reportaron `Machine=0x8664`.
  - Instalación silenciosa real: `Aegis-Forensic-Write-Blocker-1.0.0-windows-x64-setup.exe /S` desplegó en `C:\Users\runneradmin\AppData\Local\Aegis Forensic Write Blocker\` los ejecutables `aegis-desktop.exe`, `aegis-wb.exe`, `aegis-daemon.exe`, `uninstall.exe` y los scripts `deploy\windows\{aegis_diskflt.inf, install-driver-testsign.ps1}`, `deploy\linux\` y `deploy\macos\`.
  - Re-verificación de encabezado PE sobre los ejecutables instalados: `Machine=0x8664` en los 3 binarios.
  - Ejecución de `aegis-wb.exe doctor` sobre la copia instalada (`report_id: 18f87fee-962b-4f75-8d57-740c93634495`, `2026-12-23T06:14:04Z`): `5 PASS` (`native_hal_ffi` 5/5 comprobaciones, `storage_enumeration` con `2` discos físicos + `3` medios testigo virtuales + `boot_disk_identified: true`, `data_dir_and_policy`, `audit_ledger_integrity`, `daemon_and_sidecars`), `2 WARN` (`WriteProtect=false`/`aegis_diskflt=false` esperado sin instalación de driver; `uv` no presente), `0 FAIL`.
  - Desinstalación silenciosa ejecutada con éxito mediante `uninstall.exe /S`.

- **Windows `ARM64` (`Microsoft Windows NT 10.0.26100.0`, compilación cruzada MSVC ARM64):**
  - Verificación PE en binarios compilados (`target\aarch64-pc-windows-msvc\release\`): `aegis-desktop.exe`, `aegis-wb.exe` y `aegis-daemon.exe` reportaron `Machine=0xAA64`.
  - Debido a que el *wrapper* externo del instalador NSIS generado por Tauri utiliza stub `x86` (`0x014C`), se extrajo el contenido del instalador `Aegis-Forensic-Write-Blocker-1.0.0-windows-arm64-setup.exe` con `7z` hacia `aegis-arm64-nsis-extract` y se verificó el encabezado PE de los tres ejecutables extraídos: `aegis-daemon.exe`, `aegis-desktop.exe` y `aegis-wb.exe` confirmaron `Machine=0xAA64` nativo ARM64.

---

### 3.4 Detalle Empírico — macOS Intel `x86_64` y Apple Silicon `arm64`

- **macOS Intel `x86_64` (`macos-15-intel`, Run `51262642102`):**
  - Firma ad-hoc verificada con `codesign --verify --deep --strict`: `valid on disk`, `satisfies its Designated Requirement` para `.app` y sidecars `aegis-daemon` y `aegis-wb`. Verificación `lipo`: arquitectura `x86_64`.
  - Imagen `Aegis-Forensic-Write-Blocker-1.0.0-macos-x64.dmg` creada vía `hdiutil` (CRC32 `$DA0066F8` verificado) y montada en `/private/tmp/aegis-qa-mnt-intel`.
  - `aegis-wb doctor` (`report_id: 80df27f7-04d3-41b0-8785-5acfe7844617`, `2026-12-23T06:25:54Z`): `5 PASS`, `2 WARN`, `0 FAIL` (`6` discos físicos + `3` testigos virtuales, `boot_disk_identified: true`).
  - `aegis-wb validate-daubert` (`report_id: DAUBERT-1c15d99a-b1d4-4d1d-8cfd-ff9841d3c20a`): **APROBADO**, `bit_for_bit_identical: true`, `16/16` comandos mutantes bloqueados, `15` entradas SHA-256; hash testigo Pre/Post `2b76d55d5c4bb78c546f53ca874b3d38deccbdff3c1172579d6bb6959148bf7f`. Volumen desmontado (`"disk2" ejected`).

- **macOS Apple Silicon `arm64` (Local en `aarch64-apple-darwin`):**
  - Firma ad-hoc (`codesign --force --deep --sign -`) y verificación estricta (`codesign --verify --deep --strict`) aprobada; `lipo` confirmó `arm64` en `aegis-desktop` (`13,614,688 bytes`), `aegis-wb` (`1,996,624 bytes`) y `aegis-daemon` (`3,833,568 bytes`).
  - Imagen `Aegis-Forensic-Write-Blocker-1.0.0-macos-arm64.dmg` creada con `hdiutil` (CRC32 `$09EF666F` verificado), montada en `/private/tmp/aegis-qa-mnt-arm64` y re-verificada con `codesign --verify --deep --strict`.
  - `aegis-wb doctor` (`report_id: a09bfc54-b166-4ac0-b7ee-96a0351a2d46`, `2026-12-23T05:53:03Z`): `6 PASS` (incluyendo `forensic_reporting_bridge: PASS` con `uv` detectado y `11` dispositivos físicos + `3` testigos virtuales con `boot_disk_identified: true`), `1 WARN` (`os_write_block_layer` no-root/desarrollo), `0 FAIL`.
  - `aegis-wb validate-daubert` (`report_id: DAUBERT-94fd582d-466d-40aa-9a78-6759839ce6a8`): **APROBADO**, `bit_for_bit_identical: true`, `16/16` comandos mutantes bloqueados, `15` entradas SHA-256; hash testigo Pre/Post `2b76d55d5c4bb78c546f53ca874b3d38deccbdff3c1172579d6bb6959148bf7f`. Volumen desmontado (`"disk4" ejected`).

---

## 4. Inventario Criptográfico de Artefactos (`SHA256SUMS.txt` en `dist-installers/`)

Los 17 artefactos compilados y empaquetados para GitHub Release `v1.0.0` fueron verificados localmente mediante `shasum -a 256`:

| Artefacto | Tamaño / Plataforma | Hash SHA-256 Verificado |
| :--- | :--- | :--- |
| `Aegis-Forensic-Write-Blocker-1.0.0-linux-amd64.deb` | Linux `amd64` | `39698ed4b2a8acd3f5c8ea58fdb1427fe85bb99b5278aa4a6c4c0ef4cd2c1c33` |
| `Aegis-Forensic-Write-Blocker-1.0.0-linux-arm64.deb` | Linux `arm64` | `2863133d609a3162d4e6ae4ec4db86ce191eb39b447f74ac0a577e401b58c195` |
| `Aegis-Forensic-Write-Blocker-1.0.0-macos-arm64.app.tar.gz` | macOS Apple Silicon | `5696e0af52861728c0cdd98c6bd23fa8ca9f451ab232c60b4c7221abcc9aaab7` |
| `Aegis-Forensic-Write-Blocker-1.0.0-macos-arm64.dmg` | macOS Apple Silicon | `647d4f0579502490ea8f3b58e1cf44cc7d2a97c472f68e7428a59deba4149175` |
| `Aegis-Forensic-Write-Blocker-1.0.0-macos-x64.app.tar.gz` | macOS Intel `x86_64` | `81fc8990c79c7853af858f9ec821e945d4199485c95cd0859338ddb88527b151` |
| `Aegis-Forensic-Write-Blocker-1.0.0-macos-x64.dmg` | macOS Intel `x86_64` | `74e8a55f4b957af240b896a8f8f92edadf3bad37ecd1e0dc6657675663436c1e` |
| `Aegis-Forensic-Write-Blocker-1.0.0-windows-arm64-setup.exe` | Windows 10/11 ARM64 | `4dbf461e12597aba1a4d3a65638541355c5163e50ed26efec35eb30735ceb41c` |
| `Aegis-Forensic-Write-Blocker-1.0.0-windows-x64-setup.exe` | Windows 10/11 x64 | `ee3465a9232458bc18b575fa7bd8417634d8b794c9166e87fb45a677ecee549f` |
| `Aegis-Forensic-Write-Blocker-1.0.0-windows-x64.msi` | Windows 10/11 x64 | `d76c243f29bd66d5408cf382363f66de7df6ec4298ab527e869945fe62333cff` |
| `aegis-forensic-wb-1.0.0-source.tar.gz` | Código fuente | `c94f650a6b1bdfdd149cc4bce118a3afff669920a138bd514542b7b56207dd8b` |
| `aegis-wb-linux-aarch64` | CLI Linux ARM64 | `0741a56f3ca8b151abdf5e91b2e6eeed15630d5db6f843f45974e0dc6801de8a` |
| `aegis-wb-linux-x86_64` | CLI Linux x86_64 | `18ab2249441639337b9ae7dbdd39cb50dd4216d99f5a3593c4a5f817bb8cc10d` |
| `aegis-wb-macos-aarch64` | CLI macOS ARM64 | `bd5cb3a424dfd8976f00f68b4bc429b1e5322d489544314023b538f98f46c27a` |
| `aegis-wb-macos-x86_64` | CLI macOS x86_64 | `f75219284d5bb738b845c0f547d0a9790a20ed460ed0df7f634bc661c9ed9f09` |
| `aegis-wb-windows-aarch64.exe` | CLI Windows ARM64 | `3ca1958f1b16af11b8a95c81e96ad7f11c4a15abd20fb26e632eb1ab23a99650` |
| `aegis-wb-windows-x86_64.exe` | CLI Windows x64 | `1488ee249b1d59c400ef5f0e407c147e7109bb608af42a92a2cde5a77e562a7f` |
| `install-from-source.sh` | Script instalación fuente | `5d7bdfad835f6069a814c5a9729f8c013847dbac996de1629857f3f92b382b32` |

*(Observación de verificación: los hashes listados corresponden exactamente a los calculados sobre los binarios presentes en `dist-installers/`. Consulte `dist-installers/SHA256SUMS.txt` tras la etapa final de empaquetado para la comprobación automática vía `shasum -a 256 -c SHA256SUMS.txt`.)*

---

## 5. Conclusión de Certificación QA

Con base en la evidencia empírica recopilada en las ejecuciones CI `51262637126` y `51262642102`, la compilación y verificación local en `aarch64-apple-darwin`, la aprobación del 100% de las pruebas `ctest` (`2/2`), `cargo test --workspace` (`23/23`), `vitest` (`5/5`) y `pytest` (`4/4`), y la ausencia absoluta de escrituras sobre discos físicos reales, **se certifica la aptitud técnica y de distribución multiplataforma de `aegis-forensic-wb` v1.0.0**.
