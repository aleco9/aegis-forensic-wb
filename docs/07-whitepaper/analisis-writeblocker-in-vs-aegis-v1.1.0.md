# Informe de Análisis Técnico y Comparativa: `writeblocker.in` (FFWB / DTWB) frente a AEGIS Forensic Write Blocker (`aegis-forensic-wb` v1.0.3)

**Fecha de análisis:** 2026-12-25  
**Objetivo evaluado:** `https://writeblocker.in/#top` (Field Forensic® **FFWB** / **DTWB Write Blocker**, marca de DATA TRACK SYSTEM®)  
**Herramienta principal de inspección:** `https://github.com/morluto/rea` (`rea-agents` v7.2.0 / repo `00e68166fe794539ac9bdbfb3914e48e4976b74e`)  
**Proyecto de referencia:** `aegis-forensic-wb` v1.0.3 en `/Users/aleco9/Documents/forense` (inspeccionado en modo estrictamente solo lectura)

---

## 1. Resumen Ejecutivo

La investigación ejecutada mediante `morluto/rea` (`rea` v7.2.0) sobre `https://writeblocker.in/#top` y sus recursos asociados demuestra que el sitio comercializa **FFWB (*Field Forensic Write Blocker*)**, comercialmente empaquetado también como **DTWB Write Blocker** (`Version 1.1.4 · Build 2026.10.DTWB`, `Data Track System®`). Se trata de un **bloqueador de escritura por software propietario, exclusivamente para Windows 10/11 de 64 bits**, sustentado en un driver kernel propio (`dtwb.sys`, `ABI 1.1 · phase 2`) con capacidad de arranque temprano (*boot-start / block-by-default*) y compatibilidad declarada con UEFI/BIOS y Secure Boot.

Respecto a artefactos descargables públicos, **se verificó la ausencia de instaladores, binarios, drivers o hojas técnicas descargables públicamente**:
- `https://writeblocker.in/download/FFWB-DEMO.zip` responde `HTTP/2 404` y `https://writeblocker.in/download/` responde `HTTP/2 403` (`robots.txt` incluye `Disallow: /download/`).
- `https://writeblocker.in/download/SHA256SUMS.txt` responde `HTTP/2 200` (161 bytes), pero contiene **únicamente una plantilla sin rellenar** (`# Replace the line below with the output of: certutil -hashfile <your-demo-zip> SHA256`), en coherencia con `config.js` donde `demoSha256: ""`.
- Los recursos condicionales ocultos en el DOM (`[data-needs-file]` verificados mediante `HEAD` en `js/site.js`): `docs/FFWB-Datasheet.pdf`, `media/ffwb-demo.mp4` y `terms.html` devuelven **`HTTP/2 404`**.
- El único mecanismo de obtención de la demo (7 días, 1 disco) es un formulario con validación anti-bot (`cgi-bin/ffwb-request.cgi`) que exige PII (nombre, email corporativo, teléfono móvil y consentimiento) para enviar un enlace personal de descarga fuera del alcance público.

No obstante, la inspección con `rea` sobre el DOM, el árbol de accesibilidad, las respuestas de red, los scripts exportados (`config.js`, `js/site.js` y scripts inline) y la captura de alta resolución de la aplicación real (`https://writeblocker.in/img/app-screenshot.png`, SHA-256 `6c695981e1999acf00b716bda73359caeee2018f1b016eb23e477ac92fbeff2a`, 147,300 bytes) permitió reconstruir con alta precisión su arquitectura visible, flujo operativo y ergonomía forense.

**Conclusión comparativa principal:**  
AEGIS `v1.0.3` supera ampliamente a FFWB/DTWB en **transparencia abierta (MIT OR Apache-2.0)**, **soporte multiplataforma arquitectónico**, **trazabilidad probatoria** (cadena de custodia hash SHA-256 append-only, multi-hashing concurrente SHA-256/BLAKE3/MD5/SHA-1, adquisición raw, validación Daubert automatizada en 3 etapas, generación de actas judiciales PDF/DOCX y divulgación honesta de *SSD Garbage Collection*), **interfaz CLI/HTTP/SSE** y **autodiagnóstico (`doctor`)**.  
Por el contrario, **lo mejor que ofrece FFWB/DTWB** —y donde AEGIS `v1.0.3` presenta brechas reales verificadas en su código— radica en:
1. **Arquitectura kernel-first real en Windows (`dtwb.sys`) con estado de salud del driver y firma/Secure Boot operativa** (mientras AEGIS compila `aegis_diskflt.c` solo en userspace para CTest sin generar `aegis_diskflt.sys` ni conectar IOCTLs de control/boot-check).
2. **Identidad compuesta persistente por disco (`S:<Serial>|<CapacityBytes>`) + memoria de desbloqueo (`Remembered`)** (mientras AEGIS pierde `authorized_physical_destinations` al reiniciar).
3. **Auto-prueba en vivo por dispositivo físico (*Self-Test*) y lectura SMART bajo demanda desde el panel de inspección** (mientras el `DaubertValidator` de AEGIS solo prueba medios testigo virtuales).
4. **Densidad operativa de consola DFIR (tabla maestra + inspector lateral con desglose de particiones, sectores `512n`/4Kn, HPA/DCO, Bridge, contador global `WRITES REFUSED` y botón contextual `Block all` / `Rescan`)**.
5. **Política ante fallo/cierre/falta de licencia (Fail-Closed en kernel)** y **cero telemetría web / privacidad estricta**.

---

## 2. Metodología e Invocaciones Reales de `morluto/rea`

Todas las pruebas con `morluto/rea` se ejecutaron desde el paquete oficial `rea-agents@7.2.0` (construido a partir del repositorio `https://github.com/morluto/rea`, commit `00e68166fe794539ac9bdbfb3914e48e4976b74e`) utilizando Node.js `v24.24.0` y Google Chrome local en perfil aislado dentro del directorio temporal de trabajo (`/Users/aleco9/.gemini/antigravity/scratch/teamwork_tmp/76f2fd8f-04bb-4f27-be37-1361fa244ff1/`), sin crear ni alterar archivos en `/Users/aleco9/Documents/forense`.

### 2.1 Registro de comandos ejecutados y evidencias obtenidas

| # | Comando `rea` ejecutado | Objetivo | Resultado / Evidencia (`evidence_id` y hallazgos clave) |
| :-: | :--- | :--- | :--- |
| 1 | `rea --version` & `rea doctor --json` | Verificar disponibilidad y capacidades del entorno `rea` | Versión `7.2.0` (`cli_commands: 231`, `mcp_tools: 288`). Runtime Node `24.24.0` (`ok: true`), macOS `26.6.2` (`ok: true`). |
| 2 | `rea validate-browser-scenario scenario_writeblocker_home.json --json` | Validar sintaxis declarativa de escenario Playwright | Exit `0`: `{"valid":true,"actions":1,"secrets":0}`. |
| 3 | `rea capture-browser-scenario scenario_writeblocker_home.json --detail complete --json --timings` | Capturar `https://writeblocker.in/#top` (DOM, accesibilidad, screenshot, red, storage, historia) | `ev_26f6a72d893445a4c9eeee1deab0b7612f6bccf30177a6cbbfd25c557d4f7c2b` (`1,370,339` bytes, `command_ms: 13484`). DOM `96,745` B (`sha256: 264122df...`), A11y `16,785` B (`sha256: bb0e17c2...`), Screenshot `290,990` B, 105 eventos de escenario/red incluyendo respuestas `404` de `FFWB-Datasheet.pdf`, `ffwb-demo.mp4` y `terms.html`. |
| 4 | `rea capture-browser-scenario scenario_privacy.json --detail complete --json` | Capturar `https://writeblocker.in/privacy.html` | `ev_4bba33a2dee60d68a7609b19af9c931bfe16cd6f5920b95059ea07c8d4688fb7` (`42,425` bytes). Confirma cumplimiento DPDP Act 2023 (India), cero cookies, alojamiento GoDaddy fuera de India y uso exclusivo de `cgi-bin/ffwb-request.cgi`. |
| 5 | `rea capture-browser-scenario scenario_fieldforensic.json --detail complete --json` | Capturar sitio matriz `https://www.fieldforensic.com/` | `ev_b3b251a1c466bda4e67e60f4873448cd33c0d5852f148515c1aaab169b17f7de` (`173,399` bytes). Verifica que `fieldforensic.com` no ofrece enlace directo ni descarga pública de FFWB/DTWB. |
| 6 | `rea list-browser-targets http://127.0.0.1:19222 --json` | Descubrir target CDP activo en Chrome headless | Exit `0`, target `8DAA613CB3C5081FC7F850106FF4421D` en `https://writeblocker.in/#top`. |
| 7 | `rea inspect-web-page http://127.0.0.1:19222 <TID> --observation-ms 1500 --include-accessibility-text --include-console-text --include-json-body-shapes --include-script-sources --include-storage-keys --detail complete --json` | Inspección pasiva CDP (storage, headers, scripts, recursos) | `ev_76ac4558db271b393c8e9d99ec572da7b6b62b2ad990ce47a3c97e0fffc4b67d` (`484,010` bytes). Confirma `storage.usage_bytes: 0`, arrays vacíos en localStorage/sessionStorage/IndexedDB/Cache, 15 recursos first-party, 4 scripts y ausencia total de cabeceras de seguridad (`csp.directives: []`, `coop: null`, `x_content_type_options: null`). |
| 8 | `rea analyze-web-bundle http://127.0.0.1:19222 <TID> --detail complete --json` | Análisis estático del bundle JS observado en el navegador | `ev_5e1ef18aeccb477848c7e284a0f18a3792f7323f89051ed34ae3fa75ab0dde83` (`8,584` bytes). Identifica los 4 bloques JS (`/` 5116 B, `config.js` 622 B, `/#top` 48 B, `js/site.js` 4136 B) con sus SHA-256; sin source maps ni WebMCP declarations. |
| 9 | `rea discover-webmcp-tools http://127.0.0.1:19222 <TID> --json` | Verificar si `writeblocker.in` expone herramientas WebMCP | `ev_093189ea790cad01c0bec7c8a00a2169bc9845737be91e2679ded671fbbc30eb` (`2,272` bytes). `status: "available"`, `tools.total: 0`. |
| 10 | `rea export-web-scripts home_scenario.json exported_scripts --json` | Exportar scripts JS capturados para análisis estático offline | `ev_2a99da69db1ec5fb770e2d5af0b20a03ba303bae695d149725214c8d4204822e` (`8,111` bytes). Exporta `config.js` (`sha256: 0c310359...`, 622 B) y `js/site.js` (`sha256: d3bc2478...`, 4136 B) + `manifest.json` (`sha256: 141fba8d...`). |
| 11 | `rea analyze-javascript-application exported_scripts/files --detail complete --json` + `rea inspect-analysis-view` | Reconstrucción de grafo semántico y flujo de datos JS | `ev_653001b1faf74c3afaf9d0e29be9da4e4f0cce3431502570de54801814cdb5cc` (`843,977` bytes) y resumen `ev_2aea0110d5bff360f775539abfa7f8e7dacd1bcc10418d96ecb5c6b363d07f59`. Confirma `parse_failures: 0`, 3 relaciones `request` (incluyendo `fetch(..., {method: 'HEAD'})`) y ausencia de runtime Electron/Node. |
| 12 | `rea audit-release-exposure exported_scripts/files --json` | Auditoría de exposición de artefactos publicados | `ev_a7054aa608391c86309604dd3ce50017a1f82b81309bc45aa1b4b7a30d989a40` (`8,611` bytes). `no_exposure_observed_in_assessed_checks: true` (sin source maps ni credenciales embebidas en `config.js`/`site.js`). |

Adicionalmente, se ejecutaron sondas HTTP directas (`curl`) sobre rutas descubiertas en el HTML y en `config.js`:
- `GET https://writeblocker.in/robots.txt` -> `Allow: /`, `Disallow: /download/`, `Sitemap: https://writeblocker.in/sitemap.xml`.
- `GET https://writeblocker.in/sitemap.xml` -> solo lista `/` y `/privacy.html` (fechadas `2026-11-11`).
- `GET https://writeblocker.in/download/SHA256SUMS.txt` -> `HTTP/2 200` (161 B): plantilla sin hash real.
- `HEAD/GET https://writeblocker.in/download/FFWB-DEMO.zip` -> `HTTP/2 404`; `https://writeblocker.in/download/` -> `HTTP/2 403`.
- `GET https://writeblocker.in/cgi-bin/ffwb-request.cgi?n=1` -> sin `Referer` devuelve `{"ok":false}`; con `Referer: https://writeblocker.in/` devuelve `{"ok":true,"n":"1798223900.a0d867fe50bbe18eb478b320733c4308"}` (ticket temporal con firma HMAC para prevenir envíos automatizados).

---

## 3. Análisis Técnico de `writeblocker.in` (FFWB / DTWB)

### 3.1 Identidad, Modelo de Distribución y Verificación de Descargas
- **Producto y fabricante:** La web comercializa **FFWB (*Forensic Software Write Blocker*)** bajo la marca **Field Forensic®**, subsidiaria de **DATA TRACK SYSTEM®** (`www.fieldforensic.com`, `www.datatracksystem.net`). Sin embargo, la captura oficial de la interfaz (`https://writeblocker.in/img/app-screenshot.png`) muestra el nombre interno de la aplicación: **`DTWB Write Blocker`**, **`Version 1.1.4 · Build 2026.10.DTWB`**, con driver **`dtwb.sys · ABI 1.1 · phase 2`** ejecutándose sobre Windows 11 Pro `26300.9457 · x64`.
- **Estado de disponibilidad pública:** **No existe instalador, binario `.exe`/`.msi`, driver `.sys` ni documentación técnica PDF descargable de forma abierta.** El sitio se encuentra en fase de despliegue inicial o distribución bajo control comercial:
  - `config.js` contiene comentarios de plantilla (`"FFWB website settings — the only file you need to edit"`, `"Until this is filled in, the form asks visitors to email info@fieldforensic.com"`, `demoSha256: ""`).
  - `js/site.js` oculta elementos marcados con `data-needs-file` (`FFWB-Datasheet.pdf`, `ffwb-demo.mp4`, `terms.html`) hasta que respondan `200` a `HEAD`; los tres devuelven `404`.
  - La demo (`FFWB-DEMO.zip`, limitada a 1 disco protegido durante 7 días) requiere completar el formulario con nombre, email corporativo, móvil (formato `+91` por defecto) y consentimiento para recibir un enlace personal por correo desde el script CGI (`cgi-bin/ffwb-request.cgi`).
- **Licenciamiento offline:** Dos modalidades declaradas en la sección `#specs` y `#faq`:
  1. **Machine licence:** archivo de licencia firmado vinculado al *Machine ID* que muestra la app.
  2. **Dongle licence:** licencia vinculada a una llave física USB (*dongle*) transportable entre PCs (útil en laboratorios *air-gapped*).
  - **Comportamiento sin licencia / vencida:** Según `#specs` y `#faq`, la versión completa **sigue bloqueando la escritura (*keeps blocking*)**, pero **bloquea el desbloqueo y desarmado** (*"unblock and disarm are locked"*), una postura Fail-Closed comercial/forense notable (aunque en la demo de 7 días el `#faq` advierte que el bloqueo sí se detiene tras 7 días).

### 3.2 Capacidades, Arquitectura Visible y Enfoque de Bloqueo de Escritura

A partir de las especificaciones técnicas del sitio y la inspección minuciosa de `img/app-screenshot.png`, su arquitectura observada presenta las siguientes características:

1. **Bloqueo en capa de driver kernel Windows (`dtwb.sys`) a nivel de disco físico:**
   - El panel inferior izquierdo muestra `Armed · block-by-default` / `dtwb.sys · ABI 1.1 · phase 2`.
   - En `#faq` (*"Does FFWB block physical disks or logical drives?"*) declara operar **por debajo de particiones y letras de unidad** (nivel de disco físico / pila de almacenamiento Windows), protegiendo particiones sin letra, sistemas de archivos no reconocidos por Windows y espacio no asignado, sin provocar diálogos de error ni intentos de "reparación" (*chkdsk*) por parte de Windows.
   - Afirma interceptar la llegada del dispositivo **antes de que Windows monte volúmenes** (*"before Windows can open it"*), funcionando tanto en **UEFI como Legacy BIOS**, con **Secure Boot activado o desactivado** (lo que implica firma digital de driver válida bajo Windows 10/11 x64 o certificación WHQL/EV).
   - **Persistencia independiente de la UI:** Si la GUI se cierra o falla, el driver `dtwb.sys` continúa bloqueando.

2. **Política *Block-by-Default* con exclusión estricta del disco de sistema:**
   - Todos los buses expuestos como disco por Windows quedan cubiertos automáticamente: **USB (2.0/3.x/UASP/lectores SD)**, **SATA (internos/docks/eSATA)**, **NVMe (M.2/U.2/PCIe)**, **SAS (HBAs)**, **SCSI paralelo**, **FireWire (IEEE 1394)** y **medios ópticos (CD/DVD/Blu-ray)**.
   - En `app-screenshot.png`, el **Disk 8 (`CT1000MX500SSD1 · USB · C:`)** aparece como **`• System`** con el interruptor bloqueado en gris —evidencia visual de que detecta el disco de arranque real incluso cuando Windows corre sobre un dispositivo USB (p. ej. Windows To Go)— excluyendo todo el disco físico de arranque (incluyendo `C:`, `D:`, particiones de recuperación y EFI) para que el equipo forense pueda escribir logs e imágenes.

3. **Identidad persistente de disco y memoria de desbloqueo (`Identity` + `Remembered`):**
   - En el panel inspector derecho de `app-screenshot.png`, cada disco posee una clave compuesta:  
     `Identity: S:0000_0000_0001_00A0_7523_E874_AE99.|1000204886016` (`S:<Serial>|<CapacidadExactaEnBytes>`), junto con `Kernel check: protectable` y `Remembered: No`.
   - Según el `#faq`, si el perito desbloquea un disco destino mediante **contraseña** (establecida al armar FFWB), esa autorización persiste a través de reinicios hasta que vuelva a bloquearse explícitamente, evitando reconfigurar destinos en sesiones largas de laboratorio.

4. **Telemetría, Auto-Prueba por disco (*Self-Test*) y SMART bajo demanda:**
   - El panel superior muestra 4 KPIs instantáneos: `BLOCKED`, `UNBLOCKED BY YOU`, `UNPROTECTED`, y **`WRITES REFUSED`** (`174` en la captura).
   - El inspector derecho muestra: `Serial`, `Firmware`, `Interface`, `Capacity` (en bytes exactos), `Sectors` (`512n`, distinción clave para forense de 512n vs 512e/4Kn), `Partitions` (`GPT · 2 partition(s)` + tabla de particiones con tipo, FS y bytes exactos), `HPA / DCO`, `Bridge`, `Identity`, `Kernel check`, `Remembered`, botón **`Read SMART`** y sección **`SELF-TEST`** con botón **`Run self-test`** (*"Not run. Proves this device refuses every write"*).
   - Además, notifica en la barra de tareas al conectar un nuevo medio y registra las escrituras rechazadas en la pestaña **`Log`**.

### 3.3 Limitaciones, Riesgos y Puntos Ciegos de `writeblocker.in` (FFWB/DTWB)

| Dimensión | Limitación o Riesgo Verificado | Evidencia |
| :--- | :--- | :--- |
| **Cobertura de SO / Arquitectura** | Exclusivo de **Windows 10/11 x64**. No soporta Windows ARM64, Linux ni macOS. | HTML `#specs` y `#download` (`Windows 10 / 11 · x64`). |
| **Transparencia y Auditoría Forense (Daubert)** | Código cerrado propietario (`dtwb.sys`). **No publica informes de validación NIST CFTT**, metodología de pruebas, código fuente verificable ni mecanismo de auditoría criptográfica de logs (no hay evidencia de cadena hash SHA-256 ni actas judiciales exportables). | Sitio completo, `app-screenshot.png` (solo muestra tab `Log` y `Run self-test` sin firma/acta). |
| **Falta de artefactos verificables públicos** | Imposible auditar el binario real: `FFWB-DEMO.zip` da `404`, `SHA256SUMS.txt` está vacío, `FFWB-Datasheet.pdf` y `terms.html` dan `404`. La firma de código del driver en Windows no pudo verificarse empíricamente. | Respuestas HTTP capturadas y `config.js`. |
| **Divulgación SSD / NVMe Garbage Collection** | **Cero mención** a la limitación física de *Garbage Collection* / *Wear Leveling* autónomo en SSD/NVMe energizados (crítico en peritajes bajo ISO/IEC 27037 y Daubert). | DOM completo (`#how`, `#specs`, `#faq`). |
| **Contradicción menor en UI observada** | En `app-screenshot.png`, el KPI `BLOCKED` marca `10` cuando hay 9 discos `• Blocked` y 1 disco `• System` (Disk 8) — sugiere que la tarjeta suma el total de discos o cuenta incorrectamente la unidad de sistema en ese build. | `img/app-screenshot.png` (10 filas: Disk 0..9, Disk 8 es `System`). |
| **Seguridad del portal web** | Ausencia de cabeceras HTTP de defensa (`CSP`, `X-Content-Type-Options`, `Referrer-Policy`, `COOP/COEP`) y flujo de descarga dependiente de CGI (`ffwb-request.cgi`) con captura de datos personales antes de entregar un checksum real. | `cdp_inspect_page.json` (`ev_76ac4558...`), `privacy.html`. |
| **Riesgo de actualización Windows / Dependencia del fabricante** | El propio `#faq` reconoce que una actualización de Windows podría inactivar la protección (*"What if Windows is updated and FFWB stops working?"*), requiriendo reiniciar o solicitar un parche por email con el Machine ID. | `#faq` ("Compatibility"). |

---

## 4. Comparativa Técnica Directa: `writeblocker.in` (FFWB/DTWB) vs `aegis-forensic-wb` v1.0.3

La siguiente matriz contrasta las capacidades verificadas de **FFWB/DTWB** frente al código real de **AEGIS `v1.0.3`** en `/Users/aleco9/Documents/forense`.

| Dimensión Técnica | `writeblocker.in` (FFWB / DTWB `v1.1.4`) | AEGIS `aegis-forensic-wb` (`v1.0.3`) | Ventaja y Referencia Exacta en AEGIS |
| :--- | :--- | :--- | :--- |
| **Modelo de licencia y auditoría** | Propietario cerrado, pago por Machine ID o USB Dongle; demo 7 días / 1 disco. | Open Source **MIT OR Apache-2.0**; código C++20, Rust, TS y Python 100% auditable. | **AEGIS** (`LICENSE-MIT`, `LICENSE-APACHE`, `Cargo.toml`). |
| **Plataformas objetivo** | Solo Windows 10/11 x64 (`dtwb.sys`). | Multi-OS: **Windows x64/ARM64**, **Linux**, **macOS** (con distinto grado de madurez real por OS). | **AEGIS** en alcance; **FFWB** en madurez Windows kernel (`native/windows/vds_ioctl_hal.cpp` vs `native/macos/diskarb_hal.cpp` stub `-4`). |
| **Mecanismo de bloqueo en Windows** | Driver kernel `dtwb.sys` (`ABI 1.1 · phase 2`) de arranque temprano (*boot-start*), bloquea antes del montaje del volumen; Secure Boot soportado. | Userspace Win32 IOCTLs + Registro (`vds_ioctl_hal.cpp`: `IOCTL_DISK_SET_DISK_ATTRIBUTES`, `FSCTL_LOCK_VOLUME`/`DISMOUNT_VOLUME`, `StorageDevicePolicies`, `IOCTL_DISK_IS_WRITABLE`) + parser KMDF `aegis_diskflt.c` **solo compilado en userspace** (`libaegis_kmdf_policy.a`), sin `.sys` compilado en CMake/CI ni IOCTL de control/boot-check. | **FFWB** tiene ventaja crítica en interceptación kernel real en vivo; **AEGIS** tiene ya diseñado y probado el parser ABI 32/64-bit y SAT (`aegis_diskflt.c`, `test_kmdf_filter_logic.cpp`), pendiente de compilación WDK y enlace userspace↔kernel. |
| **Protección antes del montaje (Hot-Plug)** | Kernel driver intercepta al conectar antes de que Windows monte particiones. | En Windows: `desktop/src/App.tsx` hace polling cada `3000 ms` llamando a `scanDevices()` (`crates/aegis-core/src/service.rs`) + `StorageDevicePolicies` (solo USB). Existe ventana de carrera entre conexión física y el ciclo de polling en SATA/NVMe hot-plug sin `.sys` instalado. En Linux: `deploy/linux/99-aegis-forensic-wb.rules` (`udev`). | **FFWB** en Windows (sin ventana de carrera hot-plug en kernel). |
| **Inspección de comandos Pass-Through (SCSI/ATA/NVMe)** | Opaco (inferido en driver kernel `dtwb.sys` para poder afirmar bloqueo total en todos los buses). | Explícito y verificable en `native/common/command_classifier.cpp` (`aegis_classify_command`) y `native/windows/kmdf_filter/aegis_diskflt.c` (`aegis_kmdf_parse_ioctl_buffer`, incluyendo SAT `0xA1`/`0x85` y WoW64), aunque sin conectar aún al kernel vivo de Windows/Linux/macOS. | **AEGIS** en transparencia y soporte SAT/NVMe formalizado (nota: corregir discrepancia NVMe `0x06` entre `command_classifier.cpp:349` y `aegis_diskflt.c:61-74`). |
| **Identificación de disco y persistencia de desbloqueo** | Clave compuesta `Identity: S:<Serial>|<Bytes>` + campo `Remembered` persistente entre reinicios. Desbloqueo protegido por contraseña definida al armar. | `StorageDevice.device_id` basado en ruta OS (`PhysicalDrive1`, `sdb`) sin clave física serial+capacidad; `authorized_physical_destinations` vive solo en memoria (`service.rs:41`), y `trusted_devices.json` (`ports/mod.rs`) no persiste desbloqueos. Confirmación en 2 pasos (`AUTHORIZE-RW-<device_id>` + justificación `>= 8` chars) en `patterns/mod.rs` y `App.tsx`. | **FFWB** en identidad física estable y persistencia; **AEGIS** en trazabilidad forense de la justificación en bitácora hash. |
| **Detección de Geometría, HPA/DCO, Bridge y SMART** | UI muestra `Sectors` (`512n`), tabla de `PARTITIONS`, `HPA / DCO`, `Bridge`, `Kernel check: protectable` y botón `Read SMART`. | `vds_ioctl_hal.cpp` obtiene vendor/modelo (WMI+IOCTL), firmware, serial, letras/FS (`GetVolumeInformationA`), `is_ssd` (`StorageDeviceSeekPenaltyProperty`). Pero `hpa_detected` y `dco_detected` quedan siempre en `0` en los 3 HALs, y no lee particiones GPT/MBR ni atributos SMART reales. | **FFWB** en riqueza de inspección de disco físico en UI. |
| **Auto-Prueba (*Self-Test*) y Validación Daubert** | Botón `Run self-test` por cada disco físico (*"Proves this device refuses every write"*). | `DaubertValidator` (`crates/aegis-core/src/validation/mod.rs`) ejecuta protocolo automatizado en 3 etapas (15 opcodes SCSI/ATA/NVMe + escritura directa LBA 0 = 16 vectores + Pre/Post Multi-Hash), pero **exclusivamente sobre imagen testigo virtual** (`daubert_witness_media.img`), nunca sobre el disco físico bloqueado. | Complementarios: **AEGIS** aporta rigor Daubert/NIST CFTT + Multi-Hash + Actas; **FFWB** aporta prueba empírica directa sobre el dispositivo real. |
| **Cadena de Custodia, Hashing, Adquisición y Actas** | Contador `WRITES REFUSED` y pestaña `Log` simple. Sin hash integrado ni actas judiciales. | `HashChainAuditLedger` (`audit/mod.rs`) SHA-256 append-only; `MultiHasher` concurrente (`SHA-256+BLAKE3+MD5+SHA-1`) y `RawBitstreamImager` (`crypto/mod.rs`); generación de Actas PDF/DOCX (`python-forensics/src/aegis_forensics_reports/`). | **AEGIS** muy superior (capacidad diferencial forense completa). |
| **Automatización, CLI, API y Autodiagnóstico** | Solo GUI desktop Windows. | CLI `aegis-wb` (11 subcomandos en `crates/aegis-cli/src/main.rs`), Daemon Axum HTTP+SSE `127.0.0.1:17420` (`crates/aegis-daemon/src/main.rs`), y `aegis-wb doctor` con 7 chequeos read-only (`crates/aegis-core/src/diagnostics.rs`). | **AEGIS** muy superior (nota: securizar CORS/auth en `aegis-daemon` y conectar la GUI vía SSE). |
| **UX Forense y Transparencia Física** | Tabla densa de discos + panel lateral inspector + 4 KPIs (`BLOCKED`, `UNBLOCKED BY YOU`, `UNPROTECTED`, `WRITES REFUSED`) + barra de estado del driver en vivo. | Tarjetas por dispositivo + 3 tarjetas resumen (`Sistema`, `Protegidos`, `Destinos L/E`) + banner Auto-Block + alerta permanente **SSD/NVMe Garbage Collection & HPA/DCO** + reloj dual UTC/Local + bilingüe ES/EN + System Tray (`desktop/src-tauri/src/lib.rs`). | **AEGIS** destaca en advertencia pericial SSD GC, reloj dual y bilingüismo; **FFWB** destaca en densidad visual para múltiples discos (10+ unidades simultáneas), visibilidad de `WRITES REFUSED` y desglose de particiones. |

---

## 5. Qué es lo Mejor de `writeblocker.in` y Qué Conviene Rescatar o Adaptar para AEGIS

> **Nota de ingeniería limpia y licenciamiento:** `writeblocker.in` (FFWB / DTWB) es software propietario cerrado y sin código ni binarios descargables públicos. Toda recomendación siguiente adopta únicamente **patrones arquitectónicos, flujos operativos y criterios UX forenses** mediante implementación propia (*clean-room*) bajo la licencia `MIT OR Apache-2.0` de AEGIS, sin reutilizar nombres comerciales, marcas ni código externo.

### 5.1 Prioridad Alta (Alto Impacto Forense y Cierre de Brechas Críticas de `v1.0.3`)

#### 1. Compilación y activación real del driver KMDF en Windows + telemetría de salud del driver
- **Qué hace bien `writeblocker.in`:** Basa su promesa forense en un driver kernel activo (`dtwb.sys · ABI 1.1 · phase 2`) de arranque temprano que protege discos *antes* de que Windows monte particiones, independientemente de que la GUI esté abierta o cerrada, e informa el estado exacto del driver y versión de ABI/Windows en la esquina inferior de la consola.
- **Brecha actual en AEGIS:** En `/Users/aleco9/Documents/forense/native/windows/kmdf_filter/`, `aegis_diskflt.c` ya tiene implementado y probado el parser de `SCSI_PASS_THROUGH(_DIRECT)`, `ATA_PASS_THROUGH(_DIRECT)`, `STORAGE_PROTOCOL_COMMAND` y `SET_DRIVE_LAYOUT`/`CREATE_DISK`, pero:
  1. `native/CMakeLists.txt` solo compila `aegis_kmdf_policy` en userspace (no produce `aegis_diskflt.sys`).
  2. En `#ifdef _KERNEL_MODE` (`aegis_diskflt.c:430-431`), `AegisEvtDeviceAdd` fija estáticamente `ctx->is_write_blocked = 1; ctx->is_boot_disk = 0;` sin detectar si el PDO pertenece al volumen de arranque/sistema ni exponer IOCTLs de control desde `vds_ioctl_hal.cpp`.
- **Adaptación recomendada en AEGIS:**
  - Añadir compilación WDK de `aegis_diskflt.sys` en CI (`windows-latest` con EWDK/WDK) e incluir detección en kernel de disco de sistema (consulta de volumen de arranque o dispositivo de paginación/crashdump vía `IRP_MJ_PNP` / `DeviceUsageTypePaging` + `StorageDeviceProperty`) más una interfaz `IOCTL_AEGIS_SET_POLICY` / `IOCTL_AEGIS_GET_STATUS` autenticada para administradores desde `native/windows/vds_ioctl_hal.cpp`.
  - Unificar previamente la regla del opcode NVMe `0x06` entre `native/common/command_classifier.cpp` (actualmente permite `0x06` también fuera de Admin) y `native/windows/kmdf_filter/aegis_diskflt.c` (lo restringe estrictamente a `is_nvme_opcode_read_only` cuando `is_admin != 0`).
  - Exponer un objeto `DriverHealth` en `crates/aegis-core/src/diagnostics.rs` y `EngineStatus` (`service.rs`) mostrando en el pie de `desktop/src/App.tsx`: estado del driver (`Active / Test-Signed / Userspace-Only`), versión de ABI y build del SO.
- **Viabilidad y riesgos:** Viabilidad alta a nivel técnico (el núcleo C del filtro ya existe). **Riesgo de licenciamiento/distribución Windows:** Para operar con Secure Boot activado sin `bcdedit /set testsigning on` (como promete `writeblocker.in`), Microsoft exige firma EV + **Attestation Signing** en Windows Hardware Dev Center. Para un proyecto OSS `MIT OR Apache-2.0`, se debe documentar explícitamente la dualidad: modo *Test-Signing* gratuito (WinFE / laboratorios controlados vía `deploy/windows/install-driver-testsign.ps1`) frente a firma WHQL/Attestation para despliegue corporativo con Secure Boot activo.

#### 2. Auto-Prueba Empírica No Destructiva por Dispositivo Físico (*Per-Device Live Self-Test*)
- **Qué hace bien `writeblocker.in`:** Incluye en el panel de cada disco un botón **`Run self-test`** (*"Proves this device refuses every write"*) que demuestra sobre la unidad física real —y no solo en un simulador— que el bloqueo está activo.
- **Brecha actual en AEGIS:** `crates/aegis-core/src/validation/mod.rs` (`DaubertValidator::run_three_stage_validation`) y `desktop/src/App.tsx` (`handleRunDaubert`) prueban exclusivamente la imagen testigo virtual (`daubert_witness_media.img`). Además, el botón `Probar Clasificador (Simulación)` de `App.tsx` envía `SCSI 0x2A` únicamente contra la lógica del clasificador, sin intentar una apertura real `GENERIC_WRITE` ni un `IOCTL` inofensivo contra el dispositivo físico bloqueado.
- **Adaptación recomendada en AEGIS:**
  - Añadir un comando seguro `verify_device_write_block(device_id)` en `crates/aegis-hal-ffi` / `native/*/hal` y `crates/aegis-core/src/service.rs` (y botón `Verificar Bloqueo Real` en `App.tsx` + `aegis-wb verify-device --device-id ...`):
    1. **Nunca muta ni intenta sobrescribir el LBA 0 sin protección previa verificada**: primero confirma estado read-only en kernel (`IOCTL_DISK_IS_WRITABLE` en Windows, `BLKROGET` en Linux, `MNT_RDONLY` en macOS).
    2. Intenta abrir el dispositivo con `GENERIC_WRITE` / `O_WRONLY` esperando rechazo `ERROR_WRITE_PROTECT` / `EROFS` / `EACCES` sin emitir escritura de datos; opcionalmente ejecuta `READ` de sector 0 antes y después para verificar hash de cabecera inalterado, registrando el resultado firmado en `HashChainAuditLedger` (`audit/mod.rs`) e integrándolo como anexo en `python-forensics/src/aegis_forensics_reports/`.
- **Viabilidad y riesgos:** Viabilidad muy alta y bajo costo. Riesgo técnico: si un dispositivo está realmente desprotegido (`Unprotected`), **no** debe enviarse escritura destructiva al disco; la prueba debe detenerse en la verificación de `open(..., O_WRONLY | GENERIC_WRITE)` o fallar cerrado antes de emitir I/O de escritura si `is_read_only == 0`.

#### 3. Identidad Física Compuesta (`Serial|Bytes`) y Persistencia de Política en `trusted_devices.json`
- **Qué hace bien `writeblocker.in`:** Identifica los discos de forma estable mediante `S:<Serial>|<CapacityBytes>` en lugar de depender únicamente del índice volátil `PhysicalDriveN` o `/dev/sdX` (que cambian entre reinicios o puertos), y recuerda qué destino fue autorizado explícitamente (`Remembered: Yes/No`).
- **Brecha actual en AEGIS:** En `crates/aegis-core/src/service.rs`, `authorized_physical_destinations` es un `HashMap` volátil en RAM que se pierde al reiniciar la consola o el daemon, mientras `PersistedPolicyConfig.trusted_devices` (`crates/aegis-core/src/ports/mod.rs`) no se utiliza para autorizaciones físicas. Además, `PhysicalDrive2` puede cambiar a `PhysicalDrive1` tras un reinicio.
- **Adaptación recomendada en AEGIS:**
  - Añadir en `StorageDevice` (`crates/aegis-core/src/domain/mod.rs`) un campo `hardware_identity` determinista (`<bus>:<serial_trimmed>:<size_bytes>`).
  - Decidir explícitamente la política forense: en investigación forense estricta, recordar un desbloqueo R/W tras reiniciar conlleva riesgo de contaminación accidental si luego se conecta otro proceso; por ello, AEGIS debería **persistir la huella `hardware_identity` en `trusted_devices.json`** con un modo configurable (**"Solo esta sesión" por defecto Fail-Closed** vs **"Recordar destino autorizado hasta re-bloqueo"** con revalidación obligatoria por serial+tamaño exacto y registro en `audit_ledger.jsonl`).
- **Viabilidad y riesgos:** Viabilidad muy alta. Riesgo: adaptadores USB genéricos sin número de serie único (p. ej., lectores SD baratos); en esos casos `hardware_identity` debe marcarse como no-persistible (*ephemeral-only*) para evitar colisiones peligrosas entre tarjetas distintas.

---

### 5.2 Prioridad Media (Capacidades Forenses, UX y Telemetría Operativa)

#### 4. Inspección de Particiones, Geometría de Sectores (`512n`/`512e`/`4Kn`), Bridge USB y Detección Real de HPA/DCO + SMART Read-Only
- **Qué hace bien `writeblocker.in`:** El panel lateral del inspector despliega tamaño en bytes exactos, `Sectors` (`512n`), tabla detallada de particiones (`GPT`/`MBR`, tipo de partición, sistema de archivos, bytes), `HPA / DCO`, `Bridge` y botón bajo demanda **`Read SMART`**.
- **Brecha actual en AEGIS:**
  - `native/windows/vds_ioctl_hal.cpp`, `linux/blockdev_hal.cpp` y `macos/diskarb_hal.cpp` inicializan `hpa_detected = 0` y `dco_detected = 0` sin consultar comandos ATA (`READ NATIVE MAX ADDRESS 0xF8/0x27`, `DCO IDENTIFY 0xB1/0xC2`) ni NVMe/USB Bridge descriptors.
  - `AegisDeviceDescriptor` (`native/include/aegis_hal.h`) solo expone `sector_size` único (no distingue sector lógico vs físico `512e` vs `4Kn` de `IOCTL_STORAGE_QUERY_PROPERTY -> StorageAccessAlignmentProperty`), ni lista tabla de particiones (`IOCTL_DISK_GET_DRIVE_LAYOUT_EX` en Windows / `BLKPG` o parsing GPT en solo lectura) ni lectura SMART pasiva.
- **Adaptación recomendada en AEGIS:**
  - Implementar en `native/` consultas estrictamente read-only para:
    - Alineación física/lógica (`512n` / `512e` / `4Kn`).
    - Tabla de particiones en solo lectura (GPT/MBR) enviada al inspector lateral de `desktop/src/App.tsx`.
    - Detección pasiva real de HPA/DCO en discos SATA/ATA (comparando `IDENTIFY DEVICE` LBA máximo addressable vs `READ NATIVE MAX ADDRESS` y `DCO IDENTIFY`), y lectura de atributos SMART (`SMART READ DATA` / NVMe `Get Log Page 0x02`) bajo botón explícito `Leer SMART (Solo Lectura)` sin alterar contadores ni cache.
- **Viabilidad y riesgos:** Viabilidad media-alta. En puentes USB-SATA (UASP/BOT), algunos controladores filtran o fallan con pass-through ATA SAT `0xA1`/`0x85`; cualquier fallo debe reportarse honestamente como `"No verificable vía puente USB"` (nunca asumir `"Sin HPA/DCO"` cuando el puente bloqueó la consulta).

#### 5. Rediseño de Consola de Alta Densidad (Tabla Maestra + Inspector Lateral + KPI `WRITES REFUSED`)
- **Qué hace bien `writeblocker.in`:** Con 10 o más unidades conectadas (escenario típico de torre forense con bahías NVMe/SATA + USB), la interfaz en `app-screenshot.png` muestra todos los discos en **una tabla compacta de un vistazo** (`BLOCK`, `STATE`, `DISK`, `BUS`, `SIZE`, `SERIAL`) con **4 KPIs arriba** (destacando `WRITES REFUSED`) y un **inspector lateral fijo** para el disco seleccionado, más botón `Rescan` y `Block all` en la barra superior.
- **Brecha actual en AEGIS:** `desktop/src/App.tsx` renderiza tarjetas expandidas en rejilla (`grid`) para cada dispositivo, lo que con 8-12 discos físicos + 3 virtuales requiere abundante scroll vertical. Además, aunque AEGIS tiene una pestaña `refusals`, el conteo acumulado de escrituras bloqueadas no destaca como KPI inmediato junto a los 3 contadores superiores existentes (`Sistema / Protegidos / Destinos L/E`).
- **Adaptación recomendada en AEGIS:**
  - Mantener las fortalezas únicas de AEGIS (reloj dual UTC/Local, alerta SSD Garbage Collection, selector bilingüe ES/EN, pestañas Daubert y Multi-Hash), pero evolucionar la pestaña `topology` de `desktop/src/App.tsx` hacia un patrón **Master-Detail** (tabla densa de discos + panel inspector derecho con particiones, geometría, historial de rechazos del disco y verificación en vivo) y añadir el 4.º KPI **`ESCRITURAS RECHAZADAS`** alimentado desde `HashChainAuditLedger` / eventos del driver.
- **Viabilidad y riesgos:** Viabilidad alta, riesgo nulo (cambio puro de frontend React/Tailwind en `desktop/src/App.tsx` y `desktop/src/i18n/translations.ts`).

#### 6. Consolidar Autenticación Real en Unificación Daemon/GUI y Cierre Fail-Closed de Exposición Local
- **Qué hace bien `writeblocker.in`:** Protege el desbloqueo y desarmado con **contraseña del operador** establecida al armar el sistema (impidiendo que malware local o un tercero sin credenciales desbloquee un disco vía UI o API), y mantiene el portal web libre de cookies/trackers.
- **Brecha actual en AEGIS:**
  - `crates/aegis-daemon/src/main.rs` expone el servidor Axum en `127.0.0.1:17420` con `.layer(CorsLayer::permissive())` y **sin autenticación** en `POST /api/v1/devices/authorize-dest` ni `POST /api/v1/policy/auto-block` — cualquier proceso o página web local en el navegador podría invocar el daemon vía localhost si conoce el token de confirmación `AUTHORIZE-RW-<device_id>`.
  - Además, `desktop/src-tauri/src/lib.rs` ejecuta un `AegisForensicEngine` separado del proceso `aegis-daemon` (usando `<data_dir>/daemon`), mientras `App.tsx` hace polling cada 3s en lugar de usar el stream SSE `/api/v1/events`.
- **Adaptación recomendada en AEGIS:**
  - Eliminar `CorsLayer::permissive()`, restringir orígenes a Tauri (`tauri://localhost`, `http://localhost` según modo) y requerir un **Bearer Token efímero por sesión** (o credencial/PIN de perito configurada al iniciar) en todos los endpoints mutantes de `crates/aegis-daemon/src/main.rs`, unificando el motor entre Tauri y el daemon para aprovechar SSE en tiempo real y notificaciones del sistema operativo al conectar discos (como el toast de barra de tareas de FFWB).

---

### 5.3 Lo que AEGIS Debe **Evitar** de `writeblocker.in`

1. **Evitar dependencia de plataforma única (Windows-only):** AEGIS no debe abandonar Linux (`native/linux/blockdev_hal.cpp` + `deploy/linux/99-aegis-forensic-wb.rules`) ni la reparación pendiente de su HAL macOS (`native/macos/diskarb_hal.cpp`, actualmente stub `-4`). Al contrario, cerrar macOS (`DARegisterDiskMountApprovalCallback` + `MNT_RDONLY`) y mejorar Linux (desmontaje/remontaje RO + bloqueo de `SG_IO` vía LSM/eBPF o `udev` seguro que no afecte `sdb` si es disco del sistema) posiciona a AEGIS por encima de FFWB.
2. **Evitar opacidad probatoria y omisión de SSD Garbage Collection:** A diferencia de `writeblocker.in`, AEGIS nunca debe omitir el aviso pericial de SSD/NVMe Garbage Collection ni sacrificar su `HashChainAuditLedger` o sus Actas Daubert PDF/DOCX (`python-forensics/`).
3. **Evitar enlaces rotos o checksums sin publicar:** Si AEGIS publica sitio web o releases, nunca debe dejar `SHA256SUMS.txt` vacío o enlaces `404` como ocurre actualmente en `writeblocker.in`; debe conservar su pipeline de checksums y artefactos verificables en CI (`.github/workflows/release.yml`).

---

## 6. Roadmap Sugerido de Adopción para AEGIS (`v1.1.x` / `v2.0`)

| Fase | Cambio Propuesto | Archivos / Módulos de AEGIS Impactados | Esfuerzo / Viabilidad |
| :---: | :--- | :--- | :--- |
| **Fase 1 (Quick Wins UX & Seguridad Local)** | 1. Vista Master-Detail densa + KPI `Writes Refused` + notificación OS en hot-plug.<br>2. Corregir inconsistencia NVMe `0x06` (`command_classifier.cpp` vs `aegis_diskflt.c`).<br>3. Eliminar `CorsLayer::permissive()` y exigir Bearer Token/PIN en `aegis-daemon`. | `desktop/src/App.tsx`, `desktop/src/i18n/translations.ts`, `native/common/command_classifier.cpp`, `crates/aegis-daemon/src/main.rs` | Bajo · Alta viabilidad |
| **Fase 2 (Capacidades Físicas & Self-Test)** | 1. Añadir `hardware_identity` (`serial\|bytes`) y persistencia configurable en `trusted_devices.json`.<br>2. Añadir `verify_device_write_block` (*Self-Test* no destructivo sobre disco físico real).<br>3. Implementar lectura de alineación de sectores (`512n/512e/4Kn`), tabla de particiones RO, SMART RO y detección pasiva HPA/DCO. | `native/include/aegis_hal.h`, `native/windows/vds_ioctl_hal.cpp`, `native/linux/blockdev_hal.cpp`, `crates/aegis-core/src/{domain,ports,service,validation}/`, `crates/aegis-cli/src/main.rs` | Medio · Alta viabilidad |
| **Fase 3 (Kernel Enforcement Real)** | 1. Compilar `aegis_diskflt.sys` en CI con WDK, añadir detección de boot disk en kernel + IOCTL de política/estado desde `vds_ioctl_hal.cpp` y telemetría `DriverHealth` en UI.<br>2. Implementar hook `DiskArbitration` real en `native/macos/diskarb_hal.cpp` y endurecer `99-aegis-forensic-wb.rules` en Linux.<br>3. Corregir `RawBitstreamImager` para leer tamaño de dispositivos de bloque vía IOCTL (`BLKGETSIZE64` / `IOCTL_DISK_GET_LENGTH_INFO`). | `native/windows/kmdf_filter/*`, `native/CMakeLists.txt`, `.github/workflows/`, `native/macos/diskarb_hal.cpp`, `deploy/linux/99-aegis-forensic-wb.rules`, `crates/aegis-core/src/crypto/mod.rs` | Alto · Media-Alta viabilidad (firma WHQL/EV requerida para Secure Boot sin test-signing) |

---

## 7. Verificación de Integridad y Trazabilidad de Evidencia

- **Integridad del repositorio `/Users/aleco9/Documents/forense`:** No se modificó ni creó ningún archivo dentro del workspace del proyecto (`git status --porcelain` conserva exactamente el estado previo: únicamente el directorio preexistente `?? docs/09-mobiledit-whatsapp/`).
- **Evidencias generadas por `morluto/rea` y artefactos de respaldo (almacenados fuera del repositorio):**
  - `/Users/aleco9/.gemini/antigravity/scratch/teamwork_tmp/76f2fd8f-04bb-4f27-be37-1361fa244ff1/rea_evidence/home_scenario.json` (`ev_26f6a72d893445a4c9eeee1deab0b7612f6bccf30177a6cbbfd25c557d4f7c2b`)
  - `/Users/aleco9/.gemini/antigravity/scratch/teamwork_tmp/76f2fd8f-04bb-4f27-be37-1361fa244ff1/rea_evidence/privacy_scenario.json` (`ev_4bba33a2dee60d68a7609b19af9c931bfe16cd6f5920b95059ea07c8d4688fb7`)
  - `/Users/aleco9/.gemini/antigravity/scratch/teamwork_tmp/76f2fd8f-04bb-4f27-be37-1361fa244ff1/rea_evidence/fieldforensic_scenario.json` (`ev_b3b251a1c466bda4e67e60f4873448cd33c0d5852f148515c1aaab169b17f7de`)
  - `/Users/aleco9/.gemini/antigravity/scratch/teamwork_tmp/76f2fd8f-04bb-4f27-be37-1361fa244ff1/rea_evidence/cdp_inspect_page.json` (`ev_76ac4558db271b393c8e9d99ec572da7b6b62b2ad990ce47a3c97e0fffc4b67d`)
  - `/Users/aleco9/.gemini/antigravity/scratch/teamwork_tmp/76f2fd8f-04bb-4f27-be37-1361fa244ff1/rea_evidence/cdp_web_bundle.json` (`ev_5e1ef18aeccb477848c7e284a0f18a3792f7323f89051ed34ae3fa75ab0dde83`)
  - `/Users/aleco9/.gemini/antigravity/scratch/teamwork_tmp/76f2fd8f-04bb-4f27-be37-1361fa244ff1/rea_evidence/cdp_webmcp.json` (`ev_093189ea790cad01c0bec7c8a00a2169bc9845737be91e2679ded671fbbc30eb`)
  - `/Users/aleco9/.gemini/antigravity/scratch/teamwork_tmp/76f2fd8f-04bb-4f27-be37-1361fa244ff1/rea_evidence/export_scripts_result.json` (`ev_2a99da69db1ec5fb770e2d5af0b20a03ba303bae695d149725214c8d4204822e`)
  - `/Users/aleco9/.gemini/antigravity/scratch/teamwork_tmp/76f2fd8f-04bb-4f27-be37-1361fa244ff1/rea_evidence/js_analysis.json` (`ev_653001b1faf74c3afaf9d0e29be9da4e4f0cce3431502570de54801814cdb5cc`)
  - `/Users/aleco9/.gemini/antigravity/scratch/teamwork_tmp/76f2fd8f-04bb-4f27-be37-1361fa244ff1/rea_evidence/js_exposure.json` (`ev_a7054aa608391c86309604dd3ce50017a1f82b81309bc45aa1b4b7a30d989a40`)
  - `/Users/aleco9/.gemini/antigravity/scratch/teamwork_tmp/76f2fd8f-04bb-4f27-be37-1361fa244ff1/rea_evidence/app-screenshot.png` (`sha256: 6c695981e1999acf00b716bda73359caeee2018f1b016eb23e477ac92fbeff2a`)
