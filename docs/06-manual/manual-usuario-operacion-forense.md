# Manual de Usuario y Operación Forense — Aegis Forensic Write Blocker (v1.0.0)

**Versión del Documento:** 1.0.0  
**Producto:** `aegis-forensic-wb` (Consola DFIR, CLI `aegis-wb`, Daemon `aegis-daemon`, Filtro KMDF `aegis_diskflt` y Reportes `python-forensics`)  
**Estándares de Referencia:** NIST CFTT (*Computer Forensics Tool Testing*), ISO/IEC 27037, ISO/IEC 27041, Criterio Probatorio *Daubert*

---

## 1. Introducción, Alcance Pericial y Principios de Seguridad

**Aegis Forensic Write Blocker (`aegis-forensic-wb`)** es una suite multiplataforma de bloqueo de escritura por software diseñada para laboratorios de Informática Forense y Respuesta a Incidentes (**DFIR**). Su arquitectura combina:

1. **Capa Nativa HAL y Clasificador de Comandos (`C11 / C++20`):** Clasificador *Fail-Closed* alineado con **NIST CFTT** para protocolos **USB/SCSI**, **SATA/ATA** (incluido encapsulado **SAT** `0xA1` y `0x85`) y **NVMe** (Admin e I/O Command Sets), junto con adaptadores HAL para Windows (`Win32 IOCTLs` + controlador de filtro superior de disco **KMDF `aegis_diskflt`**), Linux (`ioctl BLKROSET` + `udev` + `sysfs`) y macOS (`IOKit` + `DiskArbitration`).
2. **Núcleo Forense Hexagonal (`Rust`):** Máquina de estados de protección de dispositivos (*Boot Disk Protection*), bitácora criptográfica inmutable encadenada por **SHA-256** (*append-only Hash Chain Audit Ledger*), verificador concurrente de una sola pasada **Multi-Hash** (`SHA-256 + BLAKE3 + MD5 + SHA-1`), adquisidor bitstream **Raw Imager** en modo solo lectura y validador empírico **Daubert** en 3 etapas sobre Medios Testigo Virtuales (*Empirical Witness Media*).
3. **Plano de Control y Consola DFIR:** Servicio local en loopback (`aegis-daemon` en `127.0.0.1:17420` con eventos SSE en tiempo real), binario CLI (`aegis-wb` con autodiagnóstico `doctor`) y aplicación de escritorio multiplataforma (`Tauri v2 + React`).
4. **Generación de Actas Periciales (`python-forensics`):** Generadores deterministas (`aegis-report` y `aegis-doc`) de informes judiciales PDF y DOCX.

### 1.1 Reglas de Oro de Seguridad Pericial

- **Política *Fail-Closed* por Defecto:** Todo código de operación (*opcode*) SCSI, ATA o NVMe desconocido, todo búfer `IOCTL` *pass-through* truncado o malformado y toda transferencia con bandera de salida hacia el dispositivo (*host-to-device data-out*) se bloquean automáticamente.
- **Protección del Disco de Arranque (*Boot Disk Protection*):** El motor `DeviceProtectionStateMachine` y el filtro KMDF (`is_boot_disk == 1`) impiden bloquear o alterar el volumen de sistema del equipo pericial.
- **Medios Testigo Virtuales Seguros:** Las pruebas `validate-daubert` y `aegis-wb doctor` jamás emiten escrituras ni comandos destructivos sobre discos físicos reales; todas las pruebas de mutación controlada se ejecutan exclusivamente contra medios testigo virtuales (`virt-usb-01`, `virt-sata-01`, `virt-nvme-01`).

> **ADVERTENCIA PERICIAL OBLIGATORIA — SSD / NVMe Autonomous Garbage Collection & HPA/DCO:** Ningún bloqueador de escritura por software (ni bloqueador por hardware que suministre alimentación eléctrica al medio) puede detener la Recolección de Basura (*Garbage Collection*) o nivelación de desgaste (*Wear-Leveling*) autónoma ejecutada por el firmware interno de una unidad SSD/NVMe energizada. Aegis intercepta y rechaza explícitamente los comandos `TRIM` (`ATA 0x06`), `UNMAP` (`SCSI 0x42`) y `Deallocate` (`NVMe 0x09`) emitidos por el sistema operativo huésped, y documenta esta limitación física en todas las actas periciales conforme a **NIST CFTT** e **ISO/IEC 27037**. Verifique siempre la existencia de áreas ocultas **HPA** (*Host Protected Area*) y **DCO** (*Device Configuration Overlay*) antes y después de la adquisición.

---

## 2. Instalación Multi-OS y Procedimientos de Bypass (Gatekeeper / SmartScreen)

Los instaladores oficiales de la versión **v1.0.0** se distribuyen mediante firma *ad-hoc* / binarios comunitarios sin certificado comercial EV (*Extended Validation*) ni notarización paga de Apple. Antes de instalar cualquier artefacto, verifique su integridad criptográfica contra el archivo `SHA256SUMS.txt` publicado en GitHub Release `v1.0.0`.

### 2.1 Resumen de Artefactos por Plataforma

| Plataforma | Arquitectura | Formato(s) de Instalación | Contenido Empaquetado |
| :--- | :--- | :--- | :--- |
| **Windows 10 / 11** | `x64` (`x86_64`) | `.exe` (NSIS Setup) y `.msi` (Windows Installer) | Consola GUI, `aegis-wb.exe`, `aegis-daemon.exe`, scripts `deploy/windows/` y `aegis_diskflt.inf` |
| **Windows 10 / 11** | `ARM64` (`aarch64`) | `.exe` (NSIS Setup) + binario `aegis-wb-windows-aarch64.exe` | Consola GUI ARM64 nativa, `aegis-wb.exe`, `aegis-daemon.exe` y recursos `deploy/windows/` |
| **macOS** | Apple Silicon (`arm64`) | `.dmg` y `.app.tar.gz` (firma ad-hoc `codesign -`) | `Aegis Forensic Write Blocker.app` + sidecars `aegis-wb`, `aegis-daemon` y `org.aegisforensics.wb.plist` |
| **macOS** | Intel (`x86_64`) | `.dmg` y `.app.tar.gz` (firma ad-hoc `codesign -`) | `Aegis Forensic Write Blocker.app` + sidecars `aegis-wb`, `aegis-daemon` y `org.aegisforensics.wb.plist` |
| **Linux (Debian/Ubuntu)** | `amd64` y `arm64` | `.deb` (paquete Debian con hooks `postinst`/`prerm`) | `/usr/bin/aegis-desktop`, `/usr/bin/aegis-wb`, `/usr/bin/aegis-daemon`, regla `udev`, unidad `systemd` |
| **Linux / macOS (Fuente)** | Multi-arch | `aegis-forensic-wb-1.0.0-source.tar.gz` + `scripts/install-from-source.sh` | Compilación integral nativa (`cmake`, `ctest`, `cargo`, `tauri` opcional) |

---

### 2.2 Instalación en Windows 10 y Windows 11 (`x64` y `ARM64`)

#### Paso 1: Verificación de Hash SHA-256

Abra una terminal de PowerShell en la carpeta de descargas y compare el resumen criptográfico:

```powershell
Get-FileHash -Path .\Aegis-Forensic-Write-Blocker-1.0.0-windows-x64-setup.exe -Algorithm SHA256
Get-Content .\SHA256SUMS.txt | Select-String "windows"
```

#### Paso 2: Bypass Obligatorio de Microsoft Defender SmartScreen

Al ejecutar instaladores NSIS/MSI sin firma comercial Authenticode EV, Windows presenta la alerta *"Windows protegió su PC"* (*Windows protected your PC*). Utilice uno de los dos procedimientos siguientes tras confirmar que el hash SHA-256 coincide con `SHA256SUMS.txt`:

1. **Vía Interfaz Gráfica (SmartScreen GUI):**
   - Haga clic en el enlace **Más información** (*More info*).
   - Verifique que el nombre de archivo corresponda al paquete validado y pulse el botón **Ejecutar de todas formas** (*Run anyway*).
2. **Vía PowerShell (Eliminación de marca `Zone.Identifier` antes de ejecutar):**
   ```powershell
   Unblock-File -Path .\Aegis-Forensic-Write-Blocker-1.0.0-windows-x64-setup.exe
   Unblock-File -Path .\Aegis-Forensic-Write-Blocker-1.0.0-windows-x64.msi
   ```

#### Paso 3: Instalación (Interactiva o Silenciosa)

- **Instalador NSIS (`.exe`, x64 o ARM64):** Ejecute el asistente gráfico o utilice el modo silencioso para despliegue por lotes en estaciones de laboratorio:
  ```powershell
  .\Aegis-Forensic-Write-Blocker-1.0.0-windows-x64-setup.exe /S
  ```
  El instalador NSIS por usuario instala los binarios en `$env:LOCALAPPDATA\Aegis Forensic Write Blocker\`. Para desinstalar silenciosamente ejecute `"$env:LOCALAPPDATA\Aegis Forensic Write Blocker\uninstall.exe" /S`.
- **Instalador MSI (`.msi`, x64):**
  ```powershell
  msiexec /i .\Aegis-Forensic-Write-Blocker-1.0.0-windows-x64.msi /passive
  ```

#### Paso 4: Endurecimiento de Estación Forense y Filtro KMDF (Opcional / Administrador)

Ejecute PowerShell **como Administrador** para deshabilitar el automontaje de Windows, limpiar puntos de montaje residuales y activar `StorageDevicePolicies\WriteProtect = 1`:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\deploy\windows\install-driver-testsign.ps1
```

> **Uso en Laboratorio del Filtro KMDF (`aegis_diskflt`):** Para pruebas de laboratorio del controlador de filtro superior de disco en Windows sin firma WHQL de producción, puede habilitar *Test-Signing* y registrar el archivo `.inf`:
> `.\deploy\windows\install-driver-testsign.ps1 -EnableTestSigning -InstallFilterDriver`
> Requiere reinicio del sistema operativo.

#### Paso 5: Verificación de Autodiagnóstico Post-Instalación

```powershell
& "$env:LOCALAPPDATA\Aegis Forensic Write Blocker\aegis-wb.exe" doctor --format text
```

---

### 2.3 Instalación en macOS (Apple Silicon `arm64` e Intel `x86_64`)

#### Paso 1: Verificación de Hash SHA-256 y Montaje de Imagen `.dmg`

```bash
shasum -a 256 -c SHA256SUMS.txt --ignore-missing
hdiutil attach ./Aegis-Forensic-Write-Blocker-1.0.0-macos-arm64.dmg
cp -R "/Volumes/Aegis Forensic Write Blocker/Aegis Forensic Write Blocker.app" /Applications/
hdiutil detach "/Volumes/Aegis Forensic Write Blocker"
```

*(En equipos Mac con procesador Intel sustituya `macos-arm64` por `macos-x64`.)*

#### Paso 2: Bypass Obligatorio de Apple Gatekeeper (Binarios Ad-Hoc)

Dado que el paquete `.app` utiliza firma criptográfica local *ad-hoc* (`codesign --force --deep --sign -`), macOS bloqueará el primer lanzamiento indicando que no puede verificar el desarrollador o que el archivo proviene de Internet. Aplique uno de los siguientes métodos tras verificar el hash SHA-256:

1. **Vía Terminal (Método Recomendado y Determinista):**
   Elimine el atributo extendido de cuarentena de todo el paquete `.app`:
   ```bash
   xattr -dr com.apple.quarantine "/Applications/Aegis Forensic Write Blocker.app"
   ```
   Verifique la integridad de la firma ad-hoc antes de iniciar la consola:
   ```bash
   codesign --verify --deep --strict --verbose=2 "/Applications/Aegis Forensic Write Blocker.app"
   ```
2. **Vía Ajustes del Sistema (Interfaz Gráfica):**
   - Intente abrir `Aegis Forensic Write Blocker.app` desde `/Applications/` y cierre el aviso de Gatekeeper haciendo clic en **OK** / **Listo**.
   - Abra **Ajustes del sistema** (*System Settings*) -> **Privacidad y seguridad** (*Privacy & Security*).
   - Desplácese a la sección **Seguridad** y pulse **Abrir igualmente** (*Open Anyway*) junto al mensaje de `Aegis Forensic Write Blocker`.
   - Autentíquese con Touch ID o contraseña de administrador y confirme **Abrir**.

#### Paso 3: Verificación de CLI Sidecar y LaunchDaemon (Opcional)

```bash
"/Applications/Aegis Forensic Write Blocker.app/Contents/MacOS/aegis-wb" doctor --format text
```

Para ejecutar `aegis-daemon` de forma persistente en segundo plano como servicio del sistema (requiere privilegios de superusuario):

```bash
sudo cp deploy/macos/org.aegisforensics.wb.plist /Library/LaunchDaemons/
sudo launchctl load -w /Library/LaunchDaemons/org.aegisforensics.wb.plist
```

---

### 2.4 Instalación en Linux (`.deb` `amd64`/`arm64` y Compilación desde Fuente)

#### Opción A: Paquete `.deb` (Ubuntu 22.04/24.04, Debian 12+, CAINE)

```bash
shasum -a 256 -c SHA256SUMS.txt --ignore-missing
sudo dpkg -i ./Aegis-Forensic-Write-Blocker-1.0.0-linux-amd64.deb
# En caso de faltar dependencias de WebKitGTK/GTK3:
sudo apt-get update && sudo apt-get install -f -y
```

*(En servidores o estaciones ARM64 utilice el paquete `linux-arm64.deb`.)*

El paquete `.deb` ejecuta un hook `postinst` no destructivo (`|| true` en entornos sin `systemd` activo como contenedores) que instala:
- Binarios principales: `/usr/bin/aegis-desktop`, `/usr/bin/aegis-wb` y `/usr/bin/aegis-daemon` (con enlace simbólico opcional `/usr/local/bin/aegis-daemon` si no existe conflicto).
- Regla de bloqueo automático en kernel: `/etc/udev/rules.d/99-aegis-forensic-wb.rules` (ejecuta `udevadm control --reload-rules`).
- Unidad de servicio endurecida: `/lib/systemd/system/aegis-wb-daemon.service`.

Para verificar e iniciar el servicio en estaciones Linux:

```bash
aegis-wb doctor --format text
sudo systemctl enable --now aegis-wb-daemon
```

Para desinstalar limpiamente conservando integridad del sistema:

```bash
sudo dpkg -r aegis-forensic-write-blocker
```

#### Opción B: Compilación e Instalación desde Código Fuente (`scripts/install-from-source.sh`)

Para distribuciones basadas en RPM/Arch, entornos endurecidos o auditoría reproducible desde código fuente (`aegis-forensic-wb-1.0.0-source.tar.gz`):

```bash
tar -xzf aegis-forensic-wb-1.0.0-source.tar.gz
cd aegis-forensic-wb-1.0.0
# Instalación estándar (HAL C++20 + CTest + Rust CLI/Daemon + reglas udev/systemd + doctor):
sudo bash scripts/install-from-source.sh

# Instalación incluyendo compilación de la Consola de Escritorio Tauri (--with-desktop):
sudo bash scripts/install-from-source.sh --with-desktop --prefix /usr/local
```

El script valida herramientas (`cmake`, compilador C++20, `cargo`), ejecuta las pruebas unitarias nativas (`ctest`), compila `aegis-wb` y `aegis-daemon` en modo `--release`, copia las reglas de plataforma y ejecuta `aegis-wb doctor` al finalizar.

---

## 3. Uso Paso a Paso de la Consola de Operaciones DFIR (GUI)

Al iniciar **Aegis Forensic Write Blocker**, el proceso Tauri verifica la conectividad con `127.0.0.1:17420`. Si el daemon no se encuentra activo, la consola inicia automáticamente el sidecar `aegis-daemon` embebido asignándole un directorio de estado aislado (`<data_dir>/daemon`) para evitar colisiones de escritura sobre la bitácora SHA-256, y finaliza el proceso hijo de forma ordenada al cerrar la ventana o salir desde la bandeja del sistema (*System Tray*).

### 3.1 Barra de Control Superior y Controles Globales

1. **Reloj Dual Forense (`UTC` y `LOC`):** Muestra la hora **UTC** sincronizada (formato ISO-8601) y la hora local del equipo pericial en tiempo real. Toda evidencia y bitácora registra ambos sellos temporales.
2. **Insignia de Integridad de Cadena SHA-256:**
   - **Verde (`Cadena SHA-256 Íntegra`):** Todos los registros de `audit_ledger.jsonl` verifican su enlace criptográfico `prev_hash -> entry_hash`.
   - **Rojo pulsante (`ALERTA: Cadena Comprometida`):** Se ha detectado alteración o truncamiento en el registro de auditoría. Detenga la pericia y preserve la bitácora.
3. **Selector de Idioma (`ES / EN`):** Alterna instantáneamente la interfaz entre Español judicial (por defecto) e Inglés técnico.
4. **Perfil de Perito / Expediente (`Perito / Expediente`):** Antes de iniciar una adquisición, complete el formulario modal con:
   - Nombre completo del perito (`examiner_name`)
   - Matrícula o licencia profesional (`badge_or_license`)
   - Laboratorio u organismo (`laboratory`)
   - Número de expediente o causa judicial (`case_number`)
   - Identificador del indicio (`evidence_item_id`)
5. **Controles Globales de Protección:**
   - **Auto-Bloquear Nuevos Dispositivos:** Mantiene activa la política preventiva de bloqueo automático al conectar nuevos medios externos.
   - **Bloquear Todo Medio Externo:** Botón de emergencia que fuerza el estado `PROTEGIDO (SOLO LECTURA)` sobre todos los medios externos no confiables.
   - **Actualizar Topología:** Re-escanea buses físicos del SO y medios testigo virtuales.

### 3.2 Pestaña 1 — Topología de Almacenamiento

Permite filtrar por tipo de bus (`Todos`, `USB`, `SATA`, `NVMe`, `VIRTUAL`). Cada tarjeta de dispositivo exhibe:
- Identificador, modelo, ruta de nodo (`/dev/...`, `\\.\PhysicalDrive...` o ruta virtual), tamaño formateado y presencia de áreas **HPA/DCO** o naturaleza **SSD/NVMe**.
- **Insignias de Estado:**
  - `PROTEGIDO (SOLO LECTURA)`: Todas las escrituras, formateos y comandos TRIM/UNMAP están bloqueados.
  - `DESTINO AUTORIZADO (L/E)`: Medio habilitado exclusivamente para recibir la imagen forense adquirida.
  - `DISCO DE SISTEMA CONFIABLE`: Disco de arranque protegido contra auto-bloqueo accidental.
  - `CUARENTENA`: Dispositivo aislado por política de seguridad.
- **Acciones por Dispositivo:**
  - **Bloquear Escritura (RO):** Aplica protección inmediata de solo lectura.
  - **Simular Intento de Escritura:** Envía un comando de prueba seguro (`SCSI WRITE(10)` en medios virtuales o evaluación de clasificador) para confirmar que aparece registrado en la Bitácora de Rechazos.
  - **Autorizar Destino (L/E):** Abre el modal de **Doble Confirmación Pericial**. Exige dos validaciones explícitas:
    1. Una **Justificación Forense Obligatoria** de al menos 8 caracteres (ejemplo: `"Disco destino limpio para imagen del indicio IND-001"`).
    2. El **Token de Confirmación Exacto** generado para el dispositivo: `AUTHORIZE-RW-<device_id>`.
    *Advertencia probatoria: Nunca autorice un medio de evidencia original como destino L/E.*

### 3.3 Pestaña 2 — Bitácora de Rechazos

Presenta el flujo cronológico en vivo (*Server-Sent Events*) de cada evento registrado en la cadena hash: bloqueos de comandos mutantes (con protocolo, opcode hexadecimal, explicación forense en lenguaje llano y proceso emisor), autorizaciones de destino y resultados Daubert. Cada registro muestra su secuencia y huella SHA-256 abreviada.

### 3.4 Pestaña 3 — Validación Daubert / NIST CFTT

Ejecuta el asistente empírico en 3 etapas sobre el medio testigo virtual (`virt-usb-01`), verificando que el **100% (16/16)** de los vectores de ataque (`SCSI`, `ATA/HPA/DCO`, `NVMe`, `LBA 0`) son rechazados y que los hashes Pre-Prueba vs Post-Prueba coinciden bit a bit. Desde esta pestaña puede exportar el informe en **JSON** (`Exportar JSON`) y generar el Acta Judicial en PDF/DOCX mediante `aegis-report`.

### 3.5 Pestaña 4 — Multi-Hash e Imagen Raw

- **Verificador Multi-Hash Concurrente:** Ingrese la ruta de un archivo o imagen forense y pulse **Calcular Multi-Hash** para obtener en una sola lectura secuencial los cuatro resúmenes criptográficos (`SHA-256`, `BLAKE3`, `MD5` y `SHA-1`).
- **Adquisidor Raw (Solo Lectura):** Especifique la ruta de origen (`source`), el archivo destino (`.dd`/`.raw`) y el tamaño de sector (por defecto `512` bytes) para realizar una copia bitstream sector a sector con verificación automática post-adquisición.

---

## 4. Referencia de Línea de Comandos (`aegis-wb`) y API Daemon (`aegis-daemon`)

### 4.1 Opciones Globales y Subcomandos de `aegis-wb`

Opción global aplicable a todos los subcomandos: `--data-dir <RUTA>` (o variable de entorno `AEGIS_DATA_DIR`).

| Subcomando | Parámetros Principales | Descripción y Uso |
| :--- | :--- | :--- |
| `doctor` | `[--format json\|text]` `[--json]` `[--text]` `[--strict]` | Ejecuta 7 chequeos de autodiagnóstico estrictamente *read-only* sobre HAL FFI, enumeración, `data_dir`, cadena hash, capa de bloqueo del SO, daemon/sidecars y puente `aegis-report`. |
| `status` | *(sin argumentos)* | Devuelve el estado general del motor, perfil del perito e integridad de la cadena SHA-256 en JSON. |
| `scan` | *(sin argumentos)* | Enumera discos físicos del sistema operativo y medios testigo virtuales. |
| `block` | `--device-id <ID>` | Fuerza el estado `WriteBlocked` (Solo Lectura) sobre el dispositivo indicado. |
| `authorize-dest` | `--device-id <ID> --justification <TXT> --token <TKN>` | Autoriza un disco destino L/E tras validar justificación (>= 8 caracteres) y token `AUTHORIZE-RW-<ID>`. |
| `inspect-cmd` | `--protocol <SCSI\|ATA\|NVME> --opcode <HEX\|DEC> [--device-id <ID>] [--sub-opcode <HEX\|DEC>] [--process <NOM>]` | Clasifica e inspecciona un comando mediante el motor C++20 NIST CFTT y registra rechazos en la bitácora. |
| `validate-daubert` | `[--out <RUTA_JSON>]` | Ejecuta las 3 etapas de validación empírica Daubert sobre medio testigo virtual. |
| `hash` | `--path <ARCHIVO>` | Calcula `SHA-256`, `BLAKE3`, `MD5` y `SHA-1` en una sola pasada. |
| `acquire-raw` | `--source <ORIGEN> --destination <DESTINO> [--sector-size 512]` | Adquiere una imagen bitstream raw en modo solo lectura verificando igualdad hash origen-destino. |
| `audit-verify` | *(sin argumentos)* | Recalcula y verifica toda la cadena SHA-256 de `audit_ledger.jsonl`. |
| `export-log` | `[--out <RUTA_JSON>]` | Exporta la bitácora completa de auditoría junto con su estado de validez criptográfica. |

#### Códigos de Salida y Chequeos de `aegis-wb doctor`

`aegis-wb doctor` está diseñado para integrarse en scripts de verificación previa a pericias (*pre-flight checks*) y pipelines CI/QA:
- **Código de salida `0`:** Todos los chequeos en `PASS` (o presencia de `WARN` sin el flag `--strict`).
- **Código de salida `1`:** Al menos un chequeo crítico en `FAIL` (por ejemplo, `data_dir` no escribible, fallo del clasificador FFI o cadena hash corrupta).
- **Código de salida `2`:** Al menos un chequeo en `WARN` cuando se invoca con `--strict`.

Los 7 chequeos ejecutados son: `native_hal_ffi`, `storage_enumeration`, `data_dir_and_policy`, `audit_ledger_integrity`, `os_write_block_layer`, `daemon_and_sidecars` y `forensic_reporting_bridge`.

### 4.2 API HTTP/JSON y SSE de `aegis-daemon` (`127.0.0.1:17420`)

Variables de entorno: `AEGIS_BIND_ADDR` (por defecto `127.0.0.1:17420`) y `AEGIS_DATA_DIR`.

| Método y Ruta | Cuerpo / Respuesta | Propósito |
| :--- | :--- | :--- |
| `GET /api/v1/status` | JSON `EngineStatus` | Estado global, versión e integridad SHA-256. |
| `GET /api/v1/doctor` | JSON `DoctorReport` | Ejecuta y retorna el informe estructurado de autodiagnóstico. |
| `GET /api/v1/devices` | JSON `StorageDevice[]` | Lista dispositivos físicos y virtuales detectados. |
| `POST /api/v1/devices/block` | `{"device_id":"..."}` | Activa bloqueo de solo lectura en el dispositivo. |
| `POST /api/v1/devices/authorize-dest` | `{"device_id":"...","justification":"...","confirmation_token":"..."}` | Autoriza destino L/E con doble confirmación. |
| `POST /api/v1/devices/block-all` | `{}` -> `{"blocked_count": N}` | Bloquea todos los medios externos no confiables. |
| `POST /api/v1/policy/auto-block` | `{"enabled": true\|false}` | Configura auto-bloqueo de nuevos dispositivos. |
| `POST /api/v1/examiner` | JSON `ExaminerProfile` | Actualiza los datos del perito y expediente. |
| `POST /api/v1/inspect` | `{"device_id":"...","protocol":"SCSI","opcode":42}` | Evalúa un comando SCSI/ATA/NVMe vía FFI. |
| `POST /api/v1/validate/daubert` | `{}` -> JSON `DaubertValidationReport` | Ejecuta validación Daubert en 3 etapas. |
| `GET /api/v1/audit` | `{"chain_valid":bool,"count":N,"entries":[...]}` | Recupera la bitácora completa y su verificación. |
| `GET /api/v1/events` | `text/event-stream` (`event: forensic_event`) | Suscripción SSE en tiempo real a eventos forenses. |

Ejemplo de consulta y suscripción desde terminal:

```bash
curl -s http://127.0.0.1:17420/api/v1/doctor | python3 -m json.tool
curl -N http://127.0.0.1:17420/api/v1/events
```

### 4.3 Generadores de Documentación y Actas (`python-forensics`)

- **Actas Judiciales (`aegis-report`):**
  ```bash
  cd python-forensics
  uv run aegis-report --kind daubert --input ../daubert.json --out-dir ../actas --lang es
  uv run aegis-report --kind audit   --input ../audit.json   --out-dir ../actas --lang es
  ```
- **Constructor de Documentos Markdown (`aegis-doc`):**
  ```bash
  cd python-forensics
  uv run aegis-doc --input ../docs/06-manual/manual-usuario-operacion-forense.md \
    --pdf ../out/manual.pdf --docx ../out/manual.docx --version 1.0.0
  ```

---

## 5. Flujo de Trabajo Judicial (Daubert / NIST CFTT / ISO 27037 / ISO 27041)

Siga este protocolo estandarizado para garantizar la admisibilidad probatoria ante tribunales bajo el estándar **Daubert** y las normas **ISO/IEC 27037** e **ISO/IEC 27041**:

1. **Fase 1 — Preparación y Verificación Pre-Pericia (`aegis-wb doctor`):**
   - Defina un directorio de caso aislado (`export AEGIS_DATA_DIR=/cases/EXP-2026-0042`).
   - Ejecute `aegis-wb doctor --format text` y conserve el archivo JSON (`aegis-wb doctor --format json > preflight_doctor.json`) para documentar el estado saludable del clasificador HAL y de las reglas de bloqueo del sistema operativo.
2. **Fase 2 — Validación Empírica Pre-Adquisición (`validate-daubert`):**
   - Antes de conectar el medio de evidencia físico, ejecute la validación en 3 etapas sobre el medio testigo virtual:
     ```bash
     aegis-wb --data-dir "$AEGIS_DATA_DIR" validate-daubert --out "$AEGIS_DATA_DIR/daubert_pre.json"
     ```
   - Confirme `overall_passed: true`, `bit_for_bit_identical: true` y `16/16` vectores bloqueados (`SCSI WRITE`, `UNMAP`, `FORMAT UNIT`, `ATA WRITE/TRIM/HPA/DCO`, `NVMe WRITE/WRITE ZEROES/DEALLOCATE/FORMAT/SANITIZE`, `LBA 0`).
3. **Fase 3 — Conexión Segura y Verificación de Estado Solo Lectura:**
   - Verifique en la Consola DFIR o mediante `aegis-wb scan` que el medio de evidencia aparece en estado `PROTEGIDO (SOLO LECTURA)` y nunca fue montado en lectura/escritura por el SO.
   - Si conecta un disco destino limpio para almacenar la imagen forense, autorícelo únicamente mediante doble confirmación (`authorize-dest`) registrando su justificación forense.
4. **Fase 4 — Adquisición Bitstream y Multi-Hash Concurrente:**
   - Ejecute la adquisición en modo solo lectura (`acquire-raw` o pestaña *Multi-Hash e Imagen Raw*).
   - Registre simultáneamente los resúmenes **SHA-256**, **BLAKE3**, **MD5** y **SHA-1** de la evidencia y de la imagen adquirida, confirmando `verified_match: true`.
5. **Fase 5 — Validación Post-Adquisición y Cierre de Cadena de Custodia:**
   - Verifique la integridad inmutable de la bitácora: `aegis-wb --data-dir "$AEGIS_DATA_DIR" audit-verify`.
   - Exporte la bitácora completa: `aegis-wb --data-dir "$AEGIS_DATA_DIR" export-log --out "$AEGIS_DATA_DIR/audit_final.json"`.
   - Emita el Acta de Validación Empírica y la Bitácora de Cadena de Custodia en PDF y DOCX con `aegis-report`, verificando que la cláusula de divulgación **SSD/NVMe Garbage Collection & HPA/DCO** conste en el expediente.

---

## 6. Operación Portátil USB "To Go" (Live Linux y WinFE)

### 6.1 Perfil Live Linux "To Go" (CAINE / Debian Live)

Permite llevar el bloqueador en una unidad USB booteable para adquisiciones en campo (*triage* y clonación in situ sin extraer discos cuando el protocolo lo requiera):

```bash
bash deploy/to-go/build-live-linux-togo.sh ./dist/aegis-linux-togo
```

El paquete portátil incluye `aegis-wb`, `aegis-daemon`, las reglas `udev` (`99-aegis-forensic-wb.rules`), la unidad `systemd` y el script `activate-forensic-ro.sh`. En el sistema Live arrancado, ejecute antes de conectar cualquier disco de evidencia:

```bash
cd aegis-linux-togo
sudo ./activate-forensic-ro.sh
./bin/aegis-wb doctor --format text
```

### 6.2 Perfil WinFE "To Go" (Windows Forensic Environment)

Para arranques forenses basados en WinPE / WinFE donde el Registro de Windows debe mantener todos los discos físicos fuera de línea por defecto (`SAN Policy = 4 / OfflineAll`):

```powershell
.\deploy\to-go\winfe-togo-setup.ps1 -TargetDir .\dist\aegis-winfe-togo
```

En el entorno WinFE objetivo, ejecute `start-aegis-winfe.cmd`, el cual invoca `diskpart.exe` con `san policy=offlineall`, `automount disable`, `automount scrub` y ejecuta inmediatamente `bin\aegis-wb.exe validate-daubert` para certificar el estado del bloqueador antes de la toma de imagen.

---

## 7. Resolución de Problemas (Troubleshooting)

| Síntoma / Código de Diagnóstico | Causa Probable | Solución Recomendada |
| :--- | :--- | :--- |
| **macOS indica *"No se puede abrir porque no se puede verificar el desarrollador"*** | Atributo `com.apple.quarantine` activo sobre binario ad-hoc. | Ejecute `xattr -dr com.apple.quarantine "/Applications/Aegis Forensic Write Blocker.app"` o autorice en *Ajustes del sistema -> Privacidad y seguridad -> Abrir igualmente*. |
| **Windows SmartScreen bloquea el instalador `.exe` o `.msi`** | Ausencia de certificado comercial EV en artefacto comunitario. | Verifique el hash en `SHA256SUMS.txt`, luego pulse *Más información -> Ejecutar de todas formas* o ejecute `Unblock-File -Path <archivo>`. |
| **`aegis-wb doctor` reporta `os_write_block_layer: WARN`** | Reglas `udev`, `LaunchDaemon` o `WriteProtect` no instaladas, o ejecución sin privilegios de administrador/root. | Siga la remediación indicada en `remediation_es` (por ejemplo, `sudo cp deploy/linux/99-aegis-forensic-wb.rules /etc/udev/rules.d/` o `install-driver-testsign.ps1`). |
| **`aegis-wb doctor` sale con código `1` (`data_dir_and_policy: FAIL`)** | El directorio `--data-dir` (o `/tmp/aegis-forensic-wb`) es de solo lectura en un medio Live. | Especifique un directorio escribible en RAM/tmpfs o USB de trabajo: `aegis-wb --data-dir /tmp/aegis-case doctor`. |
| **La Consola GUI no conecta con `aegis-daemon` o puerto `17420` ocupado** | Otra instancia previa de `aegis-daemon` está escuchando en `127.0.0.1:17420`. | Verifique con `lsof -i :17420` (macOS/Linux) o `netstat -ano \| findstr 17420` (Windows) o configure `AEGIS_BIND_ADDR=127.0.0.1:17421`. |
| **Error de librerías compartidas al abrir GUI en Linux (`libwebkit2gtk-4.1`)** | Instalación manual de binario sin resolver dependencias gráficas GTK3/WebKitGTK. | Ejecute `sudo apt-get install -f -y` tras `dpkg -i`, o instale `libwebkit2gtk-4.1-0` y `libgtk-3-0`. |
| **`audit_ledger_integrity: FAIL` o alerta roja en Consola** | Edición manual, truncamiento o corrupción en `audit_ledger.jsonl`, o dos instancias compartiendo el mismo `data_dir`. | Nunca apunte dos instancias simultáneas al mismo `data_dir`. La Consola GUI aísla automáticamente el daemon en `<data_dir>/daemon`. Conserve el archivo original y genere una nueva bitácora limpia en otro expediente. |

---

## 8. Glosario Técnico Bilingüe (ES / EN)

| Término en Español | Término Técnico en Inglés | Definición Pericial |
| :--- | :--- | :--- |
| **Bloqueador de Escritura por Software** | *Software Write Blocker (SWB)* | Mecanismo implementado a nivel de controlador de kernel, HAL o sistema operativo que intercepta y rechaza operaciones de escritura hacia un medio de almacenamiento bajo custodia. |
| **Política de Fallo Cerrado** | *Fail-Closed Policy* | Diseño de seguridad por el cual cualquier comando desconocido, ambiguo o búfer IOCTL malformado es rechazado automáticamente para preservar la integridad de la evidencia. |
| **Medio Testigo Empírico** | *Empirical Witness Media* | Dispositivo o imagen virtual determinista empleada para someter a prueba comandos mutantes antes y después de una pericia sin arriesgar discos físicos reales. |
| **Cadena Hash Append-Only** | *Append-Only Hash Chain Ledger* | Registro secuencial de auditoría donde cada entrada incorpora el hash SHA-256 de la entrada anterior (`prev_hash`), haciendo detectable cualquier manipulación retroactiva. |
| **Adquisición Bitstream (Bit a Bit)** | *Raw Bitstream Acquisition* | Copia exacta sector por sector desde el LBA 0 hasta el último sector visible de un dispositivo, verificada criptográficamente mediante Multi-Hash. |
| **Recolección de Basura Autónoma** | *Autonomous Garbage Collection (GC)* | Proceso interno del controlador NAND Flash de unidades SSD/NVMe energizadas que reorganiza y borra páginas inválidas de forma independiente del sistema operativo huésped. |
| **Área Protegida del Host / Superposición** | *HPA (Host Protected Area) / DCO (Device Configuration Overlay)* | Regiones ocultas del disco definidas por comandos ATA (`SET MAX`, `DCO SET`) que reducen el tamaño reportado al SO; deben detectarse para evitar adquisiciones incompletas. |
| **Encapsulado SAT** | *SCSI / ATA Translation (SAT)* | Protocolo estándar (`0xA1` ATA PASS-THROUGH 12 y `0x85` ATA PASS-THROUGH 16) que encapsula comandos ATA dentro de CDBs SCSI en puentes USB-SATA; Aegis los desenvuelve e inspecciona. |
| **Validación *Daubert* / NIST CFTT** | *Daubert Standard / NIST CFTT* | Criterios científicos y metodológicos de admisibilidad probatoria judicial basados en pruebas empíricas reproducibles, tasa de error conocida y revisión por pares. |
| **Firma Ad-Hoc / Cuarentena** | *Ad-Hoc Codesign / Quarantine (`com.apple.quarantine`)* | Firma criptográfica local sin autoridad certificadora comercial y atributo de seguridad de macOS Gatekeeper que requiere liberación explícita del perito tras verificar el SHA-256. |
