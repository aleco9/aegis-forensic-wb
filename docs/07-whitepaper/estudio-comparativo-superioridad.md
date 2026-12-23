# Estudio Técnico, Económico y Probatorio de Superioridad Comparativa — Aegis Forensic Write Blocker (v1.0.0)

**Versión:** 1.0.0  
**Tipo de Documento:** Whitepaper Técnico-Pericial y Análisis TCO  
**Estándares Evaluados:** Daubert Standard, NIST CFTT (*Computer Forensics Tool Testing*), ISO/IEC 27037, ISO/IEC 27041

---

## Resumen Ejecutivo

La adquisición forense moderna enfrenta tres presiones simultáneas: el crecimiento exponencial de unidades **NVMe PCIe Gen4/Gen5** y **ARM64**, el costo de capital (*CapEx*) de los puentes de hardware propietarios y la exigencia judicial creciente de **transparencia algorítmica** bajo el estándar **Daubert** y las normas **ISO/IEC 27037** e **ISO/IEC 27041**.

**Aegis Forensic Write Blocker (`aegis-forensic-wb` v1.0.0)** propone una arquitectura abierta (*MIT OR Apache-2.0*), multiplataforma (**Windows 10/11 x64 & ARM64**, **macOS Intel & Apple Silicon**, **Linux `amd64` & `arm64`**) y políglota (**C/C++20 HAL + KMDF**, **Rust Hexagonal**, **Tauri v2**, **Python ReportLab/DOCX**) que supera las limitaciones de las soluciones solo de registro (*Thumbscrew*), los entornos Linux genéricos (*CAINE / PALADIN*), las suites comerciales cerradas (*ForensicSoft SAFE Block*, *Sherlock Forensics Pro*) y, en escenarios de software y TCO, ofrece ventajas determinantes de auditabilidad y velocidad frente a los bloqueadores por hardware (*Tableau T8u / T35u / T7u*).

---

## 1. Soluciones Comparadas y Metodología de Evaluación

El presente estudio evalúa seis plataformas representativas del estado del arte en bloqueo de escritura forense:

1. **Aegis Forensic Write Blocker (`aegis-forensic-wb` v1.0.0):** Suite abierta multi-OS con clasificador *Fail-Closed* SCSI/ATA/NVMe, filtro superior KMDF con inspección profunda de búferes `IOCTL` *pass-through*, bitácora SHA-256 *append-only*, medios testigo virtuales y actas judiciales automatizadas.
2. **ForensicSoft SAFE Block:** Bloqueador de escritura por software comercial de código cerrado exclusivo para Microsoft Windows, ampliamente utilizado en laboratorios clásicos.
3. **Sherlock Forensics Pro:** Suite comercial de bloqueo por software para Windows orientada a estaciones DFIR con interfaz unificada de control de puertos.
4. **Thumbscrew / Windows Registry (`WriteProtect`):** Técnica clásica basada exclusivamente en modificar `HKLM\SYSTEM\CurrentControlSet\Control\StorageDevicePolicies\WriteProtect = 1` en el Registro de Windows.
5. **CAINE / PALADIN:** Distribuciones Linux Forenses Live basadas en políticas `udev` / `hdparm` / montaje de solo lectura a nivel de bloque del kernel Linux.
6. **Tableau Hardware Write Blockers (T8u USB 3.0, T35u USB/SATA/SAS, T7u PCIe/NVMe):** Puentes electrónicos físicos dedicados que interponen un controlador puente con firmware propietario entre la evidencia y el equipo pericial.

La evaluación se estructura en tres ejes ponderados: **(A) Arquitectura Técnica y Superficie de Bloqueo**, **(B) Análisis Económico y Costo Total de Propiedad (TCO)** y **(C) Admisibilidad Judicial (Daubert, NIST CFTT, ISO/IEC 27037 / 27041 y Transparencia SSD GC)**.

---

## 2. Evaluación de Arquitectura Técnica (*Technical Architecture*)

### 2.1 Profundidad de Inspección de Protocolos y Defensa contra Evasión

Una vulnerabilidad histórica en los bloqueadores por software simplificados radica en interceptar únicamente escrituras de sistema de archivos o `IRP_MJ_WRITE`, dejando abiertos canales *pass-through* de bajo nivel mediante los cuales aplicaciones o controladores pueden enviar comandos SCSI, ATA o NVMe directamente al controlador de almacenamiento.

- **Limitación de Thumbscrew / Registro (`WriteProtect`):** La clave `StorageDevicePolicies\WriteProtect` actúa únicamente sobre la pila estándar de montaje USBSTOR/volumen en Windows. No bloquea buses SATA/NVMe internos ni inspecta comandos `IOCTL_SCSI_PASS_THROUGH`, `IOCTL_ATA_PASS_THROUGH`, `IOCTL_STORAGE_PROTOCOL_COMMAND`, ni llamadas de formato/particionado de bajo nivel. Además, su modificación puede ser revertida silenciosamente o ignorada por actualizaciones del SO o dispositivos UASP/NVMe.
- **Limitación de CAINE / PALADIN (`udev`-only):** Aunque el bloqueo mediante reglas `udev` y `blockdev --setro` protege eficazmente contra montajes de lectura/escritura del sistema de archivos en Linux, carece de un motor transversal de clasificación de comandos *pass-through* con bitácora criptográfica encadenada por SHA-256, carece de soporte nativo para Windows/macOS y no incluye un módulo integrado de autodiagnóstico empírico Daubert en 3 etapas con actas judiciales automatizadas.
- **Limitación de SAFE Block y Sherlock Forensics Pro:** Operan exclusivamente sobre **Microsoft Windows** (código cerrado propietario), impidiendo su uso nativo en estaciones Linux ARM64, macOS Apple Silicon o despliegues reproducibles auditables línea por línea por peritos contrarios en litigio.
- **Limitación de Tableau Hardware (T8u / T35u / T7u):** Aunque ofrecen aislamiento eléctrico de bus antes del arranque del SO anfitrión, imponen el cuello de banda del puente USB 3.0 / interfaz adaptadora (especialmente notorio en unidades **NVMe PCIe Gen4/Gen5** que superan ampliamente los 5–10 Gbps de los puentes USB) y exigen adquirir adaptadores físicos propietarios distintos por cada factor de forma (M.2, U.2, Apple proprietary PCIe, SAS).
- **Arquitectura de Aegis (`aegis-forensic-wb` v1.0.0):**
  1. **Filtro KMDF + Parser Binario Estricto (`aegis_diskflt.c`):** Intercepta `IRP_MJ_WRITE` y cinco IOCTLs de mutación de particiones/datasets (`SET_DRIVE_LAYOUT`, `SET_DRIVE_LAYOUT_EX`, `FORMAT_TRACKS`, `CREATE_DISK`, `DELETE_DRIVE_LAYOUT`, `MANAGE_DATA_SET_ATTRIBUTES`), y ejecuta un analizador binario *zero-allocation* con verificación estricta de ABI **32-bit WoW64 vs 64-bit nativo** sobre `SCSI_PASS_THROUGH(_DIRECT)`, `ATA_PASS_THROUGH(_DIRECT)` y `STORAGE_PROTOCOL_COMMAND`.
  2. **Guardia de Dirección de Transferencia y Desenvolvimiento SAT:** Toda transferencia con bandera `DATA_OUT` (`data_in == 0`, `ATA_FLAGS_DATA_OUT` o `DataToDeviceTransferLength > 0`) es rechazada en modo *Fail-Closed*, incluso si el opcode aparenta ser inofensivo. Asimismo, los encapsulados **SAT** (`0xA1 ATA PASS-THROUGH 12` y `0x85 ATA PASS-THROUGH 16`) se desenvuelven para inspeccionar el opcode ATA interno y su sub-opcode de registro *Features* (protegiendo subcomandos destructivos en `SMART 0xB0` y `DCO 0xB1`).
  3. **Segregación NVMe Admin vs NVM I/O:** El opcode `0x06` (`IDENTIFY`) solo se permite en el conjunto de comandos **Admin** (`CommandSpecific == 1`), bloqueándose si se envía en el conjunto **NVM I/O** (`CommandSpecific == 2`), mientras que `WRITE (0x01)`, `WRITE ZEROES (0x08)`, `DATASET MANAGEMENT / Deallocate (0x09)`, `FORMAT NVM (0x80)` y `SANITIZE (0x84)` se bloquean incondicionalmente.
  4. **Medios Testigo Virtuales y `aegis-wb doctor`:** Permite validar la lógica completa del clasificador y generar pruebas empíricas reproducibles en cualquier laboratorio sin arriesgar un solo sector físico.

### 2.2 Matriz Comparativa de Arquitectura Técnica

| Criterio Técnico | Aegis `v1.0.0` | SAFE Block | Sherlock Pro | Thumbscrew / Reg | CAINE / PALADIN | Tableau (T8u/T35u/T7u) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Sistemas Operativos Soportados** | **Win x64/ARM64 · macOS · Linux** | Solo Windows | Solo Windows | Solo Windows | Solo Linux Live | Independiente del SO (puente) |
| **Buses Cubiertos (USB / SATA / NVMe)** | **USB + SATA + NVMe + Virtual** | USB + SATA (limitado NVMe) | USB + SATA + NVMe | USBSTOR parcial | Kernel block Linux | Depende del modelo hardware |
| **Inspección SCSI/ATA/NVMe + SAT** | **Sí (Fail-Closed + SAT `0xA1`/`0x85`)** | Parcial (propietario) | Sí (propietario) | **No** | Parcial (`udev` / kernel) | Sí (en firmware puente) |
| **Protección Anti-TRIM/UNMAP/Deallocate** | **Sí (explícita por opcode)** | Parcial | Sí | **No** | Parcial | Sí (filtrado de comandos) |
| **Detección / Bloqueo HPA y DCO** | **Sí (`0xF9`/`0xB1` bloqueados)** | Sí | Sí | **No** | Vía herramientas externas | Depende de configuración |
| **Auditoría SHA-256 Append-Only** | **Sí (cadena verificable)** | Log plano | Log propietario | **No** | Logs del sistema | Sin cadena hash nativa |
| **Medios Testigo Virtuales + `doctor`** | **Sí (integrado)** | **No** | **No** | **No** | **No** | **No** (solo LED/hardware) |
| **Código Fuente Auditable** | **100% Abierto (MIT/Apache-2.0)** | Cerrado | Cerrado | N/A (clave Registro) | Parcial (scripts Linux) | Firmware propietario cerrado |

---

## 3. Evaluación Económica y Costo Total de Propiedad (TCO)

### 3.1 Estructura de Costos Directos e Indirectos

Los laboratorios forenses públicos y privados enfrentan restricciones presupuestarias severas al escalar múltiples estaciones de triaje, kits de respuesta ante incidentes (*fly-away kits*) y ambientes virtualizados o en la nube:

- **Bloqueadores Hardware (Tableau T8u / T35u / T7u):** Cada puente forense con sus fuentes de alimentación, cables dedicados y adaptadores PCIe/NVMe representa una inversión inicial elevada (frecuentemente entre **USD $350 y $1,800+ por unidad**, y más de **$3,000** para kits universales NVMe/SAS/USB), a lo que se suma desgaste físico de conectores, reemplazo por nuevas generaciones PCIe/U.3 y falta de cobertura cuando se requiere operar en servidores ARM64 o equipos macOS portátiles sin puente adicional.
- **Suites Software Comerciales (SAFE Block / Sherlock Forensics Pro):** Operan bajo esquemas de licencia por asiento o suscripción anual con claves o *dongles* USB físicos. La pérdida de un *dongle* o el vencimiento de soporte detiene la operatividad del laboratorio y restringe su integración automatizada en pipelines CI/DFIR sin licencias adicionales.
- **Aegis Forensic Write Blocker (`v1.0.0`):** Licencia dual **MIT OR Apache-2.0** con costo de licencia igual a **USD $0**. Permite instalaciones ilimitadas en estaciones fijas, kits portátiles USB "To Go" (Live Linux y WinFE), máquinas virtuales de triaje y flotas de respuesta rápida, eliminando costos de renovación y dependencia de proveedor (*vendor lock-in*).

### 3.2 Proyección Comparativa de TCO a 5 Años (Estimación Referencial de Mercado)

| Escenario de Laboratorio | Aegis `v1.0.0` (MIT/Apache-2.0) | Software Comercial (Lic./Asiento) | Hardware Tableau (Kits Multi-Bus) |
| :--- | :---: | :---: | :---: |
| **1 Estación / Perito Independiente (5 años)** | **$0** (licencia) | ~$1,500 – $3,000 (licencias/renov.) | ~$1,200 – $3,200 (kit T35u + T7u + adapt.) |
| **Laboratorio Mediano (5 Estaciones, 5 años)** | **$0** (licencia) | ~$7,500 – $15,000 | ~$6,000 – $16,000 + reposición |
| **Red DFIR Corporativa / Estatal (20 Estaciones, 5 años)** | **$0** (licencia) | ~$30,000 – $60,000 | ~$24,000 – $64,000 + logística física |
| **Portabilidad "To Go" (100 Kits USB Live/WinFE)** | **$0** (replicación libre) | Restringido por licencia/dongle | Inviable sin 100 puentes físicos |

*(Nota: Los valores comerciales y de hardware representan rangos referenciales habituales de mercado para adquisición multi-bus; los costos internos de mano de obra de validación pericial aplican a todas las herramientas conforme a ISO/IEC 27041).*

---

## 4. Evaluación Judicial: Daubert, NIST CFTT, ISO/IEC 27037 e ISO/IEC 27041

### 4.1 Cumplimiento de los Cuatro Pilares *Daubert*

En jurisdicciones de derecho anglosajón y sistemas procesales que adoptan estándares científicos equivalentes, la admisibilidad de la evidencia digital exige responder cuatro preguntas clave:

1. **¿Ha sido probada empíricamente la técnica (*Testability*)?**  
   - **Aegis `v1.0.0`:** Incluye `aegis-wb validate-daubert` y el asistente GUI de 3 etapas que ejecutan 16 vectores de mutación controlados sobre un medio testigo determinista antes y después de cada pericia, verificando igualdad bit a bit con 4 hashes simultáneos (**SHA-256, BLAKE3, MD5, SHA-1**). Ninguna de las alternativas comparadas ofrece esta validación automatizada integrada con emisión directa de acta pericial.
2. **¿Ha sido sometida a revisión por pares y publicación (*Peer Review & Transparency*)?**  
   - **Aegis `v1.0.0`:** Todo el código fuente (clasificador C++20, filtro KMDF en C, motor Rust, UI TypeScript y generadores Python) es público bajo **MIT OR Apache-2.0**, acompañado de especificación SRS IEEE 29148, análisis STRIDE, diagramas C4 y ADRs. En contraste, *SAFE Block*, *Sherlock Pro* y el firmware de *Tableau* son cajas negras propietarias imposibles de inspeccionar ante impugnación pericial.
3. **¿Existe una tasa de error conocida o potencial (*Known Error Rate*)?**  
   - **Aegis `v1.0.0`:** Documenta explícitamente su tasa de bloqueo del **100% (16/16)** en vectores controlados, sus pruebas unitarias en CTest (`test_command_classifier`, `test_kmdf_filter_logic`), `cargo test` y `pytest`, y sus códigos de salida deterministas en `aegis-wb doctor`.
4. **¿Cuenta con aceptación general y adherencia a estándares (*General Acceptance*)?**  
   - **Aegis `v1.0.0`:** Implementa los lineamientos funcionales de **NIST CFTT** (*Hardware/Software Write Blockers*), los requisitos de preservación y cadena de custodia de **ISO/IEC 27037**, la verificación de idoneidad previa de **ISO/IEC 27041** y el soporte nativo para perfiles **CAINE / WinFE** reconocidos internacionalmente.

### 4.2 Transparencia ante SSD / NVMe Autonomous Garbage Collection

Un punto diferenciador crítico de **Aegis `v1.0.0`** es su rigor frente al almacenamiento en estado sólido (**NAND Flash**). Según la literatura forense especializada (*SSD Forensics*), cualquier unidad SSD/NVMe que recibe energía eléctrica puede ejecutar procesos internos autónomos de *Garbage Collection* y *Wear-Leveling* desde su controladora FTL, incluso conectada detrás de un bloqueador de hardware Tableau.

Mientras muchas herramientas comerciales omiten informar esta realidad física en los reportes destinados a jueces y fiscales, Aegis:
- Bloquea activamente los comandos del host (`TRIM`, `UNMAP`, `Deallocate`).
- Muestra una **advertencia pericial permanente** en la Consola DFIR para medios SSD/NVMe y HPA/DCO.
- Inserta automáticamente una **cláusula de divulgación técnica obligatoria** en cada Acta Daubert y Bitácora ISO 27037 (PDF y DOCX), protegiendo la credibilidad del perito ante contrainterrogatorios técnicos.

### 4.3 Matriz Comparativa Judicial y de Cumplimiento Normativo

| Criterio Probatorio / Normativo | Aegis `v1.0.0` | SAFE Block | Sherlock Pro | Thumbscrew / Reg | CAINE / PALADIN | Tableau Hardware |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Validación Empírica Pre/Post Integrada** | **Sí (3 etapas + 16 vectores)** | Manual externa | Manual externa | **No** | Manual externa | Manual externa |
| **Auditabilidad de Código ante Impugnación** | **Total (Open Source)** | **Nula** (cerrado) | **Nula** (cerrado) | N/A | Parcial (scripts) | **Nula** (firmware cerrado) |
| **Cadena de Custodia Criptográfica SHA-256** | **Sí (Append-Only Hash Chain)** | **No** (log texto) | **No** (log plano) | **No** | **No** | **No** |
| **Multi-Hash Concurrente (SHA-256 + BLAKE3 + MD5 + SHA-1)** | **Sí (1 sola pasada)** | Externo | Externo | **No** | Externo (`dc3dd`/`ewf`) | Externo |
| **Sellos Temporales Duales (UTC + Local)** | **Sí (nativo en UI y logs)** | Parcial | Parcial | **No** | Manual | N/A |
| **Emisión Automatizada Actas PDF / DOCX** | **Sí (`aegis-report` / `aegis-doc`)** | **No** | Limitado | **No** | **No** | **No** |
| **Cláusula Explícita SSD Garbage Collection** | **Sí (obligatoria en UI y Actas)** | **No** | **No** | **No** | Parcial (guías) | **No** |

---

## 5. Fronteras de Alcance y Recomendación de Uso Combinado

Un estudio riguroso exige delimitar con honestidad dónde brilla cada tecnología:

1. **Cuándo preferir Aegis Forensic Write Blocker (`v1.0.0`):**
   - Laboratorios y unidades DFIR que requieren **cero costo de licencias**, soporte multi-OS (**Windows x64/ARM64, macOS Intel/Apple Silicon, Linux `amd64/arm64`**), máxima velocidad nativa NVMe sin cuellos de botella de puente USB, trazabilidad criptográfica SHA-256 inmutable, autodiagnóstico `aegis-wb doctor` y actas judiciales bilingües automatizadas.
   - Operaciones de campo "To Go" en **Live Linux** y **WinFE**, donde cargar múltiples bloqueadores de hardware por cada interfaz resulta impracticable.
2. **Cuándo complementar con un Bloqueador por Hardware (Tableau):**
   - Cuando la política interna del organismo exige aislamiento eléctrico físico *pre-boot* previo a la carga de cualquier controlador del SO anfitrión, o para discos con interfaces propietarias/dañadas que requieren manejo eléctrico especial. En entornos Windows de producción sin modo *Test-Signing*, el controlador KMDF `aegis_diskflt` requiere firma WHQL/EV para carga automática en kernel con Secure Boot activo; mientras tanto, el modo HAL/IOCTL + `WriteProtect` + `WinFE SAN OfflineAll` provee protección operativa inmediata.

---

## 6. Conclusión

**Aegis Forensic Write Blocker `v1.0.0`** consolida una ventaja arquitectónica, económica y probatoria clara frente a las alternativas evaluadas: combina la inspección profunda de protocolos SCSI/ATA/NVMe con política *Fail-Closed* y desenvolvimiento SAT, elimina por completo los costos de licenciamiento comercial y hardware propietario (**TCO = $0 en licencias**), y eleva el estándar probatorio judicial mediante validación empírica Daubert automatizada, cadena de custodia SHA-256 verificable y transparencia absoluta sobre las limitaciones físicas de las unidades SSD/NVMe.
