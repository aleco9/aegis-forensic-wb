use crate::adapters::OsNativeBlockAdapter;
use crate::audit::HashChainAuditLedger;
use crate::domain::{AegisResult, DualTimestamp, StorageDevice};
use crate::ports::{AuditLedgerPort, BlockDevicePort, PersistedPolicyConfig};
use crate::service::AegisForensicEngine;
use aegis_hal_ffi::{classify_command, platform_name, CommandProtocol, CommandVerdict};
use serde::{Deserialize, Serialize};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::Duration;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum DoctorStatus {
    Pass,
    Warn,
    Fail,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorCheck {
    pub id: String,
    pub name: String,
    pub category: String,
    pub status: DoctorStatus,
    pub message_es: String,
    pub message_en: String,
    pub remediation_es: Option<String>,
    pub remediation_en: Option<String>,
    pub details: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorSummary {
    pub total: usize,
    pub passed: usize,
    pub warnings: usize,
    pub failed: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorReport {
    pub report_id: String,
    pub generated_at: DualTimestamp,
    pub version: String,
    pub platform: String,
    pub arch: String,
    pub overall_status: DoctorStatus,
    pub summary: DoctorSummary,
    pub checks: Vec<DoctorCheck>,
}

fn find_in_path(binary_name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    #[cfg(windows)]
    let candidates: Vec<String> = {
        let mut exts = vec![String::new()];
        if let Some(pathext) = std::env::var_os("PATHEXT") {
            for ext in pathext.to_string_lossy().split(';') {
                if !ext.is_empty() {
                    exts.push(ext.to_string());
                }
            }
        } else {
            exts.push(".exe".to_string());
        }
        exts.into_iter()
            .map(|ext| {
                if binary_name.to_lowercase().ends_with(&ext.to_lowercase()) {
                    binary_name.to_string()
                } else {
                    format!("{}{}", binary_name, ext)
                }
            })
            .collect()
    };
    #[cfg(not(windows))]
    let candidates: Vec<String> = vec![binary_name.to_string()];

    for dir in std::env::split_paths(&path_var) {
        for cand in &candidates {
            let full = dir.join(cand);
            if full.is_file() {
                return Some(full);
            }
        }
    }
    None
}

fn check_native_hal_ffi() -> DoctorCheck {
    let plat = platform_name();
    let spot_checks = [
        (
            CommandProtocol::Scsi,
            0x28u8,
            0u8,
            CommandVerdict::Allow,
            "SCSI READ(10)",
        ),
        (
            CommandProtocol::Scsi,
            0x2Au8,
            0u8,
            CommandVerdict::BlockWrite,
            "SCSI WRITE(10)",
        ),
        (
            CommandProtocol::Ata,
            0xF9u8,
            0u8,
            CommandVerdict::BlockHpaDco,
            "ATA SET MAX HPA",
        ),
        (
            CommandProtocol::Nvme,
            0x09u8,
            0u8,
            CommandVerdict::BlockTrimUnmap,
            "NVMe DSM/TRIM",
        ),
        (
            CommandProtocol::Scsi,
            0xFFu8,
            0u8,
            CommandVerdict::BlockUnknownFailClosed,
            "SCSI UNKNOWN 0xFF",
        ),
    ];

    let mut failures = Vec::new();
    let mut results = Vec::new();
    for (proto, op, sub, expected, label) in spot_checks {
        let res = classify_command(proto, op, sub);
        let ok = res.verdict == expected;
        if !ok {
            failures.push(format!(
                "{}: expected {:?}, got {:?}",
                label, expected, res.verdict
            ));
        }
        results.push(serde_json::json!({
            "label": label,
            "verdict": res.verdict,
            "expected": expected,
            "passed": ok
        }));
    }

    let valid_plat = !plat.trim().is_empty();
    let status = if valid_plat && failures.is_empty() {
        DoctorStatus::Pass
    } else {
        DoctorStatus::Fail
    };

    DoctorCheck {
        id: "native_hal_ffi".to_string(),
        name: "Native HAL FFI & Command Classifier".to_string(),
        category: "HAL_FFI".to_string(),
        status,
        message_es: if status == DoctorStatus::Pass {
            format!(
                "HAL nativo ({}) operativo; las 5 comprobaciones de politica Fail-Closed SCSI/ATA/NVMe pasaron.",
                plat
            )
        } else {
            format!("Fallo en HAL nativo ({}): {}", plat, failures.join("; "))
        },
        message_en: if status == DoctorStatus::Pass {
            format!(
                "Native HAL ({}) operational; all 5 SCSI/ATA/NVMe fail-closed policy checks passed.",
                plat
            )
        } else {
            format!(
                "Native HAL ({}) check failed: {}",
                plat,
                failures.join("; ")
            )
        },
        remediation_es: if status == DoctorStatus::Fail {
            Some(
                "Recompile aegis-hal-ffi y verifique native/common/command_classifier.cpp."
                    .to_string(),
            )
        } else {
            None
        },
        remediation_en: if status == DoctorStatus::Fail {
            Some(
                "Rebuild aegis-hal-ffi and verify native/common/command_classifier.cpp."
                    .to_string(),
            )
        } else {
            None
        },
        details: serde_json::json!({
            "platform": plat,
            "spot_checks": results
        }),
    }
}

fn check_storage_enumeration(devices: &[StorageDevice], virtual_available: bool) -> DoctorCheck {
    let witness_ids = ["virt-usb-01", "virt-sata-01", "virt-nvme-01"];
    let missing_witness: Vec<&str> = witness_ids
        .iter()
        .copied()
        .filter(|id| !devices.iter().any(|d| d.device_id == *id))
        .collect();

    let physical_devices: Vec<&StorageDevice> = devices.iter().filter(|d| !d.is_virtual).collect();
    let physical_count = physical_devices.len();
    let boot_disk_identified = physical_devices.iter().any(|d| d.is_boot_disk);

    let (status, msg_es, msg_en, rem_es, rem_en) = if virtual_available
        && !missing_witness.is_empty()
    {
        (
            DoctorStatus::Fail,
            format!(
                "Faltan medios testigo virtuales requeridos: {}",
                missing_witness.join(", ")
            ),
            format!(
                "Required virtual witness media missing: {}",
                missing_witness.join(", ")
            ),
            Some(
                "Verifique permisos de escritura en data_dir para inicializar virtual_media."
                    .to_string(),
            ),
            Some("Verify write permissions in data_dir to initialize virtual_media.".to_string()),
        )
    } else if !virtual_available {
        (
            DoctorStatus::Warn,
            format!(
                "Enumeracion fisica de solo lectura completada ({} dispositivos fisicos, disco de arranque identificado: {}); medios virtuales no inicializados por data_dir inaccesible.",
                physical_count, boot_disk_identified
            ),
            format!(
                "Read-only physical enumeration completed ({} physical devices, boot disk identified: {}); virtual media not initialized due to inaccessible data_dir.",
                physical_count, boot_disk_identified
            ),
            Some("Use --data-dir con un directorio escribible para habilitar medios testigo virtuales.".to_string()),
            Some("Pass a writable --data-dir to initialize virtual witness media.".to_string()),
        )
    } else if physical_count == 0 {
        (
            DoctorStatus::Warn,
            "Medios testigo virtuales activos (USB/SATA/NVMe), pero no se enumeraron discos fisicos del SO (posible entorno de contenedor o sin permisos de bloque).".to_string(),
            "Virtual witness media active (USB/SATA/NVMe), but 0 physical OS disks were enumerated (possible container environment or restricted block permissions).".to_string(),
            Some("Ejecute en un host con dispositivos de bloque visibles o revise permisos de lectura sobre dispositivos del SO.".to_string()),
            Some("Run on a host with visible block devices or inspect OS device-read permissions.".to_string()),
        )
    } else {
        (
            DoctorStatus::Pass,
            format!(
                "Enumeracion de solo lectura correcta: 3 medios testigo virtuales activos y {} dispositivos fisicos detectados (disco de arranque identificado: {}).",
                physical_count, boot_disk_identified
            ),
            format!(
                "Read-only enumeration succeeded: 3 virtual witness devices active and {} physical devices detected (boot disk identified: {}).",
                physical_count, boot_disk_identified
            ),
            None,
            None,
        )
    };

    DoctorCheck {
        id: "storage_enumeration".to_string(),
        name: "Storage Device Enumeration (Read-Only)".to_string(),
        category: "STORAGE".to_string(),
        status,
        message_es: msg_es,
        message_en: msg_en,
        remediation_es: rem_es,
        remediation_en: rem_en,
        details: serde_json::json!({
            "total_devices": devices.len(),
            "physical_count": physical_count,
            "virtual_count": devices.iter().filter(|d| d.is_virtual).count(),
            "boot_disk_identified": boot_disk_identified,
            "missing_witness_ids": missing_witness
        }),
    }
}

fn check_data_dir_and_policy(data_dir: &Path) -> DoctorCheck {
    let probe_name = format!(".aegis-doctor-probe-{}.tmp", std::process::id());
    let probe_path = data_dir.join(probe_name);

    let writable = if let Err(e) = std::fs::create_dir_all(data_dir) {
        Err(e.to_string())
    } else if let Err(e) = std::fs::write(&probe_path, b"aegis-doctor-probe") {
        Err(e.to_string())
    } else {
        let _ = std::fs::remove_file(&probe_path);
        Ok(())
    };

    let policy_path = data_dir.join("trusted_devices.json");
    let (policy_valid, policy_error, auto_block_enabled) = if policy_path.exists() {
        match std::fs::read_to_string(&policy_path) {
            Ok(raw) => match serde_json::from_str::<PersistedPolicyConfig>(&raw) {
                Ok(cfg) => (true, None, Some(cfg.auto_block_new_devices)),
                Err(e) => (false, Some(format!("Invalid JSON: {}", e)), None),
            },
            Err(e) => (false, Some(format!("Unreadable policy file: {}", e)), None),
        }
    } else {
        (true, None, None)
    };

    let (status, msg_es, msg_en, rem_es, rem_en) = match (&writable, policy_valid) {
        (Err(err), _) => (
            DoctorStatus::Fail,
            format!(
                "El directorio de datos '{}' no es escribible: {}",
                data_dir.display(),
                err
            ),
            format!(
                "Data directory '{}' is not writable: {}",
                data_dir.display(),
                err
            ),
            Some("Indique un directorio escribible con --data-dir o AEGIS_DATA_DIR.".to_string()),
            Some("Specify a writable directory via --data-dir or AEGIS_DATA_DIR.".to_string()),
        ),
        (Ok(()), false) => (
            DoctorStatus::Fail,
            format!(
                "trusted_devices.json corrupto en '{}': {}",
                policy_path.display(),
                policy_error.as_deref().unwrap_or("error de parseo")
            ),
            format!(
                "Corrupt trusted_devices.json at '{}': {}",
                policy_path.display(),
                policy_error.as_deref().unwrap_or("parse error")
            ),
            Some(
                "Repare o elimine trusted_devices.json para regenerar la politica por defecto."
                    .to_string(),
            ),
            Some("Repair or remove trusted_devices.json to regenerate default policy.".to_string()),
        ),
        (Ok(()), true) => (
            DoctorStatus::Pass,
            format!(
                "Directorio de datos '{}' escribible y politica JSON valida.",
                data_dir.display()
            ),
            format!(
                "Data directory '{}' is writable and policy JSON is valid.",
                data_dir.display()
            ),
            None,
            None,
        ),
    };

    DoctorCheck {
        id: "data_dir_and_policy".to_string(),
        name: "Data Directory & Policy Store".to_string(),
        category: "POLICY_STORAGE".to_string(),
        status,
        message_es: msg_es,
        message_en: msg_en,
        remediation_es: rem_es,
        remediation_en: rem_en,
        details: serde_json::json!({
            "data_dir": data_dir.display().to_string(),
            "writable": writable.is_ok(),
            "policy_file": policy_path.display().to_string(),
            "policy_exists": policy_path.exists(),
            "policy_valid": policy_valid,
            "auto_block_new_devices": auto_block_enabled
        }),
    }
}

fn check_audit_ledger_integrity(
    engine: Option<&AegisForensicEngine>,
    data_dir: &Path,
    data_dir_writable: bool,
) -> DoctorCheck {
    let ledger_path = data_dir.join("audit_ledger.jsonl");

    if let Some(eng) = engine {
        let entries_res = eng.audit_entries();
        let verify_res = eng.verify_audit_chain();
        match (entries_res, verify_res) {
            (Ok(entries), Ok(true)) => DoctorCheck {
                id: "audit_ledger_integrity".to_string(),
                name: "Cryptographic Audit Ledger Integrity".to_string(),
                category: "AUDIT".to_string(),
                status: DoctorStatus::Pass,
                message_es: format!(
                    "Cadena de hashes SHA-256 del registro de auditoria integra ({} entradas).",
                    entries.len()
                ),
                message_en: format!(
                    "Audit ledger SHA-256 hash chain verified intact ({} entries).",
                    entries.len()
                ),
                remediation_es: None,
                remediation_en: None,
                details: serde_json::json!({
                    "ledger_path": ledger_path.display().to_string(),
                    "chain_valid": true,
                    "entry_count": entries.len()
                }),
            },
            (entries_ok, verify_err) => {
                let count = entries_ok.map(|e| e.len()).unwrap_or(0);
                let reason = match verify_err {
                    Ok(false) => "Hash chain verification returned false".to_string(),
                    Err(e) => e.to_string(),
                    Ok(true) => "Unknown error".to_string(),
                };
                DoctorCheck {
                    id: "audit_ledger_integrity".to_string(),
                    name: "Cryptographic Audit Ledger Integrity".to_string(),
                    category: "AUDIT".to_string(),
                    status: DoctorStatus::Fail,
                    message_es: format!(
                        "Integridad de la cadena de auditoria comprometida ({}): {}",
                        count, reason
                    ),
                    message_en: format!(
                        "Audit ledger hash-chain integrity check failed ({} entries): {}",
                        count, reason
                    ),
                    remediation_es: Some(
                        "Preservar audit_ledger.jsonl para analisis pericial y no sobrescribir el historial.".to_string(),
                    ),
                    remediation_en: Some(
                        "Preserve audit_ledger.jsonl for forensic investigation and avoid overwriting history.".to_string(),
                    ),
                    details: serde_json::json!({
                        "ledger_path": ledger_path.display().to_string(),
                        "chain_valid": false,
                        "entry_count": count,
                        "error": reason
                    }),
                }
            }
        }
    } else if data_dir_writable || ledger_path.exists() {
        match HashChainAuditLedger::with_file(&ledger_path) {
            Ok(ledger) => {
                let count = ledger.entries().map(|e| e.len()).unwrap_or(0);
                match ledger.verify_chain_integrity() {
                    Ok(true) if data_dir_writable => DoctorCheck {
                        id: "audit_ledger_integrity".to_string(),
                        name: "Cryptographic Audit Ledger Integrity".to_string(),
                        category: "AUDIT".to_string(),
                        status: DoctorStatus::Pass,
                        message_es: format!(
                            "Cadena de hashes SHA-256 integra ({} entradas).",
                            count
                        ),
                        message_en: format!(
                            "Audit ledger SHA-256 hash chain verified intact ({} entries).",
                            count
                        ),
                        remediation_es: None,
                        remediation_en: None,
                        details: serde_json::json!({
                            "ledger_path": ledger_path.display().to_string(),
                            "chain_valid": true,
                            "entry_count": count
                        }),
                    },
                    Ok(true) => DoctorCheck {
                        id: "audit_ledger_integrity".to_string(),
                        name: "Cryptographic Audit Ledger Integrity".to_string(),
                        category: "AUDIT".to_string(),
                        status: DoctorStatus::Fail,
                        message_es: format!(
                            "El ledger existente ({} entradas) es valido en lectura, pero data_dir no permite registrar nuevos eventos.",
                            count
                        ),
                        message_en: format!(
                            "Existing ledger ({} entries) is readable and valid, but data_dir is not writable for new audit entries.",
                            count
                        ),
                        remediation_es: Some("Use un --data-dir escribible.".to_string()),
                        remediation_en: Some("Provide a writable --data-dir.".to_string()),
                        details: serde_json::json!({
                            "ledger_path": ledger_path.display().to_string(),
                            "chain_valid": true,
                            "entry_count": count,
                            "writable": false
                        }),
                    },
                    Ok(false) | Err(_) => DoctorCheck {
                        id: "audit_ledger_integrity".to_string(),
                        name: "Cryptographic Audit Ledger Integrity".to_string(),
                        category: "AUDIT".to_string(),
                        status: DoctorStatus::Fail,
                        message_es: "Integridad de audit_ledger.jsonl fallida.".to_string(),
                        message_en: "audit_ledger.jsonl integrity verification failed.".to_string(),
                        remediation_es: Some("Inspeccione audit_ledger.jsonl manualmente.".to_string()),
                        remediation_en: Some("Inspect audit_ledger.jsonl manually.".to_string()),
                        details: serde_json::json!({
                            "ledger_path": ledger_path.display().to_string(),
                            "chain_valid": false,
                            "entry_count": count
                        }),
                    },
                }
            }
            Err(e) => DoctorCheck {
                id: "audit_ledger_integrity".to_string(),
                name: "Cryptographic Audit Ledger Integrity".to_string(),
                category: "AUDIT".to_string(),
                status: DoctorStatus::Fail,
                message_es: format!("No se pudo abrir audit_ledger.jsonl: {}", e),
                message_en: format!("Failed to open audit_ledger.jsonl: {}", e),
                remediation_es: Some(
                    "Verifique permisos y formato JSONL de audit_ledger.jsonl.".to_string(),
                ),
                remediation_en: Some(
                    "Verify permissions and JSONL format of audit_ledger.jsonl.".to_string(),
                ),
                details: serde_json::json!({
                    "ledger_path": ledger_path.display().to_string(),
                    "chain_valid": false,
                    "entry_count": 0,
                    "error": e.to_string()
                }),
            },
        }
    } else {
        DoctorCheck {
            id: "audit_ledger_integrity".to_string(),
            name: "Cryptographic Audit Ledger Integrity".to_string(),
            category: "AUDIT".to_string(),
            status: DoctorStatus::Fail,
            message_es: format!(
                "No se pudo inicializar el registro de auditoria porque '{}' no es escribible.",
                data_dir.display()
            ),
            message_en: format!(
                "Could not initialize audit ledger because '{}' is not writable.",
                data_dir.display()
            ),
            remediation_es: Some("Corrija los permisos de --data-dir.".to_string()),
            remediation_en: Some("Fix permissions on --data-dir.".to_string()),
            details: serde_json::json!({
                "ledger_path": ledger_path.display().to_string(),
                "chain_valid": false,
                "entry_count": 0
            }),
        }
    }
}

#[cfg(target_os = "linux")]
fn check_os_write_block_layer() -> DoctorCheck {
    let udev_rule = Path::new("/etc/udev/rules.d/99-aegis-forensic-wb.rules").exists();
    let systemd_etc = Path::new("/etc/systemd/system/aegis-wb-daemon.service").exists();
    let systemd_lib = Path::new("/lib/systemd/system/aegis-wb-daemon.service").exists();
    let systemd_present = systemd_etc || systemd_lib;
    let udevadm_path = find_in_path("udevadm");

    let is_root = std::process::Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim() == "0")
        .unwrap_or(false);

    let has_cap_sys_admin = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|txt| {
            txt.lines()
                .find(|l| l.starts_with("CapEff:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|hex| u64::from_str_radix(hex, 16).ok())
                .map(|mask| (mask & (1u64 << 21)) != 0)
        })
        .unwrap_or(false);

    let privileged = is_root || has_cap_sys_admin;
    let all_ok = udev_rule && systemd_present && udevadm_path.is_some() && privileged;

    let status = if all_ok {
        DoctorStatus::Pass
    } else {
        DoctorStatus::Warn
    };

    DoctorCheck {
        id: "os_write_block_layer".to_string(),
        name: "OS Write-Block Layer (Linux udev/systemd)".to_string(),
        category: "OS_WRITE_BLOCK".to_string(),
        status,
        message_es: if all_ok {
            "Reglas udev, unidad systemd, udevadm y privilegios CAP_SYS_ADMIN/root activos."
                .to_string()
        } else {
            format!(
                "Capa Linux parcialmente configurada (udev_rule={}, systemd_unit={}, udevadm={}, privilegio_elevado={}).",
                udev_rule,
                systemd_present,
                udevadm_path.is_some(),
                privileged
            )
        },
        message_en: if all_ok {
            "Linux udev rules, systemd service unit, udevadm, and root/CAP_SYS_ADMIN privileges active.".to_string()
        } else {
            format!(
                "Linux write-block layer partially configured (udev_rule={}, systemd_unit={}, udevadm={}, elevated={}).",
                udev_rule,
                systemd_present,
                udevadm_path.is_some(),
                privileged
            )
        },
        remediation_es: if all_ok {
            None
        } else {
            Some("Instale el paquete .deb (`sudo dpkg -i aegis-forensic-wb_*.deb`) o copie `sudo cp deploy/linux/99-aegis-forensic-wb.rules /etc/udev/rules.d/ && sudo udevadm control --reload-rules` y ejecute con sudo.".to_string())
        },
        remediation_en: if all_ok {
            None
        } else {
            Some("Install the .deb package (`sudo dpkg -i aegis-forensic-wb_*.deb`) or run `sudo cp deploy/linux/99-aegis-forensic-wb.rules /etc/udev/rules.d/ && sudo udevadm control --reload-rules` and run with sudo.".to_string())
        },
        details: serde_json::json!({
            "udev_rules_present": udev_rule,
            "systemd_unit_present": systemd_present,
            "udevadm_path": udevadm_path.map(|p| p.display().to_string()),
            "is_root": is_root,
            "has_cap_sys_admin": has_cap_sys_admin
        }),
    }
}

#[cfg(target_os = "macos")]
fn check_os_write_block_layer() -> DoctorCheck {
    let launch_daemon = Path::new("/Library/LaunchDaemons/org.aegisforensics.wb.plist").exists();
    let is_root = std::process::Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim() == "0")
        .unwrap_or(false);

    let all_ok = launch_daemon && is_root;
    let status = if all_ok {
        DoctorStatus::Pass
    } else {
        DoctorStatus::Warn
    };

    DoctorCheck {
        id: "os_write_block_layer".to_string(),
        name: "OS Write-Block Layer (macOS DiskArbitration / LaunchDaemon)".to_string(),
        category: "OS_WRITE_BLOCK".to_string(),
        status,
        message_es: if all_ok {
            "LaunchDaemon macOS instalado y sesion con privilegios de administrador (root)."
                .to_string()
        } else {
            format!(
                "Capa macOS en modo usuario/desarrollo (launch_daemon={}, root={}).",
                launch_daemon, is_root
            )
        },
        message_en: if all_ok {
            "macOS LaunchDaemon installed and session running with root privileges.".to_string()
        } else {
            format!(
                "macOS write-block layer running in unprivileged/dev mode (launch_daemon={}, root={}).",
                launch_daemon, is_root
            )
        },
        remediation_es: if all_ok {
            None
        } else {
            Some("Para proteccion DiskArbitration del sistema: `sudo cp deploy/macos/org.aegisforensics.wb.plist /Library/LaunchDaemons/ && sudo launchctl load -w /Library/LaunchDaemons/org.aegisforensics.wb.plist`.".to_string())
        },
        remediation_en: if all_ok {
            None
        } else {
            Some("For system-wide DiskArbitration enforcement: `sudo cp deploy/macos/org.aegisforensics.wb.plist /Library/LaunchDaemons/ && sudo launchctl load -w /Library/LaunchDaemons/org.aegisforensics.wb.plist`.".to_string())
        },
        details: serde_json::json!({
            "launch_daemon_present": launch_daemon,
            "is_root": is_root
        }),
    }
}

#[cfg(target_os = "windows")]
fn check_os_write_block_layer() -> DoctorCheck {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let storage_policy_ok = std::process::Command::new("reg")
        .args([
            "query",
            r"HKLM\SYSTEM\CurrentControlSet\Control\StorageDevicePolicies",
            "/v",
            "WriteProtect",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).contains("0x1"))
        .unwrap_or(false);

    let kmdf_service_present = std::process::Command::new("reg")
        .args([
            "query",
            r"HKLM\SYSTEM\CurrentControlSet\Services\aegis_diskflt",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);

    let all_ok = storage_policy_ok && kmdf_service_present;
    let status = if all_ok {
        DoctorStatus::Pass
    } else {
        DoctorStatus::Warn
    };

    DoctorCheck {
        id: "os_write_block_layer".to_string(),
        name: "OS Write-Block Layer (Windows StorageDevicePolicies & KMDF)".to_string(),
        category: "OS_WRITE_BLOCK".to_string(),
        status,
        message_es: if all_ok {
            "Politica StorageDevicePolicies\\WriteProtect=1 y servicio KMDF aegis_diskflt activos."
                .to_string()
        } else {
            format!(
                "Capa Windows parcialmente activa (WriteProtect=1: {}, servicio aegis_diskflt: {}).",
                storage_policy_ok, kmdf_service_present
            )
        },
        message_en: if all_ok {
            "Windows StorageDevicePolicies\\WriteProtect=1 and KMDF service aegis_diskflt active."
                .to_string()
        } else {
            format!(
                "Windows write-block layer partially active (WriteProtect=1: {}, aegis_diskflt service: {}).",
                storage_policy_ok, kmdf_service_present
            )
        },
        remediation_es: if all_ok {
            None
        } else {
            Some("Ejecute como Administrador: `powershell -ExecutionPolicy Bypass -File deploy\\windows\\install-driver-testsign.ps1`.".to_string())
        },
        remediation_en: if all_ok {
            None
        } else {
            Some("Run as Administrator: `powershell -ExecutionPolicy Bypass -File deploy\\windows\\install-driver-testsign.ps1`.".to_string())
        },
        details: serde_json::json!({
            "storage_device_policies_write_protect": storage_policy_ok,
            "aegis_diskflt_service_present": kmdf_service_present
        }),
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn check_os_write_block_layer() -> DoctorCheck {
    DoctorCheck {
        id: "os_write_block_layer".to_string(),
        name: "OS Write-Block Layer".to_string(),
        category: "OS_WRITE_BLOCK".to_string(),
        status: DoctorStatus::Warn,
        message_es: "Capa de bloqueo del SO no verificada en esta plataforma.".to_string(),
        message_en: "OS write-block layer inspection is not implemented for this platform."
            .to_string(),
        remediation_es: None,
        remediation_en: None,
        details: serde_json::json!({}),
    }
}

fn check_daemon_and_sidecars() -> DoctorCheck {
    let daemon_bin_name = if cfg!(windows) {
        "aegis-daemon.exe"
    } else {
        "aegis-daemon"
    };

    let sibling_path = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join(daemon_bin_name)))
        .filter(|p| p.is_file());

    let path_bin = find_in_path(daemon_bin_name);
    let binary_path = sibling_path.clone().or(path_bin.clone());

    let bind_addr =
        std::env::var("AEGIS_BIND_ADDR").unwrap_or_else(|_| "127.0.0.1:17420".to_string());
    let daemon_reachable = bind_addr
        .to_socket_addrs()
        .ok()
        .and_then(|mut addrs| addrs.next())
        .map(|addr| TcpStream::connect_timeout(&addr, Duration::from_millis(150)).is_ok())
        .unwrap_or(false);

    let ok = binary_path.is_some() || daemon_reachable;
    let status = if ok {
        DoctorStatus::Pass
    } else {
        DoctorStatus::Warn
    };

    DoctorCheck {
        id: "daemon_and_sidecars".to_string(),
        name: "Daemon Sidecar & Loopback API".to_string(),
        category: "DAEMON".to_string(),
        status,
        message_es: if ok {
            format!(
                "Daemon disponible (binario={}, escucha_tcp={} en {}).",
                binary_path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "no encontrado".to_string()),
                daemon_reachable,
                bind_addr
            )
        } else {
            format!(
                "Binario aegis-daemon no encontrado junto al ejecutable ni en PATH, y {} no responde.",
                bind_addr
            )
        },
        message_en: if ok {
            format!(
                "Daemon available (binary={}, tcp_listening={} on {}).",
                binary_path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "not found".to_string()),
                daemon_reachable,
                bind_addr
            )
        } else {
            format!(
                "aegis-daemon binary not found alongside executable or in PATH, and {} is not listening.",
                bind_addr
            )
        },
        remediation_es: if ok {
            None
        } else {
            Some(
                "Compile con `cargo build --release -p aegis-daemon` o inicie `aegis-daemon`."
                    .to_string(),
            )
        },
        remediation_en: if ok {
            None
        } else {
            Some(
                "Build with `cargo build --release -p aegis-daemon` or start `aegis-daemon`."
                    .to_string(),
            )
        },
        details: serde_json::json!({
            "bind_addr": bind_addr,
            "daemon_reachable": daemon_reachable,
            "daemon_binary_path": binary_path.map(|p| p.display().to_string())
        }),
    }
}

fn check_forensic_reporting_bridge() -> DoctorCheck {
    let aegis_report = find_in_path("aegis-report");
    let uv_bin = find_in_path("uv");
    let found = aegis_report.is_some() || uv_bin.is_some();
    let status = if found {
        DoctorStatus::Pass
    } else {
        DoctorStatus::Warn
    };

    DoctorCheck {
        id: "forensic_reporting_bridge".to_string(),
        name: "Forensic Reporting Bridge (PDF/DOCX)".to_string(),
        category: "REPORTING".to_string(),
        status,
        message_es: if found {
            "Puente de reportes forenses (aegis-report / uv) disponible en PATH.".to_string()
        } else {
            "Herramienta opcional de reportes Python (aegis-report / uv) no detectada en PATH."
                .to_string()
        },
        message_en: if found {
            "Forensic reporting bridge (aegis-report / uv) available on PATH.".to_string()
        } else {
            "Optional Python reporting tool (aegis-report / uv) not found on PATH.".to_string()
        },
        remediation_es: if found {
            None
        } else {
            Some("Instale `uv` y ejecute `cd python-forensics && uv sync` para generar reportes PDF/DOCX.".to_string())
        },
        remediation_en: if found {
            None
        } else {
            Some("Install `uv` and run `cd python-forensics && uv sync` for PDF/DOCX report generation.".to_string())
        },
        details: serde_json::json!({
            "aegis_report_path": aegis_report.map(|p| p.display().to_string()),
            "uv_path": uv_bin.map(|p| p.display().to_string())
        }),
    }
}

fn build_report(checks: Vec<DoctorCheck>) -> DoctorReport {
    let total = checks.len();
    let passed = checks
        .iter()
        .filter(|c| c.status == DoctorStatus::Pass)
        .count();
    let warnings = checks
        .iter()
        .filter(|c| c.status == DoctorStatus::Warn)
        .count();
    let failed = checks
        .iter()
        .filter(|c| c.status == DoctorStatus::Fail)
        .count();

    let overall_status = if failed > 0 {
        DoctorStatus::Fail
    } else if warnings > 0 {
        DoctorStatus::Warn
    } else {
        DoctorStatus::Pass
    };

    DoctorReport {
        report_id: Uuid::new_v4().to_string(),
        generated_at: DualTimestamp::now(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        platform: platform_name(),
        arch: std::env::consts::ARCH.to_string(),
        overall_status,
        summary: DoctorSummary {
            total,
            passed,
            warnings,
            failed,
        },
        checks,
    }
}

pub fn run_standalone_diagnostics(data_dir: &Path) -> DoctorReport {
    let engine = AegisForensicEngine::new(data_dir).ok();
    let hal_check = check_native_hal_ffi();
    let data_dir_check = check_data_dir_and_policy(data_dir);
    let data_dir_writable = data_dir_check.status != DoctorStatus::Fail;

    let (devices, virtual_available) = if let Some(ref eng) = engine {
        (eng.list_devices_read_only().unwrap_or_default(), true)
    } else {
        (
            OsNativeBlockAdapter.list_devices().unwrap_or_default(),
            false,
        )
    };

    let storage_check = check_storage_enumeration(&devices, virtual_available);
    let audit_check = check_audit_ledger_integrity(engine.as_ref(), data_dir, data_dir_writable);
    let os_layer_check = check_os_write_block_layer();
    let daemon_check = check_daemon_and_sidecars();
    let reporting_check = check_forensic_reporting_bridge();

    build_report(vec![
        hal_check,
        storage_check,
        data_dir_check,
        audit_check,
        os_layer_check,
        daemon_check,
        reporting_check,
    ])
}

impl AegisForensicEngine {
    pub fn run_diagnostics(&self) -> AegisResult<DoctorReport> {
        let hal_check = check_native_hal_ffi();
        let devices = self.list_devices_read_only()?;
        let storage_check = check_storage_enumeration(&devices, true);
        let data_dir_check = check_data_dir_and_policy(self.data_dir());
        let audit_check = check_audit_ledger_integrity(Some(self), self.data_dir(), true);
        let os_layer_check = check_os_write_block_layer();
        let daemon_check = check_daemon_and_sidecars();
        let reporting_check = check_forensic_reporting_bridge();

        Ok(build_report(vec![
            hal_check,
            storage_check,
            data_dir_check,
            audit_check,
            os_layer_check,
            daemon_check,
            reporting_check,
        ]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::AuditEntryInput;
    use tempfile::tempdir;

    #[test]
    fn engine_diagnostics_runs_all_seven_checks() {
        let dir = tempdir().unwrap();
        let engine = AegisForensicEngine::new(dir.path()).unwrap();
        let report = engine.run_diagnostics().unwrap();

        assert_eq!(report.version, env!("CARGO_PKG_VERSION"));
        assert_eq!(report.summary.total, 7);
        assert_eq!(report.checks.len(), 7);

        let expected_ids = [
            "native_hal_ffi",
            "storage_enumeration",
            "data_dir_and_policy",
            "audit_ledger_integrity",
            "os_write_block_layer",
            "daemon_and_sidecars",
            "forensic_reporting_bridge",
        ];
        for id in expected_ids {
            assert!(
                report.checks.iter().any(|c| c.id == id),
                "missing check {id}"
            );
        }

        assert_eq!(
            report
                .checks
                .iter()
                .find(|c| c.id == "native_hal_ffi")
                .unwrap()
                .status,
            DoctorStatus::Pass
        );
        assert_eq!(
            report
                .checks
                .iter()
                .find(|c| c.id == "data_dir_and_policy")
                .unwrap()
                .status,
            DoctorStatus::Pass
        );
        assert_eq!(
            report
                .checks
                .iter()
                .find(|c| c.id == "audit_ledger_integrity")
                .unwrap()
                .status,
            DoctorStatus::Pass
        );
    }

    #[test]
    fn standalone_diagnostics_handles_unwritable_data_dir_without_aborting() {
        let dir = tempdir().unwrap();
        // Passing a regular file path as data_dir causes directory creation/write to fail reliably.
        let file_as_dir = dir.path().join("not_a_directory");
        std::fs::write(&file_as_dir, b"blocking-file").unwrap();

        let report = run_standalone_diagnostics(&file_as_dir);
        assert_eq!(report.summary.total, 7);
        assert_eq!(report.overall_status, DoctorStatus::Fail);
        assert_eq!(
            report
                .checks
                .iter()
                .find(|c| c.id == "data_dir_and_policy")
                .unwrap()
                .status,
            DoctorStatus::Fail
        );
        assert_eq!(
            report
                .checks
                .iter()
                .find(|c| c.id == "audit_ledger_integrity")
                .unwrap()
                .status,
            DoctorStatus::Fail
        );
        assert_eq!(
            report
                .checks
                .iter()
                .find(|c| c.id == "native_hal_ffi")
                .unwrap()
                .status,
            DoctorStatus::Pass
        );
    }

    #[test]
    fn standalone_diagnostics_detects_corrupt_policy_and_tampered_ledger() {
        let dir = tempdir().unwrap();
        {
            let engine = AegisForensicEngine::new(dir.path()).unwrap();
            engine
                .audit_ledger
                .record(AuditEntryInput {
                    event_type: "TEST".into(),
                    device_id: "virt-usb-01".into(),
                    protocol: None,
                    opcode_hex: None,
                    verdict: None,
                    summary_es: "ok".into(),
                    summary_en: "ok".into(),
                    examiner: "Perito".into(),
                    case_number: "CASE-1".into(),
                })
                .unwrap();
        }

        // Corrupt policy JSON and tamper audit ledger
        std::fs::write(dir.path().join("trusted_devices.json"), b"{bad json").unwrap();
        let ledger_path = dir.path().join("audit_ledger.jsonl");
        let content = std::fs::read_to_string(&ledger_path).unwrap();
        let tampered = content.replace("virt-usb-01", "tampered-dev");
        std::fs::write(&ledger_path, tampered).unwrap();

        let report = run_standalone_diagnostics(dir.path());
        assert_eq!(report.overall_status, DoctorStatus::Fail);
        assert_eq!(
            report
                .checks
                .iter()
                .find(|c| c.id == "data_dir_and_policy")
                .unwrap()
                .status,
            DoctorStatus::Fail
        );
        assert_eq!(
            report
                .checks
                .iter()
                .find(|c| c.id == "audit_ledger_integrity")
                .unwrap()
                .status,
            DoctorStatus::Fail
        );
    }
}
