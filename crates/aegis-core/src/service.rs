use crate::adapters::{JsonPolicyStore, OsNativeBlockAdapter, VirtualBlockDeviceAdapter};
use crate::audit::{AuditEntryInput, HashChainAuditLedger};
use crate::domain::{
    AegisError, AegisResult, AuditEntry, CommandInspectionOutcome, CommandInspectionRequest,
    DaubertValidationReport, DeviceProtectionState, ExaminerProfile, ForensicEvent, StorageDevice,
};
use crate::patterns::{
    CommandInspectionChain, CommandInvoker, DeviceProtectionStateMachine, ForensicEventBus,
};
use crate::ports::{AuditLedgerPort, BlockDevicePort, PersistedPolicyConfig, PolicyStorePort};
use crate::validation::DaubertValidator;
use aegis_hal_ffi::{platform_name, BusType};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineStatus {
    pub platform: String,
    pub version: String,
    pub auto_block_new_devices: bool,
    pub audit_chain_valid: bool,
    pub audit_entry_count: usize,
    pub protected_device_count: usize,
    pub authorized_destination_count: usize,
    pub trusted_system_count: usize,
    pub examiner: ExaminerProfile,
}

pub struct AegisForensicEngine {
    pub os_adapter: Arc<OsNativeBlockAdapter>,
    pub virtual_adapter: Arc<VirtualBlockDeviceAdapter>,
    pub audit_ledger: Arc<HashChainAuditLedger>,
    pub inspection_chain: CommandInspectionChain,
    pub invoker: CommandInvoker,
    pub event_bus: Arc<ForensicEventBus>,
    policy_store: JsonPolicyStore,
    policy_config: Mutex<PersistedPolicyConfig>,
    examiner: Mutex<ExaminerProfile>,
    authorized_physical_destinations: Mutex<HashMap<String, String>>,
    auto_block_attempted: Mutex<HashSet<String>>,
    physical_enforcement_errors: Mutex<HashMap<String, String>>,
    data_dir: PathBuf,
    virtual_workdir: PathBuf,
}

impl AegisForensicEngine {
    pub fn new(data_dir: impl AsRef<Path>) -> AegisResult<Self> {
        let dir = data_dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&dir)?;

        let audit_ledger = Arc::new(HashChainAuditLedger::with_file(
            dir.join("audit_ledger.jsonl"),
        )?);
        let policy_store = JsonPolicyStore::new(dir.join("trusted_devices.json"));
        let policy_config = policy_store.load().unwrap_or_default();

        let virtual_adapter = Arc::new(VirtualBlockDeviceAdapter::new());
        let virtual_workdir = dir.join("virtual_media");
        std::fs::create_dir_all(&virtual_workdir)?;

        // Seed safe virtual witness devices for USB, SATA, and NVMe testing
        let _ = virtual_adapter.register_virtual_disk(
            "virt-usb-01",
            virtual_workdir.join("virt_usb_evidence.img"),
            BusType::Usb,
            256 * 1024,
            false,
            true,
        );
        let _ = virtual_adapter.register_virtual_disk(
            "virt-sata-01",
            virtual_workdir.join("virt_sata_evidence.img"),
            BusType::Sata,
            256 * 1024,
            false,
            true,
        );
        let _ = virtual_adapter.register_virtual_disk(
            "virt-nvme-01",
            virtual_workdir.join("virt_nvme_evidence.img"),
            BusType::Nvme,
            256 * 1024,
            true,
            true,
        );

        let engine = Self {
            os_adapter: Arc::new(OsNativeBlockAdapter),
            virtual_adapter,
            audit_ledger,
            inspection_chain: CommandInspectionChain::default(),
            invoker: CommandInvoker::default(),
            event_bus: Arc::new(ForensicEventBus::default()),
            policy_store,
            policy_config: Mutex::new(policy_config),
            examiner: Mutex::new(ExaminerProfile::default()),
            authorized_physical_destinations: Mutex::new(HashMap::new()),
            auto_block_attempted: Mutex::new(HashSet::new()),
            physical_enforcement_errors: Mutex::new(HashMap::new()),
            data_dir: dir,
            virtual_workdir,
        };

        engine.event_bus.publish(
            "ENGINE_STARTED",
            "system",
            "Motor Forense Aegis iniciado en modo Fail-Closed (solo lectura por defecto).",
            "Aegis Forensic Engine started in Fail-Closed read-only default mode.",
            "INFO",
        );

        Ok(engine)
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn examiner(&self) -> ExaminerProfile {
        self.examiner.lock().expect("examiner poisoned").clone()
    }

    pub fn set_examiner(&self, profile: ExaminerProfile) -> AegisResult<ExaminerProfile> {
        *self.examiner.lock().expect("examiner poisoned") = profile.clone();
        self.audit_ledger.record(AuditEntryInput {
            event_type: "EXAMINER_PROFILE_UPDATED".to_string(),
            device_id: "system".to_string(),
            protocol: None,
            opcode_hex: None,
            verdict: None,
            summary_es: format!(
                "Perfil de perito actualizado: {} (Caso {})",
                profile.examiner_name, profile.case_number
            ),
            summary_en: format!(
                "Examiner profile updated: {} (Case {})",
                profile.examiner_name, profile.case_number
            ),
            examiner: profile.examiner_name.clone(),
            case_number: profile.case_number.clone(),
        })?;
        Ok(profile)
    }

    pub fn set_auto_block(&self, enabled: bool) -> AegisResult<bool> {
        let mut cfg = self.policy_config.lock().expect("policy poisoned");
        cfg.auto_block_new_devices = enabled;
        self.policy_store.save(&cfg)?;
        if enabled {
            self.auto_block_attempted
                .lock()
                .expect("auto_block_attempted poisoned")
                .clear();
        }
        let ex = self.examiner();
        self.audit_ledger.record(AuditEntryInput {
            event_type: "AUTO_BLOCK_POLICY_CHANGED".to_string(),
            device_id: "system".to_string(),
            protocol: None,
            opcode_hex: None,
            verdict: None,
            summary_es: format!(
                "Auto-Bloquear Nuevos Dispositivos cambiado a: {}",
                if enabled { "ACTIVO" } else { "DESACTIVADO" }
            ),
            summary_en: format!(
                "Auto-Block New Devices set to: {}",
                if enabled { "ENABLED" } else { "DISABLED" }
            ),
            examiner: ex.examiner_name,
            case_number: ex.case_number,
        })?;
        Ok(enabled)
    }

    pub fn list_devices_read_only(&self) -> AegisResult<Vec<StorageDevice>> {
        let mut physical = self.os_adapter.list_devices().unwrap_or_default();
        let auth_map = self
            .authorized_physical_destinations
            .lock()
            .expect("authorized_physical_destinations poisoned")
            .clone();
        let err_map = self
            .physical_enforcement_errors
            .lock()
            .expect("physical_enforcement_errors poisoned")
            .clone();

        for dev in &mut physical {
            if dev.state == DeviceProtectionState::Unprotected {
                if let Some(reason) = auth_map.get(&dev.device_id) {
                    dev.state = DeviceProtectionState::AuthorizedDestination;
                    dev.last_authorization_reason = Some(reason.clone());
                } else if let Some(err) = err_map.get(&dev.device_id) {
                    dev.enforcement_error = Some(err.clone());
                }
            }
        }

        let mut virt = self.virtual_adapter.list_devices()?;
        physical.append(&mut virt);
        Ok(physical)
    }

    pub fn scan_devices(&self) -> AegisResult<Vec<StorageDevice>> {
        let auto_block = self
            .policy_config
            .lock()
            .expect("policy poisoned")
            .auto_block_new_devices;

        let mut physical = self.os_adapter.list_devices().unwrap_or_default();

        // Active OS-level Auto-Block enforcement for newly connected unprotected physical drives
        if auto_block {
            let mut need_rescan = false;
            for dev in &physical {
                if dev.is_boot_disk || dev.state != DeviceProtectionState::Unprotected {
                    continue;
                }
                let is_authorized = self
                    .authorized_physical_destinations
                    .lock()
                    .expect("authorized_physical_destinations poisoned")
                    .contains_key(&dev.device_id);
                if is_authorized {
                    continue;
                }
                let already_attempted = self
                    .auto_block_attempted
                    .lock()
                    .expect("auto_block_attempted poisoned")
                    .contains(&dev.device_id);
                if already_attempted {
                    continue;
                }

                self.auto_block_attempted
                    .lock()
                    .expect("auto_block_attempted poisoned")
                    .insert(dev.device_id.clone());

                match self.os_adapter.set_write_blocked(&dev.device_id, true) {
                    Ok(()) => {
                        self.physical_enforcement_errors
                            .lock()
                            .expect("physical_enforcement_errors poisoned")
                            .remove(&dev.device_id);
                        let ex = self.examiner();
                        let _ = self.audit_ledger.record(AuditEntryInput {
                            event_type: "AUTO_BLOCK_ENFORCED".to_string(),
                            device_id: dev.device_id.clone(),
                            protocol: None,
                            opcode_hex: None,
                            verdict: None,
                            summary_es: format!(
                                "Auto-Bloqueo aplicado y verificado en el SO sobre dispositivo fisico {}",
                                dev.device_id
                            ),
                            summary_en: format!(
                                "OS-level Auto-Block enforced and verified on physical device {}",
                                dev.device_id
                            ),
                            examiner: ex.examiner_name,
                            case_number: ex.case_number,
                        });
                        need_rescan = true;
                    }
                    Err(e) => {
                        self.physical_enforcement_errors
                            .lock()
                            .expect("physical_enforcement_errors poisoned")
                            .insert(dev.device_id.clone(), e.to_string());
                    }
                }
            }
            if need_rescan {
                physical = self.os_adapter.list_devices().unwrap_or_default();
            }
        }

        // Reconcile honest physical device states with explicit destination authorizations and errors
        let auth_map = self
            .authorized_physical_destinations
            .lock()
            .expect("authorized_physical_destinations poisoned")
            .clone();
        let err_map = self
            .physical_enforcement_errors
            .lock()
            .expect("physical_enforcement_errors poisoned")
            .clone();

        for dev in &mut physical {
            if dev.state == DeviceProtectionState::Unprotected {
                if let Some(reason) = auth_map.get(&dev.device_id) {
                    dev.state = DeviceProtectionState::AuthorizedDestination;
                    dev.last_authorization_reason = Some(reason.clone());
                } else if let Some(err) = err_map.get(&dev.device_id) {
                    dev.enforcement_error = Some(err.clone());
                }
            }
        }

        let mut virt = self.virtual_adapter.list_devices()?;
        physical.append(&mut virt);
        Ok(physical)
    }

    pub fn status(&self) -> AegisResult<EngineStatus> {
        let devices = self.scan_devices()?;
        let protected = devices
            .iter()
            .filter(|d| d.state == DeviceProtectionState::WriteBlocked)
            .count();
        let authorized = devices
            .iter()
            .filter(|d| d.state == DeviceProtectionState::AuthorizedDestination)
            .count();
        let trusted = devices
            .iter()
            .filter(|d| d.state == DeviceProtectionState::TrustedSystem)
            .count();
        let entries = self.audit_ledger.entries()?;
        let chain_valid = self.audit_ledger.verify_chain_integrity().unwrap_or(false);
        let auto_block = self
            .policy_config
            .lock()
            .expect("policy poisoned")
            .auto_block_new_devices;

        Ok(EngineStatus {
            platform: platform_name(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            auto_block_new_devices: auto_block,
            audit_chain_valid: chain_valid,
            audit_entry_count: entries.len(),
            protected_device_count: protected,
            authorized_destination_count: authorized,
            trusted_system_count: trusted,
            examiner: self.examiner(),
        })
    }

    pub fn block_device(&self, device_id: &str) -> AegisResult<StorageDevice> {
        let virt_list = self.virtual_adapter.list_devices()?;
        if virt_list.iter().any(|d| d.device_id == device_id) {
            self.virtual_adapter.set_write_blocked(device_id, true)?;
            let updated = self
                .virtual_adapter
                .list_devices()?
                .into_iter()
                .find(|d| d.device_id == device_id)
                .ok_or_else(|| AegisError::DeviceNotFound(device_id.to_string()))?;
            let ex = self.examiner();
            self.audit_ledger.record(AuditEntryInput {
                event_type: "DEVICE_WRITE_BLOCKED".to_string(),
                device_id: device_id.to_string(),
                protocol: None,
                opcode_hex: None,
                verdict: None,
                summary_es: format!("Bloqueo de escritura activado en dispositivo {}", device_id),
                summary_en: format!("Write-block enforced on device {}", device_id),
                examiner: ex.examiner_name,
                case_number: ex.case_number,
            })?;
            self.event_bus.publish(
                "DEVICE_WRITE_BLOCKED",
                device_id,
                &format!("Dispositivo {} protegido en modo Solo Lectura.", device_id),
                &format!("Device {} protected in Read-Only mode.", device_id),
                "SUCCESS",
            );
            return Ok(updated);
        }

        // Physical OS device path
        self.os_adapter.set_write_blocked(device_id, true)?;
        self.authorized_physical_destinations
            .lock()
            .expect("authorized_physical_destinations poisoned")
            .remove(device_id);
        self.physical_enforcement_errors
            .lock()
            .expect("physical_enforcement_errors poisoned")
            .remove(device_id);
        let updated = self
            .os_adapter
            .list_devices()?
            .into_iter()
            .find(|d| d.device_id == device_id || d.device_path == device_id)
            .ok_or_else(|| AegisError::DeviceNotFound(device_id.to_string()))?;
        let ex = self.examiner();
        self.audit_ledger.record(AuditEntryInput {
            event_type: "DEVICE_WRITE_BLOCKED".to_string(),
            device_id: updated.device_id.clone(),
            protocol: None,
            opcode_hex: None,
            verdict: None,
            summary_es: format!(
                "Bloqueo de escritura activado en dispositivo fisico {}",
                updated.device_id
            ),
            summary_en: format!(
                "Write-block enforced on physical device {}",
                updated.device_id
            ),
            examiner: ex.examiner_name,
            case_number: ex.case_number,
        })?;
        self.event_bus.publish(
            "DEVICE_WRITE_BLOCKED",
            &updated.device_id,
            &format!(
                "Dispositivo fisico {} protegido en modo Solo Lectura.",
                updated.device_id
            ),
            &format!(
                "Physical device {} protected in Read-Only mode.",
                updated.device_id
            ),
            "SUCCESS",
        );
        Ok(updated)
    }

    pub fn authorize_destination(
        &self,
        device_id: &str,
        justification: &str,
        confirmation_token: &str,
    ) -> AegisResult<StorageDevice> {
        let virt_list = self.virtual_adapter.list_devices()?;
        if virt_list.iter().any(|d| d.device_id == device_id) {
            let updated = self.virtual_adapter.authorize_destination(
                device_id,
                justification,
                confirmation_token,
            )?;
            let ex = self.examiner();
            self.audit_ledger.record(AuditEntryInput {
                event_type: "DESTINATION_AUTHORIZED_RW".to_string(),
                device_id: device_id.to_string(),
                protocol: None,
                opcode_hex: None,
                verdict: None,
                summary_es: format!(
                    "ALERTA: Dispositivo {} autorizado como destino Lectura/Escritura. Motivo: {}",
                    device_id, justification
                ),
                summary_en: format!(
                    "ALERT: Device {} authorized as Read/Write destination. Reason: {}",
                    device_id, justification
                ),
                examiner: ex.examiner_name,
                case_number: ex.case_number,
            })?;
            self.event_bus.publish(
                "DESTINATION_AUTHORIZED_RW",
                device_id,
                &format!("Destino Lectura/Escritura autorizado en {}.", device_id),
                &format!("Read/Write destination authorized on {}.", device_id),
                "WARNING",
            );
            return Ok(updated);
        }

        // Validate state machine rules even for physical devices
        let mut dev = self
            .os_adapter
            .list_devices()?
            .into_iter()
            .find(|d| d.device_id == device_id || d.device_path == device_id)
            .ok_or_else(|| AegisError::DeviceNotFound(device_id.to_string()))?;
        DeviceProtectionStateMachine::transition_to_authorized_destination(
            &mut dev,
            justification,
            confirmation_token,
        )?;
        self.os_adapter.set_write_blocked(device_id, false)?;
        self.authorized_physical_destinations
            .lock()
            .expect("authorized_physical_destinations poisoned")
            .insert(dev.device_id.clone(), justification.trim().to_string());
        self.physical_enforcement_errors
            .lock()
            .expect("physical_enforcement_errors poisoned")
            .remove(&dev.device_id);
        let ex = self.examiner();
        self.audit_ledger.record(AuditEntryInput {
            event_type: "DESTINATION_AUTHORIZED_RW".to_string(),
            device_id: dev.device_id.clone(),
            protocol: None,
            opcode_hex: None,
            verdict: None,
            summary_es: format!(
                "ALERTA: Dispositivo fisico {} autorizado como destino Lectura/Escritura. Motivo: {}",
                dev.device_id, justification
            ),
            summary_en: format!(
                "ALERT: Physical device {} authorized as Read/Write destination. Reason: {}",
                dev.device_id, justification
            ),
            examiner: ex.examiner_name,
            case_number: ex.case_number,
        })?;
        self.event_bus.publish(
            "DESTINATION_AUTHORIZED_RW",
            &dev.device_id,
            &format!(
                "Destino Lectura/Escritura autorizado en dispositivo fisico {}.",
                dev.device_id
            ),
            &format!(
                "Read/Write destination authorized on physical device {}.",
                dev.device_id
            ),
            "WARNING",
        );
        Ok(dev)
    }

    pub fn block_all_external(&self) -> AegisResult<usize> {
        let mut count = 0usize;
        self.authorized_physical_destinations
            .lock()
            .expect("authorized_physical_destinations poisoned")
            .clear();
        self.auto_block_attempted
            .lock()
            .expect("auto_block_attempted poisoned")
            .clear();

        for dev in self.os_adapter.list_devices().unwrap_or_default() {
            if !dev.is_boot_disk {
                match self.block_device(&dev.device_id) {
                    Ok(_) => count += 1,
                    Err(e) => {
                        self.physical_enforcement_errors
                            .lock()
                            .expect("physical_enforcement_errors poisoned")
                            .insert(dev.device_id.clone(), e.to_string());
                    }
                }
            }
        }
        for dev in self.virtual_adapter.list_devices()? {
            if !dev.is_boot_disk {
                self.block_device(&dev.device_id)?;
                count += 1;
            }
        }
        self.event_bus.publish(
            "EMERGENCY_BLOCK_ALL",
            "all-external",
            &format!(
                "Bloqueo de emergencia aplicado a {} dispositivos externos.",
                count
            ),
            &format!(
                "Emergency write-block applied to {} external devices.",
                count
            ),
            "CRITICAL",
        );
        Ok(count)
    }

    pub fn inspect_command(
        &self,
        req: &CommandInspectionRequest,
    ) -> AegisResult<CommandInspectionOutcome> {
        let devices = self.scan_devices()?;
        let state = devices
            .iter()
            .find(|d| d.device_id == req.device_id)
            .map(|d| d.state)
            .unwrap_or(DeviceProtectionState::WriteBlocked);

        let ex = self.examiner();
        let outcome = self
            .inspection_chain
            .inspect(req, state, &ex, &self.audit_ledger)?;

        if !outcome.allowed {
            self.event_bus.publish(
                "COMMAND_REFUSED",
                &req.device_id,
                &outcome.classification.explanation_es,
                &outcome.classification.explanation_en,
                "BLOCKED",
            );
        }
        Ok(outcome)
    }

    pub fn run_daubert_validation(&self) -> AegisResult<DaubertValidationReport> {
        let witness_path = self.virtual_workdir.join("daubert_witness_media.img");
        let ex = self.examiner();
        let report = DaubertValidator::run_three_stage_validation(
            &witness_path,
            512 * 1024,
            &ex,
            &self.audit_ledger,
        )?;
        self.event_bus.publish(
            "DAUBERT_VALIDATION_COMPLETE",
            &report.witness_device_id,
            if report.overall_passed {
                "Validacion empirica Daubert / NIST CFTT APROBADA (integridad bit-a-bit 100%)."
            } else {
                "Validacion empirica Daubert / NIST CFTT FALLIDA."
            },
            if report.overall_passed {
                "Daubert / NIST CFTT empirical validation PASSED (100% bit-for-bit integrity)."
            } else {
                "Daubert / NIST CFTT empirical validation FAILED."
            },
            if report.overall_passed {
                "SUCCESS"
            } else {
                "CRITICAL"
            },
        );
        Ok(report)
    }

    pub fn audit_entries(&self) -> AegisResult<Vec<AuditEntry>> {
        self.audit_ledger.entries()
    }

    pub fn verify_audit_chain(&self) -> AegisResult<bool> {
        self.audit_ledger.verify_chain_integrity()
    }

    pub fn recent_events(&self) -> Vec<ForensicEvent> {
        self.event_bus.recent()
    }
}
