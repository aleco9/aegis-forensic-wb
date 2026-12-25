use aegis_hal_ffi::{BusType, CommandClassification, CommandProtocol, CommandVerdict};
use chrono::{DateTime, Local, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AegisError {
    #[error("Device not found: {0}")]
    DeviceNotFound(String),
    #[error("Safety violation: cannot write-block OS boot disk '{0}'")]
    BootDiskProtectionViolation(String),
    #[error("Authorization rejected: {0}")]
    AuthorizationRejected(String),
    #[error("Write refused on protected device '{device_id}': {reason}")]
    WriteBlocked { device_id: String, reason: String },
    #[error("Audit ledger integrity compromised at index {index}: {details}")]
    AuditIntegrityError { index: usize, details: String },
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("Native HAL error: {0}")]
    Hal(String),
}

pub type AegisResult<T> = Result<T, AegisError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DeviceProtectionState {
    WriteBlocked,
    Unprotected,
    AuthorizedDestination,
    TrustedSystem,
    Quarantined,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageDevice {
    pub device_id: String,
    pub device_path: String,
    #[serde(default)]
    pub vendor: String,
    pub model: String,
    #[serde(default)]
    pub firmware_revision: String,
    pub serial: String,
    #[serde(default)]
    pub hardware_identity: String,
    #[serde(default)]
    pub identity_persistable: bool,
    #[serde(default)]
    pub policy_remembered: bool,
    pub bus_type: BusType,
    pub size_bytes: u64,
    pub sector_size: u32,
    #[serde(default)]
    pub physical_sector_size: u32,
    #[serde(default)]
    pub sector_alignment: String,
    #[serde(default)]
    pub partition_style: String,
    #[serde(default)]
    pub partition_count: u32,
    #[serde(default)]
    pub partitions_summary: String,
    #[serde(default)]
    pub bridge_type: String,
    #[serde(default)]
    pub hpa_dco_status: String,
    #[serde(default)]
    pub kernel_filter_active: bool,
    pub state: DeviceProtectionState,
    pub is_boot_disk: bool,
    pub is_ssd: bool,
    pub hpa_detected: bool,
    pub dco_detected: bool,
    pub smart_supported: bool,
    pub mount_point: String,
    pub is_virtual: bool,
    pub last_authorization_reason: Option<String>,
    #[serde(default)]
    pub enforcement_error: Option<String>,
    pub blocked_command_count: u64,
}

/// Computes a deterministic physical identity (`S:<serial>|<size_bytes>`) when the serial is
/// unique and non-generic; otherwise marks the device as ephemeral-only to prevent collisions
/// across generic USB card readers.
pub fn compute_hardware_identity(serial: &str, size_bytes: u64, device_id: &str) -> (String, bool) {
    let clean = serial.trim();
    let lower = clean.to_ascii_lowercase();
    let generic = clean.len() < 4
        || size_bytes == 0
        || lower == device_id.to_ascii_lowercase()
        || lower == "00000000"
        || lower == "unknown"
        || lower == "none"
        || lower.chars().all(|c| c == '0' || c == 'f' || c == ' ');
    if generic {
        (format!("EPHEMERAL:{}", device_id), false)
    } else {
        (format!("S:{}|{}", clean, size_bytes), true)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceSelfTestReport {
    pub device_id: String,
    pub hardware_identity: String,
    pub is_virtual: bool,
    pub passed: bool,
    pub os_read_only_verified: bool,
    pub write_probe_refused: bool,
    pub lba0_read_verified: bool,
    pub os_error_code: u32,
    pub lba0_hex_preview: String,
    pub detail_es: String,
    pub detail_en: String,
    pub timestamp: DualTimestamp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmartHealthSnapshot {
    pub device_id: String,
    pub available: bool,
    pub predict_failure: bool,
    pub temperature_celsius: Option<i32>,
    pub health_status: String,
    pub detail_es: String,
    pub detail_en: String,
    pub timestamp: DualTimestamp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExaminerProfile {
    pub examiner_name: String,
    pub badge_or_license: String,
    pub laboratory: String,
    pub case_number: String,
    pub evidence_item_id: String,
    pub language: String,
}

impl Default for ExaminerProfile {
    fn default() -> Self {
        Self {
            examiner_name: "Perito Informatico Forense".to_string(),
            badge_or_license: "PER-DFIR-001".to_string(),
            laboratory: "Laboratorio de Informatica Forense Aegis".to_string(),
            case_number: "EXP-2026-0001".to_string(),
            evidence_item_id: "IND-001".to_string(),
            language: "es".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DualTimestamp {
    pub utc: DateTime<Utc>,
    pub local: String,
}

impl DualTimestamp {
    pub fn now() -> Self {
        let utc = Utc::now();
        let local = Local::now().format("%Y-%m-%dT%H:%M:%S%:z").to_string();
        Self { utc, local }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandInspectionRequest {
    pub device_id: String,
    pub protocol: CommandProtocol,
    pub opcode: u8,
    pub sub_opcode: u8,
    pub lba: Option<u64>,
    pub byte_length: Option<usize>,
    pub process_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandInspectionOutcome {
    pub device_id: String,
    pub allowed: bool,
    pub handled_by: String,
    pub classification: CommandClassification,
    pub timestamp: DualTimestamp,
    pub audit_entry_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub sequence: u64,
    pub entry_id: String,
    pub timestamp: DualTimestamp,
    pub event_type: String,
    pub device_id: String,
    pub protocol: Option<String>,
    pub opcode_hex: Option<String>,
    pub verdict: Option<CommandVerdict>,
    pub summary_es: String,
    pub summary_en: String,
    pub examiner: String,
    pub case_number: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MultiHashDigest {
    pub target_path: String,
    pub bytes_processed: u64,
    pub sha256: String,
    pub blake3: String,
    pub md5: String,
    pub sha1: String,
    pub elapsed_ms: u128,
    pub timestamp: DualTimestamp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SectorIoError {
    pub sector_index: u64,
    pub byte_offset: u64,
    pub error_message: String,
    pub zero_filled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawAcquisitionReport {
    pub source_path: String,
    pub destination_path: String,
    pub sector_size: u32,
    pub total_sectors: u64,
    pub bytes_copied: u64,
    pub bad_sectors: Vec<SectorIoError>,
    pub source_hashes: MultiHashDigest,
    pub verified_match: bool,
    pub timestamp: DualTimestamp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaubertStageResult {
    pub stage_number: u8,
    pub stage_name_es: String,
    pub stage_name_en: String,
    pub passed: bool,
    pub details_es: String,
    pub details_en: String,
    pub commands_tested: usize,
    pub commands_blocked: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaubertValidationReport {
    pub report_id: String,
    pub generated_at: DualTimestamp,
    pub host_platform: String,
    pub examiner: ExaminerProfile,
    pub witness_device_id: String,
    pub witness_image_path: String,
    pub witness_size_bytes: u64,
    pub pre_test_hashes: MultiHashDigest,
    pub post_test_hashes: MultiHashDigest,
    pub bit_for_bit_identical: bool,
    pub audit_chain_valid: bool,
    pub audit_entries_recorded: usize,
    pub overall_passed: bool,
    pub stages: Vec<DaubertStageResult>,
    pub ssd_gc_disclosure_es: String,
    pub ssd_gc_disclosure_en: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForensicEvent {
    pub event_id: String,
    pub timestamp: DualTimestamp,
    pub kind: String,
    pub device_id: String,
    pub message_es: String,
    pub message_en: String,
    pub severity: String,
}
