use crate::domain::{AegisResult, AuditEntry, StorageDevice};
use serde::{Deserialize, Serialize};

/// Hexagonal Port for block device discovery, protection enforcement, and safe I/O.
pub trait BlockDevicePort: Send + Sync {
    fn strategy_name(&self) -> &'static str;
    fn list_devices(&self) -> AegisResult<Vec<StorageDevice>>;
    fn set_write_blocked(&self, device_id: &str, blocked: bool) -> AegisResult<()>;
    fn read_sectors(&self, device_id: &str, lba: u64, count: usize) -> AegisResult<Vec<u8>>;
    fn attempt_write_sectors(&self, device_id: &str, lba: u64, data: &[u8]) -> AegisResult<()>;
}

/// Hexagonal Port for append-only cryptographically hash-chained audit logging.
pub trait AuditLedgerPort: Send + Sync {
    fn append(&self, entry: AuditEntry) -> AegisResult<AuditEntry>;
    fn entries(&self) -> AegisResult<Vec<AuditEntry>>;
    fn verify_chain_integrity(&self) -> AegisResult<bool>;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustedDevicePolicy {
    pub device_id: String,
    pub serial: String,
    #[serde(default)]
    pub hardware_identity: String,
    #[serde(default)]
    pub size_bytes: u64,
    pub auto_block_override: bool,
    pub reason: String,
    pub updated_at_utc: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedPolicyConfig {
    pub auto_block_new_devices: bool,
    pub trusted_devices: Vec<TrustedDevicePolicy>,
}

impl Default for PersistedPolicyConfig {
    fn default() -> Self {
        Self {
            auto_block_new_devices: true,
            trusted_devices: Vec::new(),
        }
    }
}

/// Hexagonal Port for persisting device trust policies (`trusted_devices.json`).
pub trait PolicyStorePort: Send + Sync {
    fn load(&self) -> AegisResult<PersistedPolicyConfig>;
    fn save(&self, config: &PersistedPolicyConfig) -> AegisResult<()>;
}
