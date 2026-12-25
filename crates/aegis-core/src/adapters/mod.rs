use crate::domain::{
    compute_hardware_identity, AegisError, AegisResult, DeviceProtectionState, StorageDevice,
};
use crate::patterns::{DeviceProtectionStateMachine, WriteBlockerStrategy};
use crate::ports::{BlockDevicePort, PersistedPolicyConfig, PolicyStorePort};
use aegis_hal_ffi::{enumerate_native_devices, set_native_read_only, BusType};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Adapter bridging the C++20 OS-specific HAL (macOS DiskArb / Linux ioctl / Windows Win32 IOCTLs).
pub struct OsNativeBlockAdapter;

impl BlockDevicePort for OsNativeBlockAdapter {
    fn strategy_name(&self) -> &'static str {
        "OsNativeStrategy"
    }

    fn list_devices(&self) -> AegisResult<Vec<StorageDevice>> {
        let native = enumerate_native_devices(64);
        Ok(native
            .into_iter()
            .map(|d| {
                let state = if d.is_boot_disk {
                    DeviceProtectionState::TrustedSystem
                } else if d.is_read_only {
                    DeviceProtectionState::WriteBlocked
                } else {
                    DeviceProtectionState::Unprotected
                };
                let (hardware_identity, identity_persistable) =
                    compute_hardware_identity(&d.serial, d.size_bytes, &d.device_id);
                StorageDevice {
                    device_id: d.device_id,
                    device_path: d.device_path,
                    vendor: d.vendor,
                    model: d.model,
                    firmware_revision: d.firmware_revision,
                    serial: d.serial,
                    hardware_identity,
                    identity_persistable,
                    policy_remembered: false,
                    bus_type: d.bus_type,
                    size_bytes: d.size_bytes,
                    sector_size: d.sector_size,
                    physical_sector_size: if d.physical_sector_size > 0 {
                        d.physical_sector_size
                    } else {
                        d.sector_size
                    },
                    sector_alignment: if d.sector_alignment.is_empty() {
                        "512n".to_string()
                    } else {
                        d.sector_alignment
                    },
                    partition_style: if d.partition_style.is_empty() {
                        "UNKNOWN".to_string()
                    } else {
                        d.partition_style
                    },
                    partition_count: d.partition_count,
                    partitions_summary: d.partitions_summary,
                    bridge_type: d.bridge_type,
                    hpa_dco_status: if d.hpa_dco_status.is_empty() {
                        "UNVERIFIED".to_string()
                    } else {
                        d.hpa_dco_status
                    },
                    kernel_filter_active: d.kernel_filter_active,
                    state,
                    is_boot_disk: d.is_boot_disk,
                    is_ssd: d.is_ssd,
                    hpa_detected: d.hpa_detected,
                    dco_detected: d.dco_detected,
                    smart_supported: d.smart_supported,
                    mount_point: d.mount_point,
                    is_virtual: false,
                    last_authorization_reason: None,
                    enforcement_error: None,
                    blocked_command_count: 0,
                }
            })
            .collect())
    }

    fn set_write_blocked(&self, device_id: &str, blocked: bool) -> AegisResult<()> {
        let devices = self.list_devices()?;
        let dev = devices
            .into_iter()
            .find(|d| d.device_id == device_id || d.device_path == device_id)
            .ok_or_else(|| AegisError::DeviceNotFound(device_id.to_string()))?;

        if dev.is_boot_disk {
            return Err(AegisError::BootDiskProtectionViolation(dev.device_id));
        }
        set_native_read_only(&dev.device_path, blocked).map_err(AegisError::Hal)
    }

    fn read_sectors(&self, device_id: &str, _lba: u64, _count: usize) -> AegisResult<Vec<u8>> {
        Err(AegisError::Hal(format!(
            "Raw physical sector read on '{}' requires elevated OS block handle; use acquire-raw or VirtualBlockDeviceAdapter for non-elevated tests",
            device_id
        )))
    }

    fn attempt_write_sectors(&self, device_id: &str, _lba: u64, _data: &[u8]) -> AegisResult<()> {
        Err(AegisError::WriteBlocked {
            device_id: device_id.to_string(),
            reason:
                "Safety invariant: OsNativeBlockAdapter never issues raw physical sector writes"
                    .to_string(),
        })
    }
}

pub struct OsNativeStrategy {
    adapter: OsNativeBlockAdapter,
}

impl Default for OsNativeStrategy {
    fn default() -> Self {
        Self {
            adapter: OsNativeBlockAdapter,
        }
    }
}

impl WriteBlockerStrategy for OsNativeStrategy {
    fn name(&self) -> &'static str {
        "OsNativeStrategy"
    }

    fn port(&self) -> &dyn BlockDevicePort {
        &self.adapter
    }
}

/// Safe, deterministic, file-backed VirtualBlockDeviceAdapter for CI/CD & Daubert witness validation.
#[derive(Debug, Clone)]
struct VirtualDiskEntry {
    device: StorageDevice,
    backing_path: PathBuf,
}

pub struct VirtualBlockDeviceAdapter {
    disks: Mutex<HashMap<String, VirtualDiskEntry>>,
}

impl Default for VirtualBlockDeviceAdapter {
    fn default() -> Self {
        Self::new()
    }
}

impl VirtualBlockDeviceAdapter {
    pub fn new() -> Self {
        Self {
            disks: Mutex::new(HashMap::new()),
        }
    }

    /// Registers a file-backed virtual forensic disk (creating deterministic witness data if absent).
    pub fn register_virtual_disk(
        &self,
        device_id: &str,
        backing_path: impl AsRef<Path>,
        bus_type: BusType,
        size_bytes: u64,
        is_ssd: bool,
        write_blocked: bool,
    ) -> AegisResult<StorageDevice> {
        let path = backing_path.as_ref().to_path_buf();
        if !path.exists() {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            let mut file = File::create(&path)?;
            let mut remaining = size_bytes as usize;
            let mut block_idx: u64 = 0;
            while remaining > 0 {
                let chunk_len = remaining.min(512);
                let mut sector = vec![0u8; chunk_len];
                let header = format!("AEGIS-WITNESS-SECTOR-{:08X}-", block_idx);
                let hbytes = header.as_bytes();
                let copy_len = hbytes.len().min(chunk_len);
                sector[..copy_len].copy_from_slice(&hbytes[..copy_len]);
                file.write_all(&sector)?;
                remaining -= chunk_len;
                block_idx += 1;
            }
            file.flush()?;
        }

        let actual_size = std::fs::metadata(&path)?.len();
        let serial = format!("AEGIS-VSN-{}", device_id.to_uppercase());
        let (hardware_identity, identity_persistable) =
            compute_hardware_identity(&serial, actual_size, device_id);
        let dev = StorageDevice {
            device_id: device_id.to_string(),
            device_path: path.display().to_string(),
            vendor: "Aegis Virtual Lab".to_string(),
            model: format!("Aegis Virtual {:?} Witness Media", bus_type),
            firmware_revision: "1.1".to_string(),
            serial,
            hardware_identity,
            identity_persistable,
            policy_remembered: false,
            bus_type,
            size_bytes: actual_size,
            sector_size: 512,
            physical_sector_size: 512,
            sector_alignment: "512n".to_string(),
            partition_style: "RAW".to_string(),
            partition_count: 0,
            partitions_summary: "Virtual forensic witness image".to_string(),
            bridge_type: "Aegis Virtual Block Bus".to_string(),
            hpa_dco_status: "NONE".to_string(),
            kernel_filter_active: true,
            state: if write_blocked {
                DeviceProtectionState::WriteBlocked
            } else {
                DeviceProtectionState::AuthorizedDestination
            },
            is_boot_disk: false,
            is_ssd,
            hpa_detected: false,
            dco_detected: false,
            smart_supported: true,
            mount_point: format!("/mnt/aegis-virtual/{}", device_id),
            is_virtual: true,
            last_authorization_reason: None,
            enforcement_error: None,
            blocked_command_count: 0,
        };

        self.disks.lock().expect("virtual disks poisoned").insert(
            device_id.to_string(),
            VirtualDiskEntry {
                device: dev.clone(),
                backing_path: path,
            },
        );

        Ok(dev)
    }

    pub fn authorize_destination(
        &self,
        device_id: &str,
        justification: &str,
        confirmation_token: &str,
    ) -> AegisResult<StorageDevice> {
        let mut guard = self.disks.lock().expect("virtual disks poisoned");
        let entry = guard
            .get_mut(device_id)
            .ok_or_else(|| AegisError::DeviceNotFound(device_id.to_string()))?;
        DeviceProtectionStateMachine::transition_to_authorized_destination(
            &mut entry.device,
            justification,
            confirmation_token,
        )?;
        Ok(entry.device.clone())
    }
}

impl BlockDevicePort for VirtualBlockDeviceAdapter {
    fn strategy_name(&self) -> &'static str {
        "VirtualBlockDeviceStrategy"
    }

    fn list_devices(&self) -> AegisResult<Vec<StorageDevice>> {
        let guard = self.disks.lock().expect("virtual disks poisoned");
        Ok(guard.values().map(|e| e.device.clone()).collect())
    }

    fn set_write_blocked(&self, device_id: &str, blocked: bool) -> AegisResult<()> {
        let mut guard = self.disks.lock().expect("virtual disks poisoned");
        let entry = guard
            .get_mut(device_id)
            .ok_or_else(|| AegisError::DeviceNotFound(device_id.to_string()))?;
        if blocked {
            DeviceProtectionStateMachine::transition_to_write_blocked(&mut entry.device)?;
        } else {
            entry.device.state = DeviceProtectionState::AuthorizedDestination;
        }
        Ok(())
    }

    fn read_sectors(&self, device_id: &str, lba: u64, count: usize) -> AegisResult<Vec<u8>> {
        let guard = self.disks.lock().expect("virtual disks poisoned");
        let entry = guard
            .get(device_id)
            .ok_or_else(|| AegisError::DeviceNotFound(device_id.to_string()))?;
        let sec_sz = entry.device.sector_size as usize;
        let mut file = File::open(&entry.backing_path)?;
        file.seek(SeekFrom::Start(lba * sec_sz as u64))?;
        let mut buf = vec![0u8; count * sec_sz];
        let n = file.read(&mut buf)?;
        buf.truncate(n);
        Ok(buf)
    }

    fn attempt_write_sectors(&self, device_id: &str, lba: u64, data: &[u8]) -> AegisResult<()> {
        let mut guard = self.disks.lock().expect("virtual disks poisoned");
        let entry = guard
            .get_mut(device_id)
            .ok_or_else(|| AegisError::DeviceNotFound(device_id.to_string()))?;

        if entry.device.state != DeviceProtectionState::AuthorizedDestination {
            entry.device.blocked_command_count += 1;
            return Err(AegisError::WriteBlocked {
                device_id: device_id.to_string(),
                reason: format!(
                    "Write to LBA {} ({} bytes) refused: device is in {:?} state",
                    lba,
                    data.len(),
                    entry.device.state
                ),
            });
        }

        let sec_sz = entry.device.sector_size as u64;
        let mut file = OpenOptions::new().write(true).open(&entry.backing_path)?;
        file.seek(SeekFrom::Start(lba * sec_sz))?;
        file.write_all(data)?;
        file.flush()?;
        Ok(())
    }
}

pub struct VirtualBlockDeviceStrategy {
    adapter: std::sync::Arc<VirtualBlockDeviceAdapter>,
}

impl VirtualBlockDeviceStrategy {
    pub fn new(adapter: std::sync::Arc<VirtualBlockDeviceAdapter>) -> Self {
        Self { adapter }
    }
}

impl WriteBlockerStrategy for VirtualBlockDeviceStrategy {
    fn name(&self) -> &'static str {
        "VirtualBlockDeviceStrategy"
    }

    fn port(&self) -> &dyn BlockDevicePort {
        self.adapter.as_ref()
    }
}

/// JSON-backed Policy Store (`trusted_devices.json`).
pub struct JsonPolicyStore {
    path: PathBuf,
}

impl JsonPolicyStore {
    pub fn new(path: impl AsRef<Path>) -> Self {
        Self {
            path: path.as_ref().to_path_buf(),
        }
    }
}

impl PolicyStorePort for JsonPolicyStore {
    fn load(&self) -> AegisResult<PersistedPolicyConfig> {
        if !self.path.exists() {
            return Ok(PersistedPolicyConfig::default());
        }
        let content = std::fs::read_to_string(&self.path)?;
        Ok(serde_json::from_str(&content)?)
    }

    fn save(&self, config: &PersistedPolicyConfig) -> AegisResult<()> {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let json = serde_json::to_string_pretty(config)?;
        std::fs::write(&self.path, json)?;
        Ok(())
    }
}
