use serde::{Deserialize, Serialize};
use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int};

#[repr(C)]
#[derive(Debug, Clone)]
struct CAegisCommandClassification {
    protocol: u8,
    opcode: u8,
    sub_opcode: u8,
    verdict: u8,
    is_mutating: u8,
    is_allowed_read_only: u8,
    mnemonic: [c_char; 64],
    category: [c_char; 32],
    explanation_es: [c_char; 256],
    explanation_en: [c_char; 256],
    nist_cftt_ref: [c_char; 64],
}

impl Default for CAegisCommandClassification {
    fn default() -> Self {
        Self {
            protocol: 0,
            opcode: 0,
            sub_opcode: 0,
            verdict: 0,
            is_mutating: 0,
            is_allowed_read_only: 0,
            mnemonic: [0; 64],
            category: [0; 32],
            explanation_es: [0; 256],
            explanation_en: [0; 256],
            nist_cftt_ref: [0; 64],
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone)]
struct CAegisDeviceDescriptor {
    device_id: [c_char; 128],
    device_path: [c_char; 256],
    vendor: [c_char; 128],
    model: [c_char; 128],
    firmware_revision: [c_char; 64],
    serial: [c_char; 128],
    bus_type: u8,
    size_bytes: u64,
    sector_size: u32,
    physical_sector_size: u32,
    sector_alignment: [c_char; 16],
    partition_style: [c_char; 16],
    partition_count: u32,
    partitions_summary: [c_char; 256],
    bridge_type: [c_char; 64],
    hpa_dco_status: [c_char; 32],
    kernel_filter_active: u8,
    is_read_only: u8,
    is_boot_disk: u8,
    is_ssd: u8,
    hpa_detected: u8,
    dco_detected: u8,
    smart_supported: u8,
    mount_point: [c_char; 256],
}

impl Default for CAegisDeviceDescriptor {
    fn default() -> Self {
        Self {
            device_id: [0; 128],
            device_path: [0; 256],
            vendor: [0; 128],
            model: [0; 128],
            firmware_revision: [0; 64],
            serial: [0; 128],
            bus_type: 0,
            size_bytes: 0,
            sector_size: 512,
            physical_sector_size: 512,
            sector_alignment: [0; 16],
            partition_style: [0; 16],
            partition_count: 0,
            partitions_summary: [0; 256],
            bridge_type: [0; 64],
            hpa_dco_status: [0; 32],
            kernel_filter_active: 0,
            is_read_only: 0,
            is_boot_disk: 0,
            is_ssd: 0,
            hpa_detected: 0,
            dco_detected: 0,
            smart_supported: 0,
            mount_point: [0; 256],
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone)]
struct CAegisDriverHealth {
    platform: [c_char; 32],
    driver_name: [c_char; 64],
    driver_mode: [c_char; 64],
    abi_version: [c_char; 32],
    os_version: [c_char; 128],
    kernel_protection_active: u8,
}

impl Default for CAegisDriverHealth {
    fn default() -> Self {
        Self {
            platform: [0; 32],
            driver_name: [0; 64],
            driver_mode: [0; 64],
            abi_version: [0; 32],
            os_version: [0; 128],
            kernel_protection_active: 0,
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone)]
struct CAegisSelfTestResult {
    passed: u8,
    os_read_only_verified: u8,
    write_probe_refused: u8,
    lba0_read_verified: u8,
    os_error_code: u32,
    lba0_hex_preview: [c_char; 32],
    detail_es: [c_char; 256],
    detail_en: [c_char; 256],
}

impl Default for CAegisSelfTestResult {
    fn default() -> Self {
        Self {
            passed: 0,
            os_read_only_verified: 0,
            write_probe_refused: 0,
            lba0_read_verified: 0,
            os_error_code: 0,
            lba0_hex_preview: [0; 32],
            detail_es: [0; 256],
            detail_en: [0; 256],
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone)]
struct CAegisSmartSnapshot {
    available: u8,
    predict_failure: u8,
    temperature_celsius: i32,
    health_status: [c_char; 32],
    detail_es: [c_char; 256],
    detail_en: [c_char; 256],
}

impl Default for CAegisSmartSnapshot {
    fn default() -> Self {
        Self {
            available: 0,
            predict_failure: 0,
            temperature_celsius: -1,
            health_status: [0; 32],
            detail_es: [0; 256],
            detail_en: [0; 256],
        }
    }
}

extern "C" {
    fn aegis_classify_command(
        protocol: u8,
        opcode: u8,
        sub_opcode: u8,
        out: *mut CAegisCommandClassification,
    ) -> c_int;

    fn aegis_hal_enumerate_devices(out_buf: *mut CAegisDeviceDescriptor, max_count: usize)
        -> c_int;

    fn aegis_hal_set_read_only(
        device_path: *const c_char,
        enable_ro: c_int,
        err_buf: *mut c_char,
        err_buf_len: usize,
    ) -> c_int;

    fn aegis_hal_get_read_only(
        device_path: *const c_char,
        out_is_ro: *mut c_int,
        err_buf: *mut c_char,
        err_buf_len: usize,
    ) -> c_int;

    fn aegis_hal_get_driver_health(out: *mut CAegisDriverHealth) -> c_int;

    fn aegis_hal_verify_write_block(
        device_path: *const c_char,
        out: *mut CAegisSelfTestResult,
    ) -> c_int;

    fn aegis_hal_read_smart(device_path: *const c_char, out: *mut CAegisSmartSnapshot) -> c_int;

    fn aegis_hal_get_block_size_bytes(device_path: *const c_char, out_bytes: *mut u64) -> c_int;

    fn aegis_hal_platform_name() -> *const c_char;
}

fn c_buf_to_string(buf: &[c_char]) -> String {
    unsafe { CStr::from_ptr(buf.as_ptr()) }
        .to_string_lossy()
        .into_owned()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum BusType {
    Unknown,
    Usb,
    Sata,
    Nvme,
    Virtual,
}

impl From<u8> for BusType {
    fn from(v: u8) -> Self {
        match v {
            1 => BusType::Usb,
            2 => BusType::Sata,
            3 => BusType::Nvme,
            4 => BusType::Virtual,
            _ => BusType::Unknown,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum CommandProtocol {
    Scsi = 1,
    Ata = 2,
    Nvme = 3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CommandVerdict {
    Allow,
    BlockWrite,
    BlockTrimUnmap,
    BlockHpaDco,
    BlockFormatSanitize,
    BlockUnknownFailClosed,
}

impl From<u8> for CommandVerdict {
    fn from(v: u8) -> Self {
        match v {
            0 => CommandVerdict::Allow,
            1 => CommandVerdict::BlockWrite,
            2 => CommandVerdict::BlockTrimUnmap,
            3 => CommandVerdict::BlockHpaDco,
            4 => CommandVerdict::BlockFormatSanitize,
            _ => CommandVerdict::BlockUnknownFailClosed,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandClassification {
    pub protocol: CommandProtocol,
    pub opcode: u8,
    pub sub_opcode: u8,
    pub verdict: CommandVerdict,
    pub is_mutating: bool,
    pub is_allowed_read_only: bool,
    pub mnemonic: String,
    pub category: String,
    pub explanation_es: String,
    pub explanation_en: String,
    pub nist_cftt_ref: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NativeDeviceDescriptor {
    pub device_id: String,
    pub device_path: String,
    pub vendor: String,
    pub model: String,
    pub firmware_revision: String,
    pub serial: String,
    pub bus_type: BusType,
    pub size_bytes: u64,
    pub sector_size: u32,
    pub physical_sector_size: u32,
    pub sector_alignment: String,
    pub partition_style: String,
    pub partition_count: u32,
    pub partitions_summary: String,
    pub bridge_type: String,
    pub hpa_dco_status: String,
    pub kernel_filter_active: bool,
    pub is_read_only: bool,
    pub is_boot_disk: bool,
    pub is_ssd: bool,
    pub hpa_detected: bool,
    pub dco_detected: bool,
    pub smart_supported: bool,
    pub mount_point: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriverHealth {
    pub platform: String,
    pub driver_name: String,
    pub driver_mode: String,
    pub abi_version: String,
    pub os_version: String,
    pub kernel_protection_active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NativeSelfTestResult {
    pub passed: bool,
    pub os_read_only_verified: bool,
    pub write_probe_refused: bool,
    pub lba0_read_verified: bool,
    pub os_error_code: u32,
    pub lba0_hex_preview: String,
    pub detail_es: String,
    pub detail_en: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NativeSmartSnapshot {
    pub available: bool,
    pub predict_failure: bool,
    pub temperature_celsius: Option<i32>,
    pub health_status: String,
    pub detail_es: String,
    pub detail_en: String,
}

pub fn classify_command(
    protocol: CommandProtocol,
    opcode: u8,
    sub_opcode: u8,
) -> CommandClassification {
    let mut raw = CAegisCommandClassification::default();
    unsafe {
        aegis_classify_command(protocol as u8, opcode, sub_opcode, &mut raw);
    }
    CommandClassification {
        protocol,
        opcode: raw.opcode,
        sub_opcode: raw.sub_opcode,
        verdict: CommandVerdict::from(raw.verdict),
        is_mutating: raw.is_mutating != 0,
        is_allowed_read_only: raw.is_allowed_read_only != 0,
        mnemonic: c_buf_to_string(&raw.mnemonic),
        category: c_buf_to_string(&raw.category),
        explanation_es: c_buf_to_string(&raw.explanation_es),
        explanation_en: c_buf_to_string(&raw.explanation_en),
        nist_cftt_ref: c_buf_to_string(&raw.nist_cftt_ref),
    }
}

pub fn enumerate_native_devices(max_count: usize) -> Vec<NativeDeviceDescriptor> {
    if max_count == 0 {
        return Vec::new();
    }
    let mut buf = vec![CAegisDeviceDescriptor::default(); max_count];
    let count = unsafe { aegis_hal_enumerate_devices(buf.as_mut_ptr(), max_count) };
    if count <= 0 {
        return Vec::new();
    }
    buf.into_iter()
        .take(count as usize)
        .map(|raw| NativeDeviceDescriptor {
            device_id: c_buf_to_string(&raw.device_id),
            device_path: c_buf_to_string(&raw.device_path),
            vendor: c_buf_to_string(&raw.vendor),
            model: c_buf_to_string(&raw.model),
            firmware_revision: c_buf_to_string(&raw.firmware_revision),
            serial: c_buf_to_string(&raw.serial),
            bus_type: BusType::from(raw.bus_type),
            size_bytes: raw.size_bytes,
            sector_size: raw.sector_size,
            physical_sector_size: raw.physical_sector_size,
            sector_alignment: c_buf_to_string(&raw.sector_alignment),
            partition_style: c_buf_to_string(&raw.partition_style),
            partition_count: raw.partition_count,
            partitions_summary: c_buf_to_string(&raw.partitions_summary),
            bridge_type: c_buf_to_string(&raw.bridge_type),
            hpa_dco_status: c_buf_to_string(&raw.hpa_dco_status),
            kernel_filter_active: raw.kernel_filter_active != 0,
            is_read_only: raw.is_read_only != 0,
            is_boot_disk: raw.is_boot_disk != 0,
            is_ssd: raw.is_ssd != 0,
            hpa_detected: raw.hpa_detected != 0,
            dco_detected: raw.dco_detected != 0,
            smart_supported: raw.smart_supported != 0,
            mount_point: c_buf_to_string(&raw.mount_point),
        })
        .collect()
}

pub fn get_native_read_only(device_path: &str) -> Result<bool, String> {
    let c_path = CString::new(device_path).map_err(|e| e.to_string())?;
    let mut is_ro: c_int = 0;
    let mut err_buf = [0 as c_char; 256];
    let rc = unsafe {
        aegis_hal_get_read_only(
            c_path.as_ptr(),
            &mut is_ro,
            err_buf.as_mut_ptr(),
            err_buf.len(),
        )
    };
    if rc == 0 {
        Ok(is_ro != 0)
    } else {
        Err(c_buf_to_string(&err_buf))
    }
}

pub fn set_native_read_only(device_path: &str, enable_ro: bool) -> Result<(), String> {
    let c_path = CString::new(device_path).map_err(|e| e.to_string())?;
    let mut err_buf = [0 as c_char; 256];
    let rc = unsafe {
        aegis_hal_set_read_only(
            c_path.as_ptr(),
            if enable_ro { 1 } else { 0 },
            err_buf.as_mut_ptr(),
            err_buf.len(),
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(c_buf_to_string(&err_buf))
    }
}

pub fn get_driver_health() -> DriverHealth {
    let mut raw = CAegisDriverHealth::default();
    unsafe {
        aegis_hal_get_driver_health(&mut raw);
    }
    DriverHealth {
        platform: c_buf_to_string(&raw.platform),
        driver_name: c_buf_to_string(&raw.driver_name),
        driver_mode: c_buf_to_string(&raw.driver_mode),
        abi_version: c_buf_to_string(&raw.abi_version),
        os_version: c_buf_to_string(&raw.os_version),
        kernel_protection_active: raw.kernel_protection_active != 0,
    }
}

pub fn verify_native_write_block(device_path: &str) -> Result<NativeSelfTestResult, String> {
    let c_path = CString::new(device_path).map_err(|e| e.to_string())?;
    let mut raw = CAegisSelfTestResult::default();
    let rc = unsafe { aegis_hal_verify_write_block(c_path.as_ptr(), &mut raw) };
    if rc == 0 {
        Ok(NativeSelfTestResult {
            passed: raw.passed != 0,
            os_read_only_verified: raw.os_read_only_verified != 0,
            write_probe_refused: raw.write_probe_refused != 0,
            lba0_read_verified: raw.lba0_read_verified != 0,
            os_error_code: raw.os_error_code,
            lba0_hex_preview: c_buf_to_string(&raw.lba0_hex_preview),
            detail_es: c_buf_to_string(&raw.detail_es),
            detail_en: c_buf_to_string(&raw.detail_en),
        })
    } else {
        Err(c_buf_to_string(&raw.detail_en))
    }
}

pub fn read_native_smart(device_path: &str) -> Result<NativeSmartSnapshot, String> {
    let c_path = CString::new(device_path).map_err(|e| e.to_string())?;
    let mut raw = CAegisSmartSnapshot::default();
    let rc = unsafe { aegis_hal_read_smart(c_path.as_ptr(), &mut raw) };
    if rc == 0 {
        Ok(NativeSmartSnapshot {
            available: raw.available != 0,
            predict_failure: raw.predict_failure != 0,
            temperature_celsius: if raw.temperature_celsius >= 0 {
                Some(raw.temperature_celsius)
            } else {
                None
            },
            health_status: c_buf_to_string(&raw.health_status),
            detail_es: c_buf_to_string(&raw.detail_es),
            detail_en: c_buf_to_string(&raw.detail_en),
        })
    } else {
        Err(c_buf_to_string(&raw.detail_en))
    }
}

pub fn get_native_block_size_bytes(device_path: &str) -> Option<u64> {
    let c_path = CString::new(device_path).ok()?;
    let mut bytes: u64 = 0;
    let rc = unsafe { aegis_hal_get_block_size_bytes(c_path.as_ptr(), &mut bytes) };
    if rc == 0 && bytes > 0 {
        Some(bytes)
    } else {
        None
    }
}

pub fn platform_name() -> String {
    unsafe { CStr::from_ptr(aegis_hal_platform_name()) }
        .to_string_lossy()
        .into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_classifies_scsi_ata_nvme_accurately() {
        let scsi_write = classify_command(CommandProtocol::Scsi, 0x2A, 0);
        assert_eq!(scsi_write.verdict, CommandVerdict::BlockWrite);
        assert!(scsi_write.is_mutating);
        assert!(!scsi_write.is_allowed_read_only);

        let scsi_read = classify_command(CommandProtocol::Scsi, 0x28, 0);
        assert_eq!(scsi_read.verdict, CommandVerdict::Allow);
        assert!(!scsi_read.is_mutating);

        let ata_hpa = classify_command(CommandProtocol::Ata, 0xF9, 0);
        assert_eq!(ata_hpa.verdict, CommandVerdict::BlockHpaDco);

        let nvme_trim = classify_command(CommandProtocol::Nvme, 0x09, 0);
        assert_eq!(nvme_trim.verdict, CommandVerdict::BlockTrimUnmap);

        let nvme_io_06 = classify_command(CommandProtocol::Nvme, 0x06, 0);
        assert_eq!(nvme_io_06.verdict, CommandVerdict::BlockUnknownFailClosed);

        let nvme_admin_06 = classify_command(CommandProtocol::Nvme, 0x06, 1);
        assert_eq!(nvme_admin_06.verdict, CommandVerdict::Allow);

        let unknown = classify_command(CommandProtocol::Scsi, 0xFF, 0);
        assert_eq!(unknown.verdict, CommandVerdict::BlockUnknownFailClosed);
    }

    #[test]
    fn ffi_reports_valid_platform_and_driver_health() {
        let p = platform_name();
        assert!(matches!(p.as_str(), "macos" | "linux" | "windows"));
        let h = get_driver_health();
        assert_eq!(h.platform, p);
        assert_eq!(h.abi_version, "1.1");
        assert!(!h.driver_name.is_empty());
    }
}
