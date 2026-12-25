export type BusType = "USB" | "SATA" | "NVME" | "VIRTUAL" | "UNKNOWN";

export type DeviceProtectionState =
  | "WRITE_BLOCKED"
  | "UNPROTECTED"
  | "AUTHORIZED_DESTINATION"
  | "TRUSTED_SYSTEM"
  | "QUARANTINED";

export interface DualTimestamp {
  utc: string;
  local: string;
}

export interface StorageDevice {
  device_id: string;
  device_path: string;
  vendor?: string;
  model: string;
  firmware_revision?: string;
  serial: string;
  hardware_identity?: string;
  identity_persistable?: boolean;
  policy_remembered?: boolean;
  bus_type: BusType;
  size_bytes: number;
  sector_size: number;
  physical_sector_size?: number;
  sector_alignment?: string;
  partition_style?: string;
  partition_count?: number;
  partitions_summary?: string;
  bridge_type?: string;
  hpa_dco_status?: string;
  kernel_filter_active?: boolean;
  state: DeviceProtectionState;
  is_boot_disk: boolean;
  is_ssd: boolean;
  hpa_detected: boolean;
  dco_detected: boolean;
  smart_supported: boolean;
  mount_point: string;
  is_virtual: boolean;
  last_authorization_reason: string | null;
  enforcement_error?: string | null;
  blocked_command_count: number;
}

export interface DriverHealth {
  platform: string;
  driver_name: string;
  driver_mode: string;
  abi_version: string;
  os_version: string;
  kernel_protection_active: boolean;
}

export interface DeviceSelfTestReport {
  device_id: string;
  hardware_identity: string;
  is_virtual: boolean;
  passed: boolean;
  os_read_only_verified: boolean;
  write_probe_refused: boolean;
  lba0_read_verified: boolean;
  os_error_code: number;
  lba0_hex_preview: string;
  detail_es: string;
  detail_en: string;
  timestamp: DualTimestamp;
}

export interface SmartHealthSnapshot {
  device_id: string;
  available: boolean;
  predict_failure: boolean;
  temperature_celsius: number | null;
  health_status: string;
  detail_es: string;
  detail_en: string;
  timestamp: DualTimestamp;
}

export interface ExaminerProfile {
  examiner_name: string;
  badge_or_license: string;
  laboratory: string;
  case_number: string;
  evidence_item_id: string;
  language: "es" | "en";
}

export interface EngineStatus {
  platform: string;
  version: string;
  auto_block_new_devices: boolean;
  audit_chain_valid: boolean;
  audit_entry_count: number;
  writes_refused_count?: number;
  protected_device_count: number;
  authorized_destination_count: number;
  trusted_system_count: number;
  driver_health?: DriverHealth;
  examiner: ExaminerProfile;
}

export interface AuditEntry {
  sequence: number;
  entry_id: string;
  timestamp: DualTimestamp;
  event_type: string;
  device_id: string;
  protocol: string | null;
  opcode_hex: string | null;
  verdict: string | null;
  summary_es: string;
  summary_en: string;
  examiner: string;
  case_number: string;
  prev_hash: string;
  entry_hash: string;
}

export interface MultiHashDigest {
  target_path: string;
  bytes_processed: number;
  sha256: string;
  blake3: string;
  md5: string;
  sha1: string;
  elapsed_ms: number;
  timestamp: DualTimestamp;
}

export interface SectorIoError {
  sector_index: number;
  byte_offset: number;
  error_message: string;
  zero_filled: boolean;
}

export interface RawAcquisitionReport {
  source_path: string;
  destination_path: string;
  sector_size: number;
  total_sectors: number;
  bytes_copied: number;
  bad_sectors: SectorIoError[];
  source_hashes: MultiHashDigest;
  verified_match: boolean;
  timestamp: DualTimestamp;
}

export interface DaubertStageResult {
  stage_number: number;
  stage_name_es: string;
  stage_name_en: string;
  passed: boolean;
  details_es: string;
  details_en: string;
  commands_tested: number;
  commands_blocked: number;
}

export interface DaubertValidationReport {
  report_id: string;
  generated_at: DualTimestamp;
  host_platform: string;
  examiner: ExaminerProfile;
  witness_device_id: string;
  witness_image_path: string;
  witness_size_bytes: number;
  pre_test_hashes: MultiHashDigest;
  post_test_hashes: MultiHashDigest;
  bit_for_bit_identical: boolean;
  audit_chain_valid: boolean;
  audit_entries_recorded: number;
  overall_passed: boolean;
  stages: DaubertStageResult[];
  ssd_gc_disclosure_es: string;
  ssd_gc_disclosure_en: string;
}
