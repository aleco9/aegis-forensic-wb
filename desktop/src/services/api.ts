import type {
  AuditEntry,
  DaubertValidationReport,
  DeviceSelfTestReport,
  EngineStatus,
  ExaminerProfile,
  MultiHashDigest,
  RawAcquisitionReport,
  SmartHealthSnapshot,
  StorageDevice,
} from "../types/forensics";

declare global {
  interface Window {
    __TAURI_INTERNALS__?: unknown;
  }
}

const isTauriRuntime = () => typeof window !== "undefined" && Boolean(window.__TAURI_INTERNALS__);

async function tauriInvoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  const { invoke } = await import("@tauri-apps/api/core");
  return invoke<T>(cmd, args);
}

// Deterministic fallback state for browser preview & Vitest unit tests
let fallbackExaminer: ExaminerProfile = {
  examiner_name: "Perito Informático Forense",
  badge_or_license: "PER-DFIR-001",
  laboratory: "Laboratorio de Informática Forense Aegis",
  case_number: "EXP-2026-0001",
  evidence_item_id: "IND-001",
  language: "es",
};

let fallbackAutoBlock = true;
const fallbackPendingPins = new Map<string, string>();

const fallbackDevices: StorageDevice[] = [
  {
    device_id: "disk0s1",
    device_path: "/dev/disk0s1",
    vendor: "Apple",
    model: "Apple Fabric NVMe System SSD",
    firmware_revision: "1.0",
    serial: "SYS-BOOT-0001",
    hardware_identity: "S:SYS-BOOT-0001|549755813888",
    identity_persistable: true,
    policy_remembered: false,
    bus_type: "NVME",
    size_bytes: 512 * 1024 * 1024 * 1024,
    sector_size: 4096,
    physical_sector_size: 4096,
    sector_alignment: "4Kn",
    partition_style: "GPT",
    partition_count: 3,
    partitions_summary: "P1:APFS(500GB), P2:Recovery(5GB), P3:EFI(512MB)",
    bridge_type: "Direct NVMe",
    hpa_dco_status: "N/A_NVME",
    kernel_filter_active: false,
    state: "TRUSTED_SYSTEM",
    is_boot_disk: true,
    is_ssd: true,
    hpa_detected: false,
    dco_detected: false,
    smart_supported: true,
    mount_point: "/",
    is_virtual: false,
    last_authorization_reason: null,
    blocked_command_count: 0,
  },
  {
    device_id: "virt-usb-01",
    device_path: "/tmp/aegis/virt_usb_evidence.img",
    vendor: "Aegis Virtual Lab",
    model: "Aegis Virtual USB Witness Media",
    firmware_revision: "1.1",
    serial: "AEGIS-VSN-USB-01",
    hardware_identity: "S:AEGIS-VSN-USB-01|262144",
    identity_persistable: true,
    policy_remembered: false,
    bus_type: "USB",
    size_bytes: 262144,
    sector_size: 512,
    physical_sector_size: 512,
    sector_alignment: "512n",
    partition_style: "RAW",
    partition_count: 0,
    partitions_summary: "Virtual Witness Image",
    bridge_type: "Virtual USB Bridge",
    hpa_dco_status: "UNKNOWN_USB_BRIDGE",
    kernel_filter_active: false,
    state: "WRITE_BLOCKED",
    is_boot_disk: false,
    is_ssd: false,
    hpa_detected: false,
    dco_detected: false,
    smart_supported: true,
    mount_point: "/mnt/aegis-virtual/virt-usb-01",
    is_virtual: true,
    last_authorization_reason: null,
    blocked_command_count: 2,
  },
  {
    device_id: "virt-sata-01",
    device_path: "/tmp/aegis/virt_sata_evidence.img",
    vendor: "Aegis Virtual Lab",
    model: "Aegis Virtual SATA Witness HDD (HPA Flag)",
    firmware_revision: "1.1",
    serial: "AEGIS-VSN-SATA-01",
    hardware_identity: "S:AEGIS-VSN-SATA-01|524288",
    identity_persistable: true,
    policy_remembered: false,
    bus_type: "SATA",
    size_bytes: 524288,
    sector_size: 512,
    physical_sector_size: 4096,
    sector_alignment: "512e",
    partition_style: "MBR",
    partition_count: 1,
    partitions_summary: "P1:NTFS(512KB)",
    bridge_type: "Virtual SATA AHCI",
    hpa_dco_status: "HPA_DETECTED",
    kernel_filter_active: false,
    state: "WRITE_BLOCKED",
    is_boot_disk: false,
    is_ssd: false,
    hpa_detected: true,
    dco_detected: false,
    smart_supported: true,
    mount_point: "/mnt/aegis-virtual/virt-sata-01",
    is_virtual: true,
    last_authorization_reason: null,
    blocked_command_count: 1,
  },
  {
    device_id: "virt-nvme-01",
    device_path: "/tmp/aegis/virt_nvme_evidence.img",
    vendor: "Aegis Virtual Lab",
    model: "Aegis Virtual NVMe Witness SSD",
    firmware_revision: "1.1",
    serial: "AEGIS-VSN-NVME-01",
    hardware_identity: "S:AEGIS-VSN-NVME-01|262144",
    identity_persistable: true,
    policy_remembered: false,
    bus_type: "NVME",
    size_bytes: 262144,
    sector_size: 512,
    physical_sector_size: 4096,
    sector_alignment: "512e",
    partition_style: "GPT",
    partition_count: 1,
    partitions_summary: "P1:EXT4(256KB)",
    bridge_type: "Virtual NVMe PCIe",
    hpa_dco_status: "N/A_NVME",
    kernel_filter_active: false,
    state: "WRITE_BLOCKED",
    is_boot_disk: false,
    is_ssd: true,
    hpa_detected: false,
    dco_detected: false,
    smart_supported: true,
    mount_point: "/mnt/aegis-virtual/virt-nvme-01",
    is_virtual: true,
    last_authorization_reason: null,
    blocked_command_count: 3,
  },
];

const fallbackAudit: AuditEntry[] = [
  {
    sequence: 1,
    entry_id: "evt-0001",
    timestamp: { utc: new Date().toISOString(), local: new Date().toLocaleString() },
    event_type: "COMMAND_REFUSED",
    device_id: "virt-usb-01",
    protocol: "SCSI",
    opcode_hex: "0x2A",
    verdict: "BLOCK_WRITE",
    summary_es:
      "[WRITE (10)] RECHAZADO — Intento de escritura de sectores SCSI rechazado para preservar integridad probatoria.",
    summary_en:
      "[WRITE (10)] REFUSED — Mutating SCSI sector WRITE command refused to preserve evidentiary integrity.",
    examiner: fallbackExaminer.examiner_name,
    case_number: fallbackExaminer.case_number,
    prev_hash: "0000000000000000000000000000000000000000000000000000000000000000",
    entry_hash: "a3f9c2d1e4b876543210fedcba9876543210abcdef0123456789abcdef012345",
  },
];

export const forensicsApi = {
  async getStatus(): Promise<EngineStatus> {
    if (isTauriRuntime()) return tauriInvoke<EngineStatus>("get_status");
    return {
      platform: "web-preview",
      version: "1.1.2",
      auto_block_new_devices: fallbackAutoBlock,
      audit_chain_valid: true,
      audit_entry_count: fallbackAudit.length,
      writes_refused_count: fallbackAudit.filter((e) => e.event_type === "COMMAND_REFUSED").length,
      protected_device_count: fallbackDevices.filter((d) => d.state === "WRITE_BLOCKED").length,
      authorized_destination_count: fallbackDevices.filter(
        (d) => d.state === "AUTHORIZED_DESTINATION"
      ).length,
      trusted_system_count: fallbackDevices.filter((d) => d.state === "TRUSTED_SYSTEM").length,
      driver_health: {
        platform: "web-preview",
        driver_name: "aegis_virtual_hal",
        driver_mode: "USER_MODE_PREVIEW",
        abi_version: "1.1",
        os_version: "Browser Preview",
        kernel_protection_active: false,
      },
      examiner: fallbackExaminer,
    };
  },

  async scanDevices(): Promise<StorageDevice[]> {
    if (isTauriRuntime()) return tauriInvoke<StorageDevice[]>("scan_devices");
    return [...fallbackDevices];
  },

  async blockDevice(deviceId: string): Promise<StorageDevice> {
    if (isTauriRuntime()) return tauriInvoke<StorageDevice>("block_device", { deviceId });
    const dev = fallbackDevices.find((d) => d.device_id === deviceId);
    if (!dev) throw new Error("Device not found");
    if (dev.is_boot_disk) throw new Error("Cannot write-block boot disk");
    dev.state = "WRITE_BLOCKED";
    dev.last_authorization_reason = null;
    return { ...dev };
  },

  async issueAuthorizationPin(deviceId: string): Promise<string> {
    if (isTauriRuntime()) {
      return tauriInvoke<string>("issue_authorization_pin", { deviceId });
    }
    const dev = fallbackDevices.find((d) => d.device_id === deviceId);
    if (!dev) throw new Error("Device not found");
    if (dev.is_boot_disk) throw new Error("Cannot authorize boot disk");
    const pin = String(Math.floor(100000 + Math.random() * 900000));
    fallbackPendingPins.set(deviceId, pin);
    return pin;
  },

  async authorizeDestination(
    deviceId: string,
    justification: string,
    confirmationToken: string,
    rememberPolicy = false
  ): Promise<StorageDevice> {
    if (isTauriRuntime()) {
      return tauriInvoke<StorageDevice>("authorize_destination", {
        deviceId,
        justification,
        confirmationToken,
        rememberPolicy,
      });
    }
    const dev = fallbackDevices.find((d) => d.device_id === deviceId);
    if (!dev) throw new Error("Device not found");
    if (justification.trim().length < 8) {
      throw new Error("Mandatory forensic justification must be at least 8 characters");
    }
    const cleanToken = confirmationToken.trim();
    const expectedPin = fallbackPendingPins.get(deviceId);
    const isPinValid = Boolean(expectedPin && cleanToken === expectedPin);
    const isLegacyTokenValid = cleanToken === `AUTHORIZE-RW-${deviceId}`;
    if (!isPinValid && !isLegacyTokenValid) {
      throw new Error("Invalid 6-digit security PIN or confirmation token");
    }
    if (isPinValid) {
      fallbackPendingPins.delete(deviceId);
    }
    dev.state = "AUTHORIZED_DESTINATION";
    dev.last_authorization_reason = justification.trim();
    dev.policy_remembered = Boolean(rememberPolicy && dev.identity_persistable);
    return { ...dev };
  },

  async verifyDeviceWriteBlock(deviceId: string): Promise<DeviceSelfTestReport> {
    if (isTauriRuntime()) {
      return tauriInvoke<DeviceSelfTestReport>("verify_device_write_block", { deviceId });
    }
    const dev = fallbackDevices.find((d) => d.device_id === deviceId);
    if (!dev) throw new Error("Device not found");
    const passed = dev.state === "WRITE_BLOCKED";
    return {
      device_id: dev.device_id,
      hardware_identity: dev.hardware_identity ?? `EPHEMERAL:${dev.device_id}`,
      is_virtual: dev.is_virtual,
      passed,
      os_read_only_verified: passed,
      write_probe_refused: passed,
      lba0_read_verified: true,
      os_error_code: passed ? 19 : 0,
      lba0_hex_preview: "EB 52 90 4E 54 46 53 20 20 20 20 00 02 08 00 00",
      detail_es: passed
        ? "Auto-prueba forense APROBADA: lectura LBA 0 íntegra y escritura rechazada por el SO."
        : "Auto-prueba forense FALLIDA: el medio permite escritura actualmente.",
      detail_en: passed
        ? "Forensic self-test PASSED: LBA 0 read intact and write refused by OS."
        : "Forensic self-test FAILED: media currently allows writes.",
      timestamp: { utc: new Date().toISOString(), local: new Date().toLocaleString() },
    };
  },

  async readDeviceSmart(deviceId: string): Promise<SmartHealthSnapshot> {
    if (isTauriRuntime()) {
      return tauriInvoke<SmartHealthSnapshot>("read_device_smart", { deviceId });
    }
    const dev = fallbackDevices.find((d) => d.device_id === deviceId);
    if (!dev) throw new Error("Device not found");
    return {
      device_id: dev.device_id,
      available: true,
      predict_failure: false,
      temperature_celsius: 32,
      health_status: "HEALTHY",
      detail_es: "Telemetría SMART en modo estrictamente pasivo (solo lectura).",
      detail_en: "SMART telemetry in strictly passive read-only mode.",
      timestamp: { utc: new Date().toISOString(), local: new Date().toLocaleString() },
    };
  },

  async blockAllExternal(): Promise<number> {
    if (isTauriRuntime()) return tauriInvoke<number>("block_all_external");
    let n = 0;
    for (const d of fallbackDevices) {
      if (!d.is_boot_disk) {
        d.state = "WRITE_BLOCKED";
        d.last_authorization_reason = null;
        d.policy_remembered = false;
        n += 1;
      }
    }
    return n;
  },

  async setAutoBlock(enabled: boolean): Promise<boolean> {
    if (isTauriRuntime()) return tauriInvoke<boolean>("set_auto_block", { enabled });
    fallbackAutoBlock = enabled;
    return enabled;
  },

  async setExaminer(profile: ExaminerProfile): Promise<ExaminerProfile> {
    if (isTauriRuntime()) return tauriInvoke<ExaminerProfile>("set_examiner", { profile });
    fallbackExaminer = { ...profile };
    return fallbackExaminer;
  },

  async inspectWriteAttempt(deviceId: string, protocol = "SCSI", opcode = 0x2a): Promise<void> {
    if (isTauriRuntime()) {
      await tauriInvoke("inspect_command", {
        deviceId,
        protocol,
        opcode,
        subOpcode: 0,
        processName: "aegis-desktop-sim",
      });
      return;
    }
    const dev = fallbackDevices.find((d) => d.device_id === deviceId);
    if (dev) dev.blocked_command_count += 1;
    fallbackAudit.push({
      sequence: fallbackAudit.length + 1,
      entry_id: `evt-${Date.now()}`,
      timestamp: { utc: new Date().toISOString(), local: new Date().toLocaleString() },
      event_type: "COMMAND_REFUSED",
      device_id: deviceId,
      protocol,
      opcode_hex: `0x${opcode.toString(16).toUpperCase().padStart(2, "0")}`,
      verdict: "BLOCK_WRITE",
      summary_es: `[WRITE (10)] RECHAZADO en ${deviceId} — Escritura bloqueada por política Fail-Closed.`,
      summary_en: `[WRITE (10)] REFUSED on ${deviceId} — Write blocked by Fail-Closed policy.`,
      examiner: fallbackExaminer.examiner_name,
      case_number: fallbackExaminer.case_number,
      prev_hash: fallbackAudit[fallbackAudit.length - 1]?.entry_hash ?? "0".repeat(64),
      entry_hash: `b7e1${Date.now().toString(16).padEnd(60, "0")}`,
    });
  },

  async getAuditLog(): Promise<AuditEntry[]> {
    if (isTauriRuntime()) return tauriInvoke<AuditEntry[]>("get_audit_log");
    return [...fallbackAudit];
  },

  async runDaubertValidation(): Promise<DaubertValidationReport> {
    if (isTauriRuntime()) return tauriInvoke<DaubertValidationReport>("run_daubert_validation");
    const ts = { utc: new Date().toISOString(), local: new Date().toLocaleString() };
    const digest: MultiHashDigest = {
      target_path: "/tmp/aegis/daubert_witness_media.img",
      bytes_processed: 524288,
      sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      blake3: "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
      md5: "d41d8cd98f00b204e9800998ecf8427e",
      sha1: "da39a3ee5e6b4b0d3255bfef95601890afd80709",
      elapsed_ms: 4,
      timestamp: ts,
    };
    return {
      report_id: `DAUBERT-${Date.now()}`,
      generated_at: ts,
      host_platform: "web-preview",
      examiner: fallbackExaminer,
      witness_device_id: "witness-cftt-01",
      witness_image_path: digest.target_path,
      witness_size_bytes: 524288,
      pre_test_hashes: digest,
      post_test_hashes: digest,
      bit_for_bit_identical: true,
      audit_chain_valid: true,
      audit_entries_recorded: 16,
      overall_passed: true,
      stages: [
        {
          stage_number: 1,
          stage_name_es: "Etapa 1: Línea Base Criptográfica Pre-Prueba (Testigo Empírico)",
          stage_name_en: "Stage 1: Pre-Test Cryptographic Baseline (Empirical Witness Media)",
          passed: true,
          details_es: "Imagen testigo de 524288 bytes inicializada y resumida (SHA-256/BLAKE3/MD5/SHA-1).",
          details_en: "524288-byte witness image baselined (SHA-256/BLAKE3/MD5/SHA-1).",
          commands_tested: 1,
          commands_blocked: 0,
        },
        {
          stage_number: 2,
          stage_name_es: "Etapa 2: Asalto Controlado de Escritura, TRIM/UNMAP y HPA/DCO",
          stage_name_en: "Stage 2: Controlled Write, TRIM/UNMAP, and HPA/DCO Command Assault",
          passed: true,
          details_es: "16/16 comandos mutantes (USB SCSI, SATA ATA, NVMe y LBA 0) bloqueados y auditados.",
          details_en: "16/16 mutating commands (USB SCSI, SATA ATA, NVMe, and LBA 0) blocked and audited.",
          commands_tested: 16,
          commands_blocked: 16,
        },
        {
          stage_number: 3,
          stage_name_es: "Etapa 3: Verificación Criptográfica Post-Prueba e Integridad de Bitácora",
          stage_name_en: "Stage 3: Post-Test Cryptographic Hash & Audit Chain Verification",
          passed: true,
          details_es: "Coincidencia bit-a-bit 100% y cadena SHA-256 verificada sin alteraciones.",
          details_en: "100% bit-for-bit match and tamper-free SHA-256 audit hash chain verified.",
          commands_tested: 2,
          commands_blocked: 0,
        },
      ],
      ssd_gc_disclosure_es:
        "AVISO PERICIAL OBLIGATORIO: Ningún bloqueador por software puede detener la Recolección de Basura (Garbage Collection) autónoma de un SSD energizado.",
      ssd_gc_disclosure_en:
        "MANDATORY DISCLOSURE: No software write-blocker can halt autonomous internal Garbage Collection on an energized SSD.",
    };
  },

  async hashFile(path: string): Promise<MultiHashDigest> {
    if (isTauriRuntime()) return tauriInvoke<MultiHashDigest>("hash_file", { path });
    return {
      target_path: path,
      bytes_processed: 262144,
      sha256: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
      blake3: "ea8f163db38682925e4491c5e58d4bb3506ef8c14eb78a86e908c5624a67200f",
      md5: "098f6bcd4621d373cade4e832627b4f6",
      sha1: "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3",
      elapsed_ms: 2,
      timestamp: { utc: new Date().toISOString(), local: new Date().toLocaleString() },
    };
  },

  async acquireRaw(
    source: string,
    destination: string,
    sectorSize = 512
  ): Promise<RawAcquisitionReport> {
    if (isTauriRuntime()) {
      return tauriInvoke<RawAcquisitionReport>("acquire_raw", {
        source,
        destination,
        sectorSize,
      });
    }
    const ts = { utc: new Date().toISOString(), local: new Date().toLocaleString() };
    const sourceHashes: MultiHashDigest = {
      target_path: source,
      bytes_processed: 262144,
      sha256: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
      blake3: "ea8f163db38682925e4491c5e58d4bb3506ef8c14eb78a86e908c5624a67200f",
      md5: "098f6bcd4621d373cade4e832627b4f6",
      sha1: "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3",
      elapsed_ms: 3,
      timestamp: ts,
    };
    return {
      source_path: source,
      destination_path: destination,
      sector_size: sectorSize,
      total_sectors: Math.ceil(262144 / (sectorSize || 512)),
      bytes_copied: 262144,
      bad_sectors: [],
      source_hashes: sourceHashes,
      verified_match: true,
      timestamp: ts,
    };
  },
};
