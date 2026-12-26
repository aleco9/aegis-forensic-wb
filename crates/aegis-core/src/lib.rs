pub mod adapters;
pub mod audit;
pub mod crypto;
pub mod diagnostics;
pub mod domain;
pub mod patterns;
pub mod ports;
pub mod service;
pub mod validation;

pub use aegis_hal_ffi::{BusType, CommandClassification, CommandProtocol, CommandVerdict};
pub use diagnostics::{
    run_standalone_diagnostics, DoctorCheck, DoctorReport, DoctorStatus, DoctorSummary,
};
pub use service::{AegisForensicEngine, EngineStatus};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::VirtualBlockDeviceAdapter;
    use crate::audit::{AuditEntryInput, HashChainAuditLedger};
    use crate::crypto::{MultiHasher, RawBitstreamImager};
    use crate::domain::{
        CommandInspectionRequest, DeviceProtectionState, ExaminerProfile, ForensicEvent,
        StorageDevice,
    };
    use crate::patterns::{
        BlockDeviceCommand, CommandInspectionChain, CommandInvoker, DeviceProtectionStateMachine,
        ForensicEventBus, ForensicEventObserver,
    };
    use crate::ports::{AuditLedgerPort, BlockDevicePort};
    use crate::validation::DaubertValidator;
    use std::sync::{Arc, Mutex};
    use tempfile::tempdir;

    #[test]
    fn state_machine_protects_boot_disk_and_requires_double_confirmation() {
        let mut boot = StorageDevice {
            device_id: "disk0".into(),
            device_path: "/dev/disk0".into(),
            vendor: "AegisTest".into(),
            model: "System NVMe".into(),
            firmware_revision: "1.0".into(),
            serial: "SYS001".into(),
            hardware_identity: "S:SYS001|1000000".into(),
            identity_persistable: true,
            policy_remembered: false,
            bus_type: BusType::Nvme,
            size_bytes: 1_000_000,
            sector_size: 4096,
            physical_sector_size: 4096,
            sector_alignment: "4Kn".into(),
            partition_style: "GPT".into(),
            partition_count: 2,
            partitions_summary: "P1 EFI, P2 Root".into(),
            bridge_type: "Direct PCIe NVMe".into(),
            hpa_dco_status: "N/A_NVME".into(),
            kernel_filter_active: false,
            state: DeviceProtectionState::TrustedSystem,
            is_boot_disk: true,
            is_ssd: true,
            hpa_detected: false,
            dco_detected: false,
            smart_supported: true,
            mount_point: "/".into(),
            is_virtual: false,
            last_authorization_reason: None,
            enforcement_error: None,
            blocked_command_count: 0,
        };
        assert!(DeviceProtectionStateMachine::transition_to_write_blocked(&mut boot).is_err());

        let mut ext = boot.clone();
        ext.device_id = "usb-evidence-1".into();
        ext.is_boot_disk = false;
        ext.state = DeviceProtectionState::WriteBlocked;

        // Short justification rejected
        assert!(
            DeviceProtectionStateMachine::transition_to_authorized_destination(
                &mut ext,
                "short",
                "AUTHORIZE-RW-usb-evidence-1"
            )
            .is_err()
        );

        // Wrong token rejected
        assert!(
            DeviceProtectionStateMachine::transition_to_authorized_destination(
                &mut ext,
                "Destination drive for case 2026-01",
                "WRONG-TOKEN"
            )
            .is_err()
        );

        // Valid double confirmation succeeds
        assert!(
            DeviceProtectionStateMachine::transition_to_authorized_destination(
                &mut ext,
                "Destination drive for case 2026-01",
                "AUTHORIZE-RW-usb-evidence-1"
            )
            .is_ok()
        );
        assert_eq!(ext.state, DeviceProtectionState::AuthorizedDestination);
    }

    #[test]
    fn six_digit_pin_challenge_is_verified_and_single_use() {
        let dir = tempfile::tempdir().unwrap();
        let engine = AegisForensicEngine::new(dir.path()).unwrap();

        let pin = engine.issue_authorization_pin("virt-usb-01").unwrap();
        assert_eq!(pin.len(), 6);
        assert!(pin.chars().all(|c| c.is_ascii_digit()));

        // Incorrect 6-digit PIN is rejected
        let wrong_pin = if pin == "111111" { "222222" } else { "111111" };
        assert!(engine
            .authorize_destination("virt-usb-01", "Clean destination drive for case", wrong_pin)
            .is_err());

        // Matching 6-digit PIN succeeds
        let authorized = engine
            .authorize_destination("virt-usb-01", "Clean destination drive for case", &pin)
            .unwrap();
        assert_eq!(
            authorized.state,
            DeviceProtectionState::AuthorizedDestination
        );

        // Re-lock and verify replaying the consumed PIN fails
        let relocked = engine.block_device("virt-usb-01").unwrap();
        assert_eq!(relocked.state, DeviceProtectionState::WriteBlocked);
        assert!(engine
            .authorize_destination("virt-usb-01", "Clean destination drive for case", &pin)
            .is_err());
    }

    #[test]
    fn hash_chain_audit_ledger_detects_tampering() {
        let ledger = HashChainAuditLedger::in_memory();
        ledger
            .record(AuditEntryInput {
                event_type: "TEST_1".into(),
                device_id: "dev1".into(),
                protocol: Some("SCSI".into()),
                opcode_hex: Some("0x2A".into()),
                verdict: Some(CommandVerdict::BlockWrite),
                summary_es: "Bloqueado".into(),
                summary_en: "Blocked".into(),
                examiner: "Perito".into(),
                case_number: "CASE-1".into(),
            })
            .unwrap();
        ledger
            .record(AuditEntryInput {
                event_type: "TEST_2".into(),
                device_id: "dev1".into(),
                protocol: Some("ATA".into()),
                opcode_hex: Some("0x06".into()),
                verdict: Some(CommandVerdict::BlockTrimUnmap),
                summary_es: "TRIM Bloqueado".into(),
                summary_en: "TRIM Blocked".into(),
                examiner: "Perito".into(),
                case_number: "CASE-1".into(),
            })
            .unwrap();

        assert!(ledger.verify_chain_integrity().unwrap());

        let mut tampered = ledger.entries().unwrap();
        tampered[0].summary_en = "TAMPERED".into();
        assert!(HashChainAuditLedger::verify_entries(&tampered).is_err());
    }

    #[test]
    fn chain_of_responsibility_blocks_write_trim_hpa_and_allows_read() {
        let ledger = HashChainAuditLedger::in_memory();
        let chain = CommandInspectionChain::default();
        let ex = ExaminerProfile::default();

        let write_req = CommandInspectionRequest {
            device_id: "virt-1".into(),
            protocol: CommandProtocol::Scsi,
            opcode: 0x2A,
            sub_opcode: 0,
            lba: Some(0),
            byte_length: Some(512),
            process_name: "test".into(),
        };
        let out_write = chain
            .inspect(
                &write_req,
                DeviceProtectionState::WriteBlocked,
                &ex,
                &ledger,
            )
            .unwrap();
        assert!(!out_write.allowed);
        assert_eq!(out_write.handled_by, "WriteInspectionHandler");

        let trim_req = CommandInspectionRequest {
            protocol: CommandProtocol::Nvme,
            opcode: 0x09,
            ..write_req.clone()
        };
        let out_trim = chain
            .inspect(&trim_req, DeviceProtectionState::WriteBlocked, &ex, &ledger)
            .unwrap();
        assert!(!out_trim.allowed);
        assert_eq!(out_trim.handled_by, "TrimUnmapInspectionHandler");

        let hpa_req = CommandInspectionRequest {
            protocol: CommandProtocol::Ata,
            opcode: 0xF9,
            ..write_req.clone()
        };
        let out_hpa = chain
            .inspect(&hpa_req, DeviceProtectionState::WriteBlocked, &ex, &ledger)
            .unwrap();
        assert!(!out_hpa.allowed);
        assert_eq!(out_hpa.handled_by, "HpaDcoInspectionHandler");

        let read_req = CommandInspectionRequest {
            protocol: CommandProtocol::Scsi,
            opcode: 0x28,
            ..write_req
        };
        let out_read = chain
            .inspect(&read_req, DeviceProtectionState::WriteBlocked, &ex, &ledger)
            .unwrap();
        assert!(out_read.allowed);
        assert!(ledger.verify_chain_integrity().unwrap());
    }

    #[test]
    fn command_pattern_and_observer_bus_work() {
        let dir = tempdir().unwrap();
        let adapter = Arc::new(VirtualBlockDeviceAdapter::new());
        adapter
            .register_virtual_disk(
                "v1",
                dir.path().join("v1.img"),
                BusType::Usb,
                4096,
                false,
                false,
            )
            .unwrap();

        let invoker = CommandInvoker::default();
        let cmd = BlockDeviceCommand {
            device_id: "v1".into(),
            port: adapter.clone(),
        };
        assert!(invoker.dispatch(&cmd).is_ok());
        assert_eq!(invoker.history().len(), 1);
        assert!(adapter
            .attempt_write_sectors("v1", 0, &[0xAA; 512])
            .is_err());

        struct CaptureObserver(Arc<Mutex<Vec<ForensicEvent>>>);
        impl ForensicEventObserver for CaptureObserver {
            fn on_event(&self, event: &ForensicEvent) {
                self.0.lock().unwrap().push(event.clone());
            }
        }
        let captured = Arc::new(Mutex::new(Vec::new()));
        let bus = ForensicEventBus::default();
        bus.subscribe(Arc::new(CaptureObserver(captured.clone())));
        bus.publish("TEST_EVT", "v1", "es", "en", "INFO");
        assert_eq!(captured.lock().unwrap().len(), 1);
    }

    #[test]
    fn multihash_raw_imager_and_daubert_validation_succeed() {
        let dir = tempdir().unwrap();
        let witness = dir.path().join("witness.img");
        let acquired = dir.path().join("acquired.raw");
        let ledger = HashChainAuditLedger::in_memory();
        let ex = ExaminerProfile::default();

        let report =
            DaubertValidator::run_three_stage_validation(&witness, 32 * 1024, &ex, &ledger)
                .unwrap();
        assert!(report.overall_passed);
        assert!(report.bit_for_bit_identical);
        assert!(report.audit_chain_valid);
        assert_eq!(report.stages.len(), 3);

        let acq = RawBitstreamImager::acquire_raw(&witness, &acquired, 512).unwrap();
        assert!(acq.verified_match);
        assert!(acq.bad_sectors.is_empty());
        let h_acq = MultiHasher::hash_file(&acquired).unwrap();
        assert_eq!(h_acq.sha256, report.pre_test_hashes.sha256);
    }
}
