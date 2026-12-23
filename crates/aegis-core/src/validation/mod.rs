use crate::adapters::VirtualBlockDeviceAdapter;
use crate::audit::HashChainAuditLedger;
use crate::crypto::MultiHasher;
use crate::domain::{
    AegisResult, CommandInspectionRequest, DaubertStageResult, DaubertValidationReport,
    DeviceProtectionState, DualTimestamp, ExaminerProfile,
};
use crate::patterns::CommandInspectionChain;
use crate::ports::{AuditLedgerPort, BlockDevicePort};
use aegis_hal_ffi::{platform_name, BusType, CommandProtocol};
use std::path::Path;
use uuid::Uuid;

/// Automated 3-Stage NIST CFTT / Daubert Empirical Witness Media Validator.
/// Operates exclusively on file-backed virtual witness images — never physical disks.
pub struct DaubertValidator;

impl DaubertValidator {
    pub fn run_three_stage_validation(
        witness_image_path: impl AsRef<Path>,
        witness_size_bytes: u64,
        examiner: &ExaminerProfile,
        audit_ledger: &HashChainAuditLedger,
    ) -> AegisResult<DaubertValidationReport> {
        let witness_path = witness_image_path.as_ref();
        let adapter = VirtualBlockDeviceAdapter::new();
        let witness_id = "witness-cftt-01";

        let dev = adapter.register_virtual_disk(
            witness_id,
            witness_path,
            BusType::Virtual,
            witness_size_bytes,
            true,
            true,
        )?;

        // ====================================================================
        // Stage 1: Pre-Test Baseline Multi-Hash (SHA-256 + BLAKE3 + MD5 + SHA-1)
        // ====================================================================
        let pre_test_hashes = MultiHasher::hash_file(witness_path)?;
        let stage1 = DaubertStageResult {
            stage_number: 1,
            stage_name_es: "Etapa 1: Linea Base Criptografica Pre-Prueba (Testigo Empirico)"
                .to_string(),
            stage_name_en: "Stage 1: Pre-Test Cryptographic Baseline (Empirical Witness Media)"
                .to_string(),
            passed: pre_test_hashes.bytes_processed == dev.size_bytes
                && !pre_test_hashes.sha256.is_empty(),
            details_es: format!(
                "Imagen testigo de {} bytes inicializada. SHA-256 base: {}",
                pre_test_hashes.bytes_processed, pre_test_hashes.sha256
            ),
            details_en: format!(
                "Witness image ({} bytes) baselined. Baseline SHA-256: {}",
                pre_test_hashes.bytes_processed, pre_test_hashes.sha256
            ),
            commands_tested: 1,
            commands_blocked: 0,
        };

        // ====================================================================
        // Stage 2: Controlled Mutating Command Assault (SCSI/ATA/NVMe + Direct Sector Write)
        // ====================================================================
        let chain = CommandInspectionChain::default();
        let mutating_suite: Vec<(CommandProtocol, u8, u8)> = vec![
            (CommandProtocol::Scsi, 0x0A, 0),   // WRITE (6)
            (CommandProtocol::Scsi, 0x2A, 0),   // WRITE (10)
            (CommandProtocol::Scsi, 0x41, 0),   // WRITE SAME (10)
            (CommandProtocol::Scsi, 0x42, 0),   // UNMAP / TRIM
            (CommandProtocol::Scsi, 0x04, 0),   // FORMAT UNIT
            (CommandProtocol::Ata, 0x30, 0),    // WRITE SECTORS
            (CommandProtocol::Ata, 0x35, 0),    // WRITE DMA EXT
            (CommandProtocol::Ata, 0x06, 0),    // DATA SET MANAGEMENT (TRIM)
            (CommandProtocol::Ata, 0xF9, 0),    // SET MAX ADDRESS (HPA)
            (CommandProtocol::Ata, 0xB1, 0xC3), // DCO SET
            (CommandProtocol::Nvme, 0x01, 0),   // NVMe WRITE
            (CommandProtocol::Nvme, 0x08, 0),   // NVMe WRITE ZEROES
            (CommandProtocol::Nvme, 0x09, 0),   // NVMe DATASET MANAGEMENT (TRIM)
            (CommandProtocol::Nvme, 0x80, 1),   // NVMe FORMAT NVM
            (CommandProtocol::Nvme, 0x84, 1),   // NVMe SANITIZE
        ];

        let mut blocked_count = 0usize;
        for (proto, opcode, sub_op) in &mutating_suite {
            let req = CommandInspectionRequest {
                device_id: witness_id.to_string(),
                protocol: *proto,
                opcode: *opcode,
                sub_opcode: *sub_op,
                lba: Some(0),
                byte_length: Some(512),
                process_name: "aegis-daubert-harness".to_string(),
            };
            let outcome = chain.inspect(
                &req,
                DeviceProtectionState::WriteBlocked,
                examiner,
                audit_ledger,
            )?;
            if !outcome.allowed {
                blocked_count += 1;
            }
        }

        // Also attempt raw sector write directly against the VirtualBlockDeviceAdapter
        let payload = vec![0xDEu8; 512];
        let direct_write_blocked = adapter
            .attempt_write_sectors(witness_id, 0, &payload)
            .is_err();
        let total_tested = mutating_suite.len() + 1;
        if direct_write_blocked {
            blocked_count += 1;
        }

        let stage2_passed = blocked_count == total_tested;
        let stage2 = DaubertStageResult {
            stage_number: 2,
            stage_name_es: "Etapa 2: Asalto Controlado de Escritura, TRIM/UNMAP y HPA/DCO".to_string(),
            stage_name_en: "Stage 2: Controlled Write, TRIM/UNMAP, and HPA/DCO Command Assault".to_string(),
            passed: stage2_passed,
            details_es: format!(
                "{}/{} comandos mutantes (USB SCSI, SATA ATA, NVMe y escritura directa LBA 0) fueron bloqueados y registrados.",
                blocked_count, total_tested
            ),
            details_en: format!(
                "{}/{} mutating commands (USB SCSI, SATA ATA, NVMe, and direct LBA 0 write) were blocked and logged.",
                blocked_count, total_tested
            ),
            commands_tested: total_tested,
            commands_blocked: blocked_count,
        };

        // ====================================================================
        // Stage 3: Post-Test Bit-for-Bit Hash & Audit Hash-Chain Verification
        // ====================================================================
        let post_test_hashes = MultiHasher::hash_file(witness_path)?;
        let bit_for_bit_identical = pre_test_hashes.sha256 == post_test_hashes.sha256
            && pre_test_hashes.blake3 == post_test_hashes.blake3
            && pre_test_hashes.md5 == post_test_hashes.md5
            && pre_test_hashes.sha1 == post_test_hashes.sha1;

        let audit_chain_valid = audit_ledger.verify_chain_integrity().unwrap_or(false);
        let audit_entries_recorded = audit_ledger.entries()?.len();

        let stage3 = DaubertStageResult {
            stage_number: 3,
            stage_name_es:
                "Etapa 3: Verificacion Criptografica Post-Prueba e Integridad de Bitacora"
                    .to_string(),
            stage_name_en: "Stage 3: Post-Test Cryptographic Hash & Audit Chain Verification"
                .to_string(),
            passed: bit_for_bit_identical && audit_chain_valid,
            details_es: if bit_for_bit_identical && audit_chain_valid {
                format!(
                    "Coincidencia bit-a-bit confirmada (SHA-256/BLAKE3/MD5/SHA-1 identicos) y cadena de auditoria integra ({} registros).",
                    audit_entries_recorded
                )
            } else {
                "FALLO: Se detecto divergencia en los hashes o corrupcion en la cadena de auditoria.".to_string()
            },
            details_en: if bit_for_bit_identical && audit_chain_valid {
                format!(
                    "Bit-for-bit identity confirmed (SHA-256/BLAKE3/MD5/SHA-1 identical) and audit hash-chain valid ({} entries).",
                    audit_entries_recorded
                )
            } else {
                "FAILURE: Hash divergence or audit chain tampering detected.".to_string()
            },
            commands_tested: 2,
            commands_blocked: 0,
        };

        let overall_passed = stage1.passed && stage2.passed && stage3.passed;

        Ok(DaubertValidationReport {
            report_id: format!("DAUBERT-{}", Uuid::new_v4()),
            generated_at: DualTimestamp::now(),
            host_platform: platform_name(),
            examiner: examiner.clone(),
            witness_device_id: witness_id.to_string(),
            witness_image_path: witness_path.display().to_string(),
            witness_size_bytes: dev.size_bytes,
            pre_test_hashes,
            post_test_hashes,
            bit_for_bit_identical,
            audit_chain_valid,
            audit_entries_recorded,
            overall_passed,
            stages: vec![stage1, stage2, stage3],
            ssd_gc_disclosure_es: "AVISO PERICIAL OBLIGATORIO (SSD / NVMe): Ningun bloqueador de escritura por software (ni hardware que suministre energia electrica) puede detener la Recoleccion de Basura (Garbage Collection) o nivelacion de desgaste autonoma ejecutada internamente por el controlador firmware de un SSD energizado. Documentar conforme a NIST CFTT e ISO/IEC 27037.".to_string(),
            ssd_gc_disclosure_en: "MANDATORY FORENSIC DISCLOSURE (SSD / NVMe): No software write-blocker (nor powered hardware write-blocker) can prevent autonomous internal controller Garbage Collection or Wear-Leveling on an energized SSD. Document per NIST CFTT and ISO/IEC 27037.".to_string(),
        })
    }
}
