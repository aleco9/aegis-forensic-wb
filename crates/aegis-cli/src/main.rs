use aegis_core::crypto::{MultiHasher, RawBitstreamImager};
use aegis_core::diagnostics::{run_standalone_diagnostics, DoctorReport, DoctorStatus};
use aegis_core::domain::CommandInspectionRequest;
use aegis_core::{AegisForensicEngine, CommandProtocol};
use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum DoctorOutputFormat {
    Json,
    Text,
}

#[derive(Parser)]
#[command(
    name = "aegis-wb",
    version,
    about = "Aegis Forensic Write Blocker CLI (USB + SATA + NVMe + Virtual NIST CFTT)"
)]
struct Cli {
    /// Directory for audit ledger, policy store, and virtual witness media
    #[arg(long, env = "AEGIS_DATA_DIR")]
    data_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run read-only self-diagnostics across HAL, storage, policy, audit, OS layer, daemon, and reporting
    Doctor {
        /// Output format (json or text)
        #[arg(long, value_enum, conflicts_with_all = ["json", "text"])]
        format: Option<DoctorOutputFormat>,
        /// Shorthand for --format json
        #[arg(long, conflicts_with_all = ["format", "text"])]
        json: bool,
        /// Shorthand for --format text
        #[arg(long, conflicts_with_all = ["format", "json"])]
        text: bool,
        /// Exit with code 2 when overall status is WARN
        #[arg(long)]
        strict: bool,
    },
    /// Show forensic write-blocker status and hash-chain integrity
    Status,
    /// Scan physical OS and virtual forensic storage devices
    Scan,
    /// Enforce write-block (Read-Only) on a device
    Block {
        #[arg(long)]
        device_id: String,
    },
    /// Authorize a device as Read/Write destination (requires justification + confirmation token)
    AuthorizeDest {
        #[arg(long)]
        device_id: String,
        #[arg(long)]
        justification: String,
        #[arg(long)]
        token: String,
        /// Persist authorization by exact hardware identity (Serial|Bytes) across restarts
        #[arg(long, default_value_t = false)]
        remember: bool,
    },
    /// Run a strictly non-destructive live write-block self-test on a specific device
    VerifyDevice {
        #[arg(long)]
        device_id: String,
    },
    /// Read passive SMART / Health telemetry for a device without mutating state
    ReadSmart {
        #[arg(long)]
        device_id: String,
    },
    /// Inspect & classify a storage command (SCSI/ATA/NVMe) via NIST CFTT engine
    InspectCmd {
        #[arg(long, default_value = "virt-usb-01")]
        device_id: String,
        #[arg(long)]
        protocol: String,
        /// Hex or decimal opcode (e.g. 0x2A or 42)
        #[arg(long)]
        opcode: String,
        #[arg(long, default_value = "0")]
        sub_opcode: String,
        #[arg(long, default_value = "aegis-wb-cli")]
        process: String,
    },
    /// Run automated 3-stage NIST CFTT / Daubert Empirical Witness Validation
    ValidateDaubert {
        /// Optional output JSON file path
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Compute single-pass concurrent Multi-Hash (SHA-256 + BLAKE3 + MD5 + SHA-1)
    Hash {
        #[arg(long)]
        path: PathBuf,
    },
    /// Acquire a raw forensic bitstream image in read-only mode with multi-hash verification
    AcquireRaw {
        #[arg(long)]
        source: PathBuf,
        #[arg(long)]
        destination: PathBuf,
        #[arg(long, default_value_t = 512)]
        sector_size: u32,
    },
    /// Verify SHA-256 hash-chain integrity of the forensic Audit Ledger
    AuditVerify,
    /// Export the cryptographic Audit Ledger to JSON
    ExportLog {
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

fn parse_u8_hex_or_dec(s: &str) -> Result<u8, String> {
    let trimmed = s.trim();
    if let Some(hex_str) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u8::from_str_radix(hex_str, 16).map_err(|e| format!("Invalid hex opcode '{}': {}", s, e))
    } else {
        trimmed
            .parse::<u8>()
            .map_err(|e| format!("Invalid decimal opcode '{}': {}", s, e))
    }
}

fn doctor_exit_code(status: DoctorStatus, strict: bool) -> ExitCode {
    match status {
        DoctorStatus::Pass => ExitCode::SUCCESS,
        DoctorStatus::Warn => {
            if strict {
                ExitCode::from(2)
            } else {
                ExitCode::SUCCESS
            }
        }
        DoctorStatus::Fail => ExitCode::from(1),
    }
}

fn format_doctor_text(report: &DoctorReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "Aegis Forensic Write Blocker Doctor v{} ({}/{})\n",
        report.version, report.platform, report.arch
    ));
    out.push_str(&format!(
        "Report ID: {} | Generated: {}\n",
        report.report_id, report.generated_at.local
    ));
    out.push_str(&format!(
        "Overall: {:?} (total={}, pass={}, warn={}, fail={})\n\n",
        report.overall_status,
        report.summary.total,
        report.summary.passed,
        report.summary.warnings,
        report.summary.failed
    ));
    for chk in &report.checks {
        let tag = match chk.status {
            DoctorStatus::Pass => "PASS",
            DoctorStatus::Warn => "WARN",
            DoctorStatus::Fail => "FAIL",
        };
        out.push_str(&format!(
            "[{}] {} ({}): {}\n",
            tag, chk.id, chk.category, chk.message_en
        ));
        if let Some(ref rem) = chk.remediation_en {
            out.push_str(&format!("       Remediation: {}\n", rem));
        }
    }
    out
}

fn run(cli: Cli) -> Result<ExitCode, String> {
    let data_dir = cli
        .data_dir
        .unwrap_or_else(|| std::env::temp_dir().join("aegis-forensic-wb"));

    if let Commands::Doctor {
        format,
        json,
        text: _,
        strict,
    } = cli.command
    {
        let report = run_standalone_diagnostics(&data_dir);
        let use_json = json || matches!(format, Some(DoctorOutputFormat::Json));
        if use_json {
            println!("{}", serde_json::to_string_pretty(&report).unwrap());
        } else {
            print!("{}", format_doctor_text(&report));
        }
        return Ok(doctor_exit_code(report.overall_status, strict));
    }

    let engine = AegisForensicEngine::new(&data_dir).map_err(|e| e.to_string())?;

    match cli.command {
        Commands::Doctor { .. } => unreachable!("handled prior to engine construction"),
        Commands::Status => {
            let status = engine.status().map_err(|e| e.to_string())?;
            println!("{}", serde_json::to_string_pretty(&status).unwrap());
        }
        Commands::Scan => {
            let devices = engine.scan_devices().map_err(|e| e.to_string())?;
            println!("{}", serde_json::to_string_pretty(&devices).unwrap());
        }
        Commands::Block { device_id } => {
            let dev = engine.block_device(&device_id).map_err(|e| e.to_string())?;
            println!("{}", serde_json::to_string_pretty(&dev).unwrap());
        }
        Commands::AuthorizeDest {
            device_id,
            justification,
            token,
            remember,
        } => {
            let dev = engine
                .authorize_destination_with_persistence(
                    &device_id,
                    &justification,
                    &token,
                    remember,
                )
                .map_err(|e| e.to_string())?;
            println!("{}", serde_json::to_string_pretty(&dev).unwrap());
        }
        Commands::VerifyDevice { device_id } => {
            let report = engine
                .verify_device_write_block(&device_id)
                .map_err(|e| e.to_string())?;
            println!("{}", serde_json::to_string_pretty(&report).unwrap());
            if !report.passed {
                return Ok(ExitCode::from(1));
            }
        }
        Commands::ReadSmart { device_id } => {
            let smart = engine
                .read_device_smart(&device_id)
                .map_err(|e| e.to_string())?;
            println!("{}", serde_json::to_string_pretty(&smart).unwrap());
        }
        Commands::InspectCmd {
            device_id,
            protocol,
            opcode,
            sub_opcode,
            process,
        } => {
            let proto = match protocol.to_uppercase().as_str() {
                "SCSI" | "USB" => CommandProtocol::Scsi,
                "ATA" | "SATA" => CommandProtocol::Ata,
                "NVME" => CommandProtocol::Nvme,
                _ => return Err("Unsupported protocol. Use SCSI, ATA, or NVME.".to_string()),
            };
            let op = parse_u8_hex_or_dec(&opcode)?;
            let sub = parse_u8_hex_or_dec(&sub_opcode)?;
            let outcome = engine
                .inspect_command(&CommandInspectionRequest {
                    device_id,
                    protocol: proto,
                    opcode: op,
                    sub_opcode: sub,
                    lba: Some(0),
                    byte_length: Some(512),
                    process_name: process,
                })
                .map_err(|e| e.to_string())?;
            println!("{}", serde_json::to_string_pretty(&outcome).unwrap());
        }
        Commands::ValidateDaubert { out } => {
            let report = engine.run_daubert_validation().map_err(|e| e.to_string())?;
            let json = serde_json::to_string_pretty(&report).unwrap();
            if let Some(out_path) = out {
                if let Some(parent) = out_path.parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                    }
                }
                std::fs::write(&out_path, &json).map_err(|e| e.to_string())?;
            }
            println!("{}", json);
            if !report.overall_passed {
                return Err("Daubert validation FAILED".to_string());
            }
        }
        Commands::Hash { path } => {
            let digest = MultiHasher::hash_file(&path).map_err(|e| e.to_string())?;
            println!("{}", serde_json::to_string_pretty(&digest).unwrap());
        }
        Commands::AcquireRaw {
            source,
            destination,
            sector_size,
        } => {
            let report = RawBitstreamImager::acquire_raw(&source, &destination, sector_size)
                .map_err(|e| e.to_string())?;
            println!("{}", serde_json::to_string_pretty(&report).unwrap());
            if !report.verified_match {
                return Err("Raw acquisition hash verification FAILED".to_string());
            }
        }
        Commands::AuditVerify => {
            let valid = engine.verify_audit_chain().map_err(|e| e.to_string())?;
            let entries = engine.audit_entries().map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "audit_chain_valid": valid,
                    "entry_count": entries.len()
                }))
                .unwrap()
            );
            if !valid {
                return Err("Audit hash-chain integrity check FAILED".to_string());
            }
        }
        Commands::ExportLog { out } => {
            let entries = engine.audit_entries().map_err(|e| e.to_string())?;
            let valid = engine.verify_audit_chain().unwrap_or(false);
            let payload = serde_json::to_string_pretty(&serde_json::json!({
                "audit_chain_valid": valid,
                "entry_count": entries.len(),
                "entries": entries
            }))
            .unwrap();
            if let Some(out_path) = out {
                if let Some(parent) = out_path.parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                    }
                }
                std::fs::write(&out_path, &payload).map_err(|e| e.to_string())?;
            }
            println!("{}", payload);
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("aegis-wb error: {}", e);
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn parses_hex_and_decimal_opcodes_safely() {
        assert_eq!(parse_u8_hex_or_dec("0x2A").unwrap(), 0x2A);
        assert_eq!(parse_u8_hex_or_dec("0X09").unwrap(), 0x09);
        assert_eq!(parse_u8_hex_or_dec("42").unwrap(), 42);
        assert!(parse_u8_hex_or_dec("0xZZ").is_err());
        assert!(parse_u8_hex_or_dec("256").is_err());
    }

    #[test]
    fn doctor_cli_flags_and_conflicts_behave_correctly() {
        let ok_json = Cli::try_parse_from(["aegis-wb", "doctor", "--format", "json"]);
        assert!(ok_json.is_ok());
        let ok_short_json = Cli::try_parse_from(["aegis-wb", "doctor", "--json", "--strict"]);
        assert!(ok_short_json.is_ok());
        let ok_short_text = Cli::try_parse_from(["aegis-wb", "doctor", "--text"]);
        assert!(ok_short_text.is_ok());

        // Conflicting format flags must be rejected
        assert!(Cli::try_parse_from(["aegis-wb", "doctor", "--json", "--text"]).is_err());
        assert!(Cli::try_parse_from(["aegis-wb", "doctor", "--json", "--format", "text"]).is_err());
        assert!(Cli::try_parse_from(["aegis-wb", "doctor", "--text", "--format", "json"]).is_err());
    }

    #[test]
    fn doctor_exit_codes_follow_spec() {
        assert_eq!(
            doctor_exit_code(DoctorStatus::Pass, false),
            ExitCode::SUCCESS
        );
        assert_eq!(
            doctor_exit_code(DoctorStatus::Pass, true),
            ExitCode::SUCCESS
        );
        assert_eq!(
            doctor_exit_code(DoctorStatus::Warn, false),
            ExitCode::SUCCESS
        );
        assert_eq!(
            doctor_exit_code(DoctorStatus::Warn, true),
            ExitCode::from(2)
        );
        assert_eq!(
            doctor_exit_code(DoctorStatus::Fail, false),
            ExitCode::from(1)
        );
        assert_eq!(
            doctor_exit_code(DoctorStatus::Fail, true),
            ExitCode::from(1)
        );
    }

    #[test]
    fn doctor_command_runs_on_valid_and_unwritable_data_dir() {
        let dir = tempdir().unwrap();
        let cli_ok = Cli::try_parse_from([
            "aegis-wb",
            "--data-dir",
            dir.path().to_str().unwrap(),
            "doctor",
            "--format",
            "json",
        ])
        .unwrap();
        assert_eq!(run(cli_ok).unwrap(), ExitCode::SUCCESS);

        let blocking_file = dir.path().join("blocked");
        std::fs::write(&blocking_file, b"file").unwrap();
        let cli_fail = Cli::try_parse_from([
            "aegis-wb",
            "--data-dir",
            blocking_file.to_str().unwrap(),
            "doctor",
            "--json",
        ])
        .unwrap();
        assert_eq!(run(cli_fail).unwrap(), ExitCode::from(1));
    }
}
