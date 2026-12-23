use crate::domain::{AegisError, AegisResult, AuditEntry, DualTimestamp};
use crate::ports::AuditLedgerPort;
use aegis_hal_ffi::CommandVerdict;
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use uuid::Uuid;

pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

pub struct AuditEntryInput {
    pub event_type: String,
    pub device_id: String,
    pub protocol: Option<String>,
    pub opcode_hex: Option<String>,
    pub verdict: Option<CommandVerdict>,
    pub summary_es: String,
    pub summary_en: String,
    pub examiner: String,
    pub case_number: String,
}

pub fn compute_entry_hash(entry: &AuditEntry) -> String {
    let mut hasher = Sha256::new();
    let canonical = format!(
        "{}|{}|{}|{}|{}|{}|{}|{:?}|{}|{}|{}|{}|{}",
        entry.sequence,
        entry.entry_id,
        entry.timestamp.utc.to_rfc3339(),
        entry.event_type,
        entry.device_id,
        entry.protocol.as_deref().unwrap_or(""),
        entry.opcode_hex.as_deref().unwrap_or(""),
        entry.verdict,
        entry.summary_es,
        entry.summary_en,
        entry.examiner,
        entry.case_number,
        entry.prev_hash
    );
    hasher.update(canonical.as_bytes());
    hex::encode(hasher.finalize())
}

pub struct HashChainAuditLedger {
    path: Option<PathBuf>,
    entries: Mutex<Vec<AuditEntry>>,
}

impl HashChainAuditLedger {
    pub fn in_memory() -> Self {
        Self {
            path: None,
            entries: Mutex::new(Vec::new()),
        }
    }

    pub fn with_file(path: impl AsRef<Path>) -> AegisResult<Self> {
        let path_buf = path.as_ref().to_path_buf();
        let mut loaded = Vec::new();
        if path_buf.exists() {
            let file = File::open(&path_buf)?;
            let reader = BufReader::new(file);
            for line in reader.lines() {
                let l = line?;
                if l.trim().is_empty() {
                    continue;
                }
                let entry: AuditEntry = serde_json::from_str(&l)?;
                loaded.push(entry);
            }
        }
        Ok(Self {
            path: Some(path_buf),
            entries: Mutex::new(loaded),
        })
    }

    pub fn record(&self, input: AuditEntryInput) -> AegisResult<AuditEntry> {
        let mut guard = self.entries.lock().expect("audit ledger mutex poisoned");
        let sequence = guard.len() as u64 + 1;
        let prev_hash = guard
            .last()
            .map(|e| e.entry_hash.clone())
            .unwrap_or_else(|| GENESIS_HASH.to_string());

        let mut entry = AuditEntry {
            sequence,
            entry_id: Uuid::new_v4().to_string(),
            timestamp: DualTimestamp::now(),
            event_type: input.event_type,
            device_id: input.device_id,
            protocol: input.protocol,
            opcode_hex: input.opcode_hex,
            verdict: input.verdict,
            summary_es: input.summary_es,
            summary_en: input.summary_en,
            examiner: input.examiner,
            case_number: input.case_number,
            prev_hash,
            entry_hash: String::new(),
        };
        entry.entry_hash = compute_entry_hash(&entry);

        if let Some(ref p) = self.path {
            if let Some(parent) = p.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            let mut file = OpenOptions::new().create(true).append(true).open(p)?;
            writeln!(file, "{}", serde_json::to_string(&entry)?)?;
        }

        guard.push(entry.clone());
        Ok(entry)
    }

    pub fn verify_entries(entries: &[AuditEntry]) -> AegisResult<bool> {
        let mut expected_prev = GENESIS_HASH.to_string();
        for (idx, entry) in entries.iter().enumerate() {
            if entry.sequence != (idx as u64 + 1) {
                return Err(AegisError::AuditIntegrityError {
                    index: idx,
                    details: format!(
                        "Sequence mismatch: expected {}, found {}",
                        idx + 1,
                        entry.sequence
                    ),
                });
            }
            if entry.prev_hash != expected_prev {
                return Err(AegisError::AuditIntegrityError {
                    index: idx,
                    details: "Previous hash link broken".to_string(),
                });
            }
            let recomputed = compute_entry_hash(entry);
            if entry.entry_hash != recomputed {
                return Err(AegisError::AuditIntegrityError {
                    index: idx,
                    details: "Entry SHA-256 digest mismatch (tampering detected)".to_string(),
                });
            }
            expected_prev = entry.entry_hash.clone();
        }
        Ok(true)
    }
}

impl AuditLedgerPort for HashChainAuditLedger {
    fn append(&self, mut entry: AuditEntry) -> AegisResult<AuditEntry> {
        let mut guard = self.entries.lock().expect("audit ledger mutex poisoned");
        entry.sequence = guard.len() as u64 + 1;
        entry.prev_hash = guard
            .last()
            .map(|e| e.entry_hash.clone())
            .unwrap_or_else(|| GENESIS_HASH.to_string());
        entry.entry_hash = compute_entry_hash(&entry);

        if let Some(ref p) = self.path {
            if let Some(parent) = p.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            let mut file = OpenOptions::new().create(true).append(true).open(p)?;
            writeln!(file, "{}", serde_json::to_string(&entry)?)?;
        }
        guard.push(entry.clone());
        Ok(entry)
    }

    fn entries(&self) -> AegisResult<Vec<AuditEntry>> {
        let guard = self.entries.lock().expect("audit ledger mutex poisoned");
        Ok(guard.clone())
    }

    fn verify_chain_integrity(&self) -> AegisResult<bool> {
        let guard = self.entries.lock().expect("audit ledger mutex poisoned");
        Self::verify_entries(&guard)
    }
}
