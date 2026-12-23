use crate::audit::{AuditEntryInput, HashChainAuditLedger};
use crate::domain::{
    AegisError, AegisResult, CommandInspectionOutcome, CommandInspectionRequest,
    DeviceProtectionState, DualTimestamp, ExaminerProfile, ForensicEvent, StorageDevice,
};
use crate::ports::BlockDevicePort;
use aegis_hal_ffi::{classify_command, CommandClassification, CommandVerdict};
use std::sync::{Arc, Mutex};
use uuid::Uuid;

// ============================================================================
// Pattern 1: Strategy Pattern (OS Native vs Virtual Block Device Strategy)
// ============================================================================

pub trait WriteBlockerStrategy: Send + Sync {
    fn name(&self) -> &'static str;
    fn port(&self) -> &dyn BlockDevicePort;
}

pub struct StrategyContext {
    active: Arc<dyn WriteBlockerStrategy>,
}

impl StrategyContext {
    pub fn new(strategy: Arc<dyn WriteBlockerStrategy>) -> Self {
        Self { active: strategy }
    }

    pub fn set_strategy(&mut self, strategy: Arc<dyn WriteBlockerStrategy>) {
        self.active = strategy;
    }

    pub fn active_name(&self) -> &'static str {
        self.active.name()
    }

    pub fn port(&self) -> &dyn BlockDevicePort {
        self.active.port()
    }
}

// ============================================================================
// Pattern 2: Chain of Responsibility (Write -> TrimUnmap -> HpaDco -> Audit)
// ============================================================================

pub struct InspectionContext<'a> {
    pub request: &'a CommandInspectionRequest,
    pub classification: CommandClassification,
    pub device_state: DeviceProtectionState,
    pub examiner: &'a ExaminerProfile,
    pub audit_ledger: &'a HashChainAuditLedger,
    pub handled_by: Option<String>,
    pub allowed: bool,
    pub audit_entry_hash: Option<String>,
}

pub trait CommandInspectionHandler: Send + Sync {
    fn name(&self) -> &'static str;
    fn handle(&self, ctx: &mut InspectionContext<'_>) -> AegisResult<()>;
}

pub struct WriteInspectionHandler;
impl CommandInspectionHandler for WriteInspectionHandler {
    fn name(&self) -> &'static str {
        "WriteInspectionHandler"
    }

    fn handle(&self, ctx: &mut InspectionContext<'_>) -> AegisResult<()> {
        if (ctx.device_state == DeviceProtectionState::WriteBlocked
            || ctx.device_state == DeviceProtectionState::Quarantined)
            && matches!(
                ctx.classification.verdict,
                CommandVerdict::BlockWrite
                    | CommandVerdict::BlockFormatSanitize
                    | CommandVerdict::BlockUnknownFailClosed
            )
        {
            ctx.allowed = false;
            ctx.handled_by = Some(self.name().to_string());
        }
        Ok(())
    }
}

pub struct TrimUnmapInspectionHandler;
impl CommandInspectionHandler for TrimUnmapInspectionHandler {
    fn name(&self) -> &'static str {
        "TrimUnmapInspectionHandler"
    }

    fn handle(&self, ctx: &mut InspectionContext<'_>) -> AegisResult<()> {
        if (ctx.device_state == DeviceProtectionState::WriteBlocked
            || ctx.device_state == DeviceProtectionState::Quarantined)
            && ctx.classification.verdict == CommandVerdict::BlockTrimUnmap
        {
            ctx.allowed = false;
            ctx.handled_by = Some(self.name().to_string());
        }
        Ok(())
    }
}

pub struct HpaDcoInspectionHandler;
impl CommandInspectionHandler for HpaDcoInspectionHandler {
    fn name(&self) -> &'static str {
        "HpaDcoInspectionHandler"
    }

    fn handle(&self, ctx: &mut InspectionContext<'_>) -> AegisResult<()> {
        if (ctx.device_state == DeviceProtectionState::WriteBlocked
            || ctx.device_state == DeviceProtectionState::Quarantined)
            && ctx.classification.verdict == CommandVerdict::BlockHpaDco
        {
            ctx.allowed = false;
            ctx.handled_by = Some(self.name().to_string());
        }
        Ok(())
    }
}

pub struct AuditTrailInspectionHandler;
impl CommandInspectionHandler for AuditTrailInspectionHandler {
    fn name(&self) -> &'static str {
        "AuditTrailInspectionHandler"
    }

    fn handle(&self, ctx: &mut InspectionContext<'_>) -> AegisResult<()> {
        if ctx.handled_by.is_none() {
            ctx.handled_by = Some(self.name().to_string());
        }
        let event_type = if ctx.allowed {
            "COMMAND_ALLOWED"
        } else {
            "COMMAND_REFUSED"
        };
        let entry = ctx.audit_ledger.record(AuditEntryInput {
            event_type: event_type.to_string(),
            device_id: ctx.request.device_id.clone(),
            protocol: Some(format!("{:?}", ctx.request.protocol).to_uppercase()),
            opcode_hex: Some(format!("0x{:02X}", ctx.request.opcode)),
            verdict: Some(ctx.classification.verdict),
            summary_es: format!(
                "[{}] {} (proceso: {}) — {}",
                ctx.classification.mnemonic,
                if ctx.allowed {
                    "PERMITIDO"
                } else {
                    "RECHAZADO"
                },
                ctx.request.process_name,
                ctx.classification.explanation_es
            ),
            summary_en: format!(
                "[{}] {} (process: {}) — {}",
                ctx.classification.mnemonic,
                if ctx.allowed { "ALLOWED" } else { "REFUSED" },
                ctx.request.process_name,
                ctx.classification.explanation_en
            ),
            examiner: ctx.examiner.examiner_name.clone(),
            case_number: ctx.examiner.case_number.clone(),
        })?;
        ctx.audit_entry_hash = Some(entry.entry_hash);
        Ok(())
    }
}

pub struct CommandInspectionChain {
    handlers: Vec<Box<dyn CommandInspectionHandler>>,
}

impl Default for CommandInspectionChain {
    fn default() -> Self {
        Self {
            handlers: vec![
                Box::new(WriteInspectionHandler),
                Box::new(TrimUnmapInspectionHandler),
                Box::new(HpaDcoInspectionHandler),
                Box::new(AuditTrailInspectionHandler),
            ],
        }
    }
}

impl CommandInspectionChain {
    pub fn inspect(
        &self,
        request: &CommandInspectionRequest,
        device_state: DeviceProtectionState,
        examiner: &ExaminerProfile,
        audit_ledger: &HashChainAuditLedger,
    ) -> AegisResult<CommandInspectionOutcome> {
        let classification = classify_command(request.protocol, request.opcode, request.sub_opcode);

        let initial_allowed = match device_state {
            DeviceProtectionState::AuthorizedDestination
            | DeviceProtectionState::TrustedSystem
            | DeviceProtectionState::Unprotected => true,
            DeviceProtectionState::WriteBlocked | DeviceProtectionState::Quarantined => {
                classification.is_allowed_read_only
            }
        };

        let mut ctx = InspectionContext {
            request,
            classification,
            device_state,
            examiner,
            audit_ledger,
            handled_by: None,
            allowed: initial_allowed,
            audit_entry_hash: None,
        };

        for handler in &self.handlers {
            handler.handle(&mut ctx)?;
        }

        Ok(CommandInspectionOutcome {
            device_id: request.device_id.clone(),
            allowed: ctx.allowed,
            handled_by: ctx
                .handled_by
                .unwrap_or_else(|| "AuditTrailInspectionHandler".to_string()),
            classification: ctx.classification,
            timestamp: DualTimestamp::now(),
            audit_entry_hash: ctx.audit_entry_hash,
        })
    }
}

// ============================================================================
// Pattern 3: State Pattern (DeviceProtectionStateMachine)
// ============================================================================

pub struct DeviceProtectionStateMachine;

impl DeviceProtectionStateMachine {
    pub fn expected_confirmation_token(device_id: &str) -> String {
        format!("AUTHORIZE-RW-{}", device_id)
    }

    pub fn transition_to_write_blocked(device: &mut StorageDevice) -> AegisResult<()> {
        if device.is_boot_disk || device.state == DeviceProtectionState::TrustedSystem {
            return Err(AegisError::BootDiskProtectionViolation(
                device.device_id.clone(),
            ));
        }
        device.state = DeviceProtectionState::WriteBlocked;
        device.last_authorization_reason = None;
        Ok(())
    }

    pub fn transition_to_authorized_destination(
        device: &mut StorageDevice,
        justification: &str,
        confirmation_token: &str,
    ) -> AegisResult<()> {
        if device.is_boot_disk || device.state == DeviceProtectionState::TrustedSystem {
            return Err(AegisError::AuthorizationRejected(
                "System boot disk cannot be reassigned as forensic destination".to_string(),
            ));
        }
        let reason = justification.trim();
        if reason.len() < 8 {
            return Err(AegisError::AuthorizationRejected(
                "Mandatory forensic justification must be at least 8 characters".to_string(),
            ));
        }
        let expected = Self::expected_confirmation_token(&device.device_id);
        if confirmation_token.trim() != expected {
            return Err(AegisError::AuthorizationRejected(format!(
                "Invalid confirmation token. Expected '{}'",
                expected
            )));
        }
        device.state = DeviceProtectionState::AuthorizedDestination;
        device.last_authorization_reason = Some(reason.to_string());
        Ok(())
    }
}

// ============================================================================
// Pattern 4: Command Pattern (PolicyCommand + CommandInvoker)
// ============================================================================

pub trait PolicyCommand: Send + Sync {
    fn command_name(&self) -> &'static str;
    fn execute(&self) -> AegisResult<String>;
}

pub struct BlockDeviceCommand {
    pub device_id: String,
    pub port: Arc<dyn BlockDevicePort>,
}

impl PolicyCommand for BlockDeviceCommand {
    fn command_name(&self) -> &'static str {
        "BlockDeviceCommand"
    }

    fn execute(&self) -> AegisResult<String> {
        self.port.set_write_blocked(&self.device_id, true)?;
        Ok(format!("Write-block enforced on {}", self.device_id))
    }
}

pub struct AuthorizeDestinationCommand {
    pub device_id: String,
    pub port: Arc<dyn BlockDevicePort>,
}

impl PolicyCommand for AuthorizeDestinationCommand {
    fn command_name(&self) -> &'static str {
        "AuthorizeDestinationCommand"
    }

    fn execute(&self) -> AegisResult<String> {
        self.port.set_write_blocked(&self.device_id, false)?;
        Ok(format!(
            "Authorized read-write destination on {}",
            self.device_id
        ))
    }
}

#[derive(Default)]
pub struct CommandInvoker {
    history: Mutex<Vec<String>>,
}

impl CommandInvoker {
    pub fn dispatch(&self, cmd: &dyn PolicyCommand) -> AegisResult<String> {
        let outcome = cmd.execute()?;
        let mut hist = self.history.lock().expect("invoker mutex poisoned");
        hist.push(format!("{}: {}", cmd.command_name(), outcome));
        Ok(outcome)
    }

    pub fn history(&self) -> Vec<String> {
        self.history.lock().expect("invoker mutex poisoned").clone()
    }
}

// ============================================================================
// Pattern 5: Observer Pattern (ForensicEventBus)
// ============================================================================

pub trait ForensicEventObserver: Send + Sync {
    fn on_event(&self, event: &ForensicEvent);
}

#[derive(Default)]
pub struct ForensicEventBus {
    observers: Mutex<Vec<Arc<dyn ForensicEventObserver>>>,
    recent_events: Mutex<Vec<ForensicEvent>>,
}

impl ForensicEventBus {
    pub fn subscribe(&self, observer: Arc<dyn ForensicEventObserver>) {
        self.observers
            .lock()
            .expect("event bus mutex poisoned")
            .push(observer);
    }

    pub fn publish(
        &self,
        kind: &str,
        device_id: &str,
        message_es: &str,
        message_en: &str,
        severity: &str,
    ) -> ForensicEvent {
        let event = ForensicEvent {
            event_id: Uuid::new_v4().to_string(),
            timestamp: DualTimestamp::now(),
            kind: kind.to_string(),
            device_id: device_id.to_string(),
            message_es: message_es.to_string(),
            message_en: message_en.to_string(),
            severity: severity.to_string(),
        };

        {
            let mut recent = self.recent_events.lock().expect("recent events poisoned");
            recent.push(event.clone());
            if recent.len() > 500 {
                let drain_count = recent.len() - 500;
                recent.drain(0..drain_count);
            }
        }

        let observers = self
            .observers
            .lock()
            .expect("event bus mutex poisoned")
            .clone();
        for obs in observers {
            obs.on_event(&event);
        }
        event
    }

    pub fn recent(&self) -> Vec<ForensicEvent> {
        self.recent_events
            .lock()
            .expect("recent events poisoned")
            .clone()
    }
}
