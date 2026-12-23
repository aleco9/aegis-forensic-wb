use aegis_core::crypto::{MultiHasher, RawBitstreamImager};
use aegis_core::domain::{
    AuditEntry, CommandInspectionOutcome, CommandInspectionRequest, DaubertValidationReport,
    ExaminerProfile, MultiHashDigest, RawAcquisitionReport, StorageDevice,
};
use aegis_core::{AegisForensicEngine, CommandProtocol, EngineStatus};
use std::sync::Arc;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::TrayIconBuilder;
use tauri::{Manager, State};

pub struct AppState {
    pub engine: Arc<AegisForensicEngine>,
}

#[tauri::command]
fn get_status(state: State<'_, AppState>) -> Result<EngineStatus, String> {
    state.engine.status().map_err(|e| e.to_string())
}

#[tauri::command]
fn scan_devices(state: State<'_, AppState>) -> Result<Vec<StorageDevice>, String> {
    state.engine.scan_devices().map_err(|e| e.to_string())
}

#[tauri::command]
fn block_device(state: State<'_, AppState>, device_id: String) -> Result<StorageDevice, String> {
    state
        .engine
        .block_device(&device_id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn authorize_destination(
    state: State<'_, AppState>,
    device_id: String,
    justification: String,
    confirmation_token: String,
) -> Result<StorageDevice, String> {
    state
        .engine
        .authorize_destination(&device_id, &justification, &confirmation_token)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn block_all_external(state: State<'_, AppState>) -> Result<usize, String> {
    state.engine.block_all_external().map_err(|e| e.to_string())
}

#[tauri::command]
fn set_auto_block(state: State<'_, AppState>, enabled: bool) -> Result<bool, String> {
    state
        .engine
        .set_auto_block(enabled)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn set_examiner(
    state: State<'_, AppState>,
    profile: ExaminerProfile,
) -> Result<ExaminerProfile, String> {
    state
        .engine
        .set_examiner(profile)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn inspect_command(
    state: State<'_, AppState>,
    device_id: String,
    protocol: String,
    opcode: u8,
    sub_opcode: u8,
    process_name: String,
) -> Result<CommandInspectionOutcome, String> {
    let proto = match protocol.to_uppercase().as_str() {
        "SCSI" | "USB" => CommandProtocol::Scsi,
        "ATA" | "SATA" => CommandProtocol::Ata,
        "NVME" => CommandProtocol::Nvme,
        _ => return Err("Unsupported protocol".to_string()),
    };
    state
        .engine
        .inspect_command(&CommandInspectionRequest {
            device_id,
            protocol: proto,
            opcode,
            sub_opcode,
            lba: Some(0),
            byte_length: Some(512),
            process_name,
        })
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn run_daubert_validation(state: State<'_, AppState>) -> Result<DaubertValidationReport, String> {
    state
        .engine
        .run_daubert_validation()
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn get_audit_log(state: State<'_, AppState>) -> Result<Vec<AuditEntry>, String> {
    state.engine.audit_entries().map_err(|e| e.to_string())
}

#[tauri::command]
fn hash_file(path: String) -> Result<MultiHashDigest, String> {
    MultiHasher::hash_file(path).map_err(|e| e.to_string())
}

#[tauri::command]
fn acquire_raw(
    source: String,
    destination: String,
    sector_size: u32,
) -> Result<RawAcquisitionReport, String> {
    RawBitstreamImager::acquire_raw(source, destination, sector_size).map_err(|e| e.to_string())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let data_dir = std::env::temp_dir().join("aegis-forensic-wb-desktop");
    let engine = Arc::new(
        AegisForensicEngine::new(&data_dir).expect("Failed to initialize AegisForensicEngine"),
    );
    let tray_engine = engine.clone();

    tauri::Builder::default()
        .plugin(tauri_plugin_shell::init())
        .manage(AppState { engine })
        .setup(move |app| {
            let show_i = MenuItem::with_id(app, "show", "Abrir Consola DFIR", true, None::<&str>)?;
            let block_all_i = MenuItem::with_id(
                app,
                "block_all",
                "Bloquear Todo Medio Externo",
                true,
                None::<&str>,
            )?;
            let quit_i = MenuItem::with_id(app, "quit", "Salir", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show_i, &block_all_i, &quit_i])?;

            let engine_for_menu = tray_engine.clone();
            let _tray = TrayIconBuilder::new()
                .menu(&menu)
                .tooltip("Aegis Forensic Write Blocker — Proteccion Activa")
                .on_menu_event(move |app, event| match event.id.as_ref() {
                    "show" => {
                        if let Some(win) = app.get_webview_window("main") {
                            let _ = win.show();
                            let _ = win.set_focus();
                        }
                    }
                    "block_all" => {
                        let _ = engine_for_menu.block_all_external();
                    }
                    "quit" => {
                        app.exit(0);
                    }
                    _ => {}
                })
                .build(app)?;
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_status,
            scan_devices,
            block_device,
            authorize_destination,
            block_all_external,
            set_auto_block,
            set_examiner,
            inspect_command,
            run_daubert_validation,
            get_audit_log,
            hash_file,
            acquire_raw,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Aegis Forensic Write Blocker Tauri application");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_engine_initializes_cleanly() {
        let dir = std::env::temp_dir().join("aegis-desktop-unit-test");
        let _ = std::fs::remove_dir_all(&dir);
        let engine = AegisForensicEngine::new(&dir).unwrap();
        let status = engine.status().unwrap();
        assert!(status.audit_chain_valid);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
