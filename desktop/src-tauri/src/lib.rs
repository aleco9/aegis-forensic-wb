use aegis_core::crypto::{MultiHasher, RawBitstreamImager};
use aegis_core::domain::{
    AuditEntry, CommandInspectionOutcome, CommandInspectionRequest, DaubertValidationReport,
    DeviceSelfTestReport, ExaminerProfile, MultiHashDigest, RawAcquisitionReport,
    SmartHealthSnapshot, StorageDevice,
};
use aegis_core::{AegisForensicEngine, CommandProtocol, EngineStatus};
use serde::{Deserialize, Serialize};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::TrayIconBuilder;
use tauri::{AppHandle, Manager, State};

pub const DEFAULT_DAEMON_ADDR: &str = "127.0.0.1:17420";

pub struct AppState {
    pub engine: Arc<AegisForensicEngine>,
    pub data_dir: PathBuf,
    pub daemon_data_dir: PathBuf,
    pub daemon_addr: String,
    pub daemon_child: Mutex<Option<Child>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeInfo {
    pub version: String,
    pub data_dir: String,
    pub daemon_data_dir: String,
    pub daemon_url: String,
    pub daemon_running: bool,
    pub daemon_managed_by_gui: bool,
    pub cli_binary_path: Option<String>,
    pub daemon_binary_path: Option<String>,
}

pub fn isolated_daemon_data_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("daemon")
}

pub fn resolve_data_dir(app_data_dir: Option<PathBuf>) -> PathBuf {
    if let Ok(env_dir) = std::env::var("AEGIS_DATA_DIR") {
        let trimmed = env_dir.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    app_data_dir.unwrap_or_else(|| std::env::temp_dir().join("aegis-forensic-wb-desktop"))
}

fn platform_binary_filename(name: &str) -> String {
    if cfg!(windows) && !name.ends_with(".exe") {
        format!("{name}.exe")
    } else {
        name.to_string()
    }
}

pub fn discover_binary_in_dirs(name: &str, search_dirs: &[PathBuf]) -> Option<PathBuf> {
    let filename = platform_binary_filename(name);
    for dir in search_dirs {
        let candidate = dir.join(&filename);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

pub fn discover_binary(name: &str) -> Option<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(exe_path) = std::env::current_exe() {
        if let Some(parent) = exe_path.parent() {
            dirs.push(parent.to_path_buf());
        }
    }
    #[cfg(unix)]
    {
        dirs.push(PathBuf::from("/usr/bin"));
        dirs.push(PathBuf::from("/usr/local/bin"));
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        dirs.extend(std::env::split_paths(&path_var));
    }
    discover_binary_in_dirs(name, &dirs)
}

pub fn is_daemon_listening(addr: &str) -> bool {
    let Ok(sock_addr) = addr.parse::<SocketAddr>() else {
        return false;
    };
    TcpStream::connect_timeout(&sock_addr, Duration::from_millis(150)).is_ok()
}

pub fn build_runtime_info(
    data_dir: &Path,
    daemon_data_dir: &Path,
    daemon_addr: &str,
    daemon_running: bool,
    daemon_managed_by_gui: bool,
    cli_binary_path: Option<PathBuf>,
    daemon_binary_path: Option<PathBuf>,
) -> RuntimeInfo {
    RuntimeInfo {
        version: env!("CARGO_PKG_VERSION").to_string(),
        data_dir: data_dir.display().to_string(),
        daemon_data_dir: daemon_data_dir.display().to_string(),
        daemon_url: format!("http://{daemon_addr}"),
        daemon_running,
        daemon_managed_by_gui,
        cli_binary_path: cli_binary_path.map(|p| p.display().to_string()),
        daemon_binary_path: daemon_binary_path.map(|p| p.display().to_string()),
    }
}

pub fn build_daemon_command(bin: &Path, daemon_addr: &str, daemon_data_dir: &Path) -> Command {
    let mut cmd = Command::new(bin);
    let session_token = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    cmd.env("AEGIS_DATA_DIR", daemon_data_dir)
        .env("AEGIS_BIND_ADDR", daemon_addr)
        .env("AEGIS_API_TOKEN", session_token)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // Prevent Windows from flashing/opening a blank terminal window when launching aegis-daemon.exe
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

fn spawn_managed_daemon(daemon_addr: &str, daemon_data_dir: &Path) -> Option<Child> {
    let bin = discover_binary("aegis-daemon")?;
    let _ = std::fs::create_dir_all(daemon_data_dir);
    build_daemon_command(&bin, daemon_addr, daemon_data_dir)
        .spawn()
        .ok()
}

fn terminate_managed_daemon(app: &AppHandle) {
    if let Some(state) = app.try_state::<AppState>() {
        if let Ok(mut guard) = state.daemon_child.lock() {
            if let Some(mut child) = guard.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
}

#[tauri::command]
fn get_status(state: State<'_, AppState>) -> Result<EngineStatus, String> {
    state.engine.status().map_err(|e| e.to_string())
}

#[tauri::command]
fn get_runtime_info(state: State<'_, AppState>) -> RuntimeInfo {
    let mut managed_running = false;
    if let Ok(mut guard) = state.daemon_child.lock() {
        if let Some(child) = guard.as_mut() {
            match child.try_wait() {
                Ok(None) => managed_running = true,
                Ok(Some(_)) | Err(_) => {
                    *guard = None;
                }
            }
        }
    }
    let daemon_running = managed_running || is_daemon_listening(&state.daemon_addr);
    build_runtime_info(
        &state.data_dir,
        &state.daemon_data_dir,
        &state.daemon_addr,
        daemon_running,
        managed_running,
        discover_binary("aegis-wb"),
        discover_binary("aegis-daemon"),
    )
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
fn issue_authorization_pin(
    state: State<'_, AppState>,
    device_id: String,
) -> Result<String, String> {
    state
        .engine
        .issue_authorization_pin(&device_id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn authorize_destination(
    state: State<'_, AppState>,
    device_id: String,
    justification: String,
    confirmation_token: String,
    remember_policy: Option<bool>,
) -> Result<StorageDevice, String> {
    state
        .engine
        .authorize_destination_with_persistence(
            &device_id,
            &justification,
            &confirmation_token,
            remember_policy.unwrap_or(false),
        )
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn verify_device_write_block(
    state: State<'_, AppState>,
    device_id: String,
) -> Result<DeviceSelfTestReport, String> {
    state
        .engine
        .verify_device_write_block(&device_id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn read_device_smart(
    state: State<'_, AppState>,
    device_id: String,
) -> Result<SmartHealthSnapshot, String> {
    state
        .engine
        .read_device_smart(&device_id)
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
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_shell::init())
        .setup(|app| {
            let data_dir = resolve_data_dir(app.path().app_data_dir().ok());
            let _ = std::fs::create_dir_all(&data_dir);
            let daemon_data_dir = isolated_daemon_data_dir(&data_dir);

            let engine = Arc::new(
                AegisForensicEngine::new(&data_dir)
                    .expect("Failed to initialize AegisForensicEngine"),
            );
            let tray_engine = engine.clone();

            let daemon_child = if is_daemon_listening(DEFAULT_DAEMON_ADDR) {
                None
            } else {
                spawn_managed_daemon(DEFAULT_DAEMON_ADDR, &daemon_data_dir)
            };

            app.manage(AppState {
                engine,
                data_dir,
                daemon_data_dir,
                daemon_addr: DEFAULT_DAEMON_ADDR.to_string(),
                daemon_child: Mutex::new(daemon_child),
            });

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
                        let _ = tray_engine.block_all_external();
                    }
                    "quit" => {
                        terminate_managed_daemon(app);
                        app.exit(0);
                    }
                    _ => {}
                })
                .build(app)?;
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_status,
            get_runtime_info,
            scan_devices,
            block_device,
            issue_authorization_pin,
            authorize_destination,
            verify_device_write_block,
            read_device_smart,
            block_all_external,
            set_auto_block,
            set_examiner,
            inspect_command,
            run_daubert_validation,
            get_audit_log,
            hash_file,
            acquire_raw,
        ])
        .build(tauri::generate_context!())
        .expect("error while building Aegis Forensic Write Blocker Tauri application");

    app.run(|app_handle, event| {
        if let tauri::RunEvent::Exit = event {
            terminate_managed_daemon(app_handle);
        }
    });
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

    #[test]
    fn daemon_data_dir_is_strictly_isolated_from_gui_data_dir() {
        let gui_dir = PathBuf::from("/var/lib/aegis-gui");
        let daemon_dir = isolated_daemon_data_dir(&gui_dir);
        assert_ne!(gui_dir, daemon_dir);
        assert_eq!(daemon_dir, PathBuf::from("/var/lib/aegis-gui/daemon"));
    }

    #[test]
    fn sidecar_discovery_locates_binary_in_preferred_dir() {
        let base = std::env::temp_dir().join(format!(
            "aegis-sidecar-discovery-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let dir_a = base.join("sibling");
        let dir_b = base.join("fallback");
        std::fs::create_dir_all(&dir_a).unwrap();
        std::fs::create_dir_all(&dir_b).unwrap();

        let daemon_name = platform_binary_filename("aegis-daemon");
        let expected = dir_a.join(&daemon_name);
        std::fs::write(&expected, b"stub").unwrap();
        std::fs::write(dir_b.join(&daemon_name), b"older").unwrap();

        let found = discover_binary_in_dirs("aegis-daemon", &[dir_a.clone(), dir_b.clone()]);
        assert_eq!(found, Some(expected));
        assert_eq!(
            discover_binary_in_dirs("nonexistent-bin", &[dir_a, dir_b]),
            None
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn runtime_info_serializes_with_isolated_daemon_paths() {
        let data_dir = PathBuf::from("/tmp/aegis-gui-data");
        let daemon_data_dir = isolated_daemon_data_dir(&data_dir);
        let info = build_runtime_info(
            &data_dir,
            &daemon_data_dir,
            DEFAULT_DAEMON_ADDR,
            true,
            true,
            Some(PathBuf::from("/usr/local/bin/aegis-wb")),
            Some(PathBuf::from("/usr/local/bin/aegis-daemon")),
        );
        assert_eq!(info.version, env!("CARGO_PKG_VERSION"));
        assert_eq!(info.daemon_url, "http://127.0.0.1:17420");
        assert!(info.daemon_running);
        assert!(info.daemon_managed_by_gui);
        assert_ne!(info.data_dir, info.daemon_data_dir);

        let json = serde_json::to_string(&info).unwrap();
        assert!(json.contains("\"daemon_managed_by_gui\":true"));
        assert!(json.contains("\"daemon_url\":\"http://127.0.0.1:17420\""));
    }

    #[test]
    fn build_daemon_command_sets_isolated_env_and_program() {
        let bin = PathBuf::from("/usr/local/bin/aegis-daemon");
        let dir = PathBuf::from("/tmp/aegis-gui/daemon");
        let cmd = build_daemon_command(&bin, DEFAULT_DAEMON_ADDR, &dir);
        assert_eq!(cmd.get_program(), bin.as_os_str());
        let envs: Vec<(String, String)> = cmd
            .get_envs()
            .filter_map(|(k, v)| Some((k.to_string_lossy().into(), v?.to_string_lossy().into())))
            .collect();
        assert!(envs.contains(&("AEGIS_DATA_DIR".to_string(), dir.display().to_string())));
        assert!(envs.contains(&(
            "AEGIS_BIND_ADDR".to_string(),
            DEFAULT_DAEMON_ADDR.to_string()
        )));
    }
}
