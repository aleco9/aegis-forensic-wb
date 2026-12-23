use aegis_core::domain::{CommandInspectionRequest, ExaminerProfile, ForensicEvent};
use aegis_core::patterns::ForensicEventObserver;
use aegis_core::{AegisForensicEngine, CommandProtocol};
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::stream::Stream;
use serde::{Deserialize, Serialize};
use std::convert::Infallible;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::broadcast;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::StreamExt;
use tower_http::cors::CorsLayer;

pub struct DaemonState {
    pub engine: Arc<AegisForensicEngine>,
    pub sse_tx: broadcast::Sender<ForensicEvent>,
}

struct SseObserver {
    tx: broadcast::Sender<ForensicEvent>,
}

impl ForensicEventObserver for SseObserver {
    fn on_event(&self, event: &ForensicEvent) {
        let _ = self.tx.send(event.clone());
    }
}

#[derive(Deserialize)]
struct DeviceActionReq {
    device_id: String,
}

#[derive(Deserialize)]
struct AuthorizeDestReq {
    device_id: String,
    justification: String,
    confirmation_token: String,
}

#[derive(Deserialize)]
struct AutoBlockReq {
    enabled: bool,
}

#[derive(Deserialize)]
struct InspectCmdReq {
    device_id: String,
    protocol: String,
    opcode: u8,
    sub_opcode: Option<u8>,
    process_name: Option<String>,
}

#[derive(Serialize)]
struct ApiError {
    error: String,
}

fn err_resp(status: StatusCode, msg: impl ToString) -> (StatusCode, Json<ApiError>) {
    (
        status,
        Json(ApiError {
            error: msg.to_string(),
        }),
    )
}

async fn get_status(
    State(state): State<Arc<DaemonState>>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ApiError>)> {
    let status = state
        .engine
        .status()
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(serde_json::to_value(status).unwrap()))
}

async fn get_devices(
    State(state): State<Arc<DaemonState>>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ApiError>)> {
    let devices = state
        .engine
        .scan_devices()
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(serde_json::to_value(devices).unwrap()))
}

async fn post_block(
    State(state): State<Arc<DaemonState>>,
    Json(req): Json<DeviceActionReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ApiError>)> {
    let dev = state
        .engine
        .block_device(&req.device_id)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e))?;
    Ok(Json(serde_json::to_value(dev).unwrap()))
}

async fn post_authorize_dest(
    State(state): State<Arc<DaemonState>>,
    Json(req): Json<AuthorizeDestReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ApiError>)> {
    let dev = state
        .engine
        .authorize_destination(&req.device_id, &req.justification, &req.confirmation_token)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e))?;
    Ok(Json(serde_json::to_value(dev).unwrap()))
}

async fn post_block_all(
    State(state): State<Arc<DaemonState>>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ApiError>)> {
    let count = state
        .engine
        .block_all_external()
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(serde_json::json!({ "blocked_count": count })))
}

async fn post_auto_block(
    State(state): State<Arc<DaemonState>>,
    Json(req): Json<AutoBlockReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ApiError>)> {
    let enabled = state
        .engine
        .set_auto_block(req.enabled)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(
        serde_json::json!({ "auto_block_new_devices": enabled }),
    ))
}

async fn post_examiner(
    State(state): State<Arc<DaemonState>>,
    Json(profile): Json<ExaminerProfile>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ApiError>)> {
    let updated = state
        .engine
        .set_examiner(profile)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(serde_json::to_value(updated).unwrap()))
}

async fn post_inspect_cmd(
    State(state): State<Arc<DaemonState>>,
    Json(req): Json<InspectCmdReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ApiError>)> {
    let protocol = match req.protocol.to_uppercase().as_str() {
        "SCSI" | "USB" => CommandProtocol::Scsi,
        "ATA" | "SATA" => CommandProtocol::Ata,
        "NVME" => CommandProtocol::Nvme,
        _ => {
            return Err(err_resp(
                StatusCode::BAD_REQUEST,
                "Invalid protocol (use SCSI, ATA, or NVME)",
            ))
        }
    };
    let outcome = state
        .engine
        .inspect_command(&CommandInspectionRequest {
            device_id: req.device_id,
            protocol,
            opcode: req.opcode,
            sub_opcode: req.sub_opcode.unwrap_or(0),
            lba: Some(0),
            byte_length: Some(512),
            process_name: req.process_name.unwrap_or_else(|| "daemon-api".to_string()),
        })
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(serde_json::to_value(outcome).unwrap()))
}

async fn post_validate_daubert(
    State(state): State<Arc<DaemonState>>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ApiError>)> {
    let report = state
        .engine
        .run_daubert_validation()
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(serde_json::to_value(report).unwrap()))
}

async fn get_audit(
    State(state): State<Arc<DaemonState>>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ApiError>)> {
    let entries = state
        .engine
        .audit_entries()
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let valid = state.engine.verify_audit_chain().unwrap_or(false);
    Ok(Json(serde_json::json!({
        "chain_valid": valid,
        "count": entries.len(),
        "entries": entries
    })))
}

async fn get_events_sse(
    State(state): State<Arc<DaemonState>>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let rx = state.sse_tx.subscribe();
    let stream = BroadcastStream::new(rx).filter_map(|msg| match msg {
        Ok(ev) => {
            let json = serde_json::to_string(&ev).unwrap_or_default();
            Some(Ok(Event::default().event("forensic_event").data(json)))
        }
        Err(_) => None,
    });
    Sse::new(stream).keep_alive(KeepAlive::default())
}

pub fn build_router(engine: Arc<AegisForensicEngine>) -> Router {
    let (sse_tx, _) = broadcast::channel::<ForensicEvent>(128);
    engine
        .event_bus
        .subscribe(Arc::new(SseObserver { tx: sse_tx.clone() }));
    let state = Arc::new(DaemonState { engine, sse_tx });

    Router::new()
        .route("/api/v1/status", get(get_status))
        .route("/api/v1/devices", get(get_devices))
        .route("/api/v1/devices/block", post(post_block))
        .route("/api/v1/devices/authorize-dest", post(post_authorize_dest))
        .route("/api/v1/devices/block-all", post(post_block_all))
        .route("/api/v1/policy/auto-block", post(post_auto_block))
        .route("/api/v1/examiner", post(post_examiner))
        .route("/api/v1/inspect", post(post_inspect_cmd))
        .route("/api/v1/validate/daubert", post(post_validate_daubert))
        .route("/api/v1/audit", get(get_audit))
        .route("/api/v1/events", get(get_events_sse))
        .layer(CorsLayer::permissive())
        .with_state(state)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();

    let data_dir = std::env::var("AEGIS_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir().join("aegis-forensic-wb"));
    let bind_addr =
        std::env::var("AEGIS_BIND_ADDR").unwrap_or_else(|_| "127.0.0.1:17420".to_string());

    let engine = Arc::new(AegisForensicEngine::new(&data_dir)?);
    let app = build_router(engine);

    tracing::info!(
        "Aegis Forensic Write Blocker Daemon listening on http://{} (data: {})",
        bind_addr,
        data_dir.display()
    );
    let listener = tokio::net::TcpListener::bind(&bind_addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}
