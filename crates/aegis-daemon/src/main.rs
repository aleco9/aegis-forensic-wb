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

async fn get_doctor(
    State(state): State<Arc<DaemonState>>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ApiError>)> {
    let report = state
        .engine
        .run_diagnostics()
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(serde_json::to_value(report).unwrap()))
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
        .route("/api/v1/doctor", get(get_doctor))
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

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    async fn send_http(addr: std::net::SocketAddr, req: &str) -> String {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(req.as_bytes()).await.unwrap();
        stream.shutdown().await.unwrap();
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        String::from_utf8_lossy(&buf).to_string()
    }

    #[tokio::test]
    async fn daemon_http_and_sse_endpoints_work_end_to_end() {
        let dir = std::env::temp_dir().join(format!("aegis-daemon-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        let engine = Arc::new(AegisForensicEngine::new(&dir).unwrap());
        let app = build_router(engine);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server_handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        // 1. GET /api/v1/status
        let resp = send_http(
            addr,
            "GET /api/v1/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "status resp: {resp}");
        assert!(resp.contains("\"audit_chain_valid\":true"));

        // 1b. GET /api/v1/doctor
        let doc_resp = send_http(
            addr,
            "GET /api/v1/doctor HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            doc_resp.starts_with("HTTP/1.1 200 OK"),
            "doctor resp: {doc_resp}"
        );
        assert!(doc_resp.contains("\"native_hal_ffi\""));
        assert!(doc_resp.contains("\"audit_ledger_integrity\""));
        assert!(doc_resp.contains("\"total\":7"));

        // 2. GET /api/v1/devices includes USB, SATA, and NVMe virtual witness media
        let dev_resp = send_http(
            addr,
            "GET /api/v1/devices HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(dev_resp.starts_with("HTTP/1.1 200 OK"));
        assert!(dev_resp.contains("virt-usb-01"));
        assert!(dev_resp.contains("virt-sata-01"));
        assert!(dev_resp.contains("virt-nvme-01"));

        // 3. Connect to SSE /api/v1/events and trigger POST /api/v1/inspect
        let mut sse_stream = TcpStream::connect(addr).await.unwrap();
        sse_stream
            .write_all(b"GET /api/v1/events HTTP/1.1\r\nHost: localhost\r\nAccept: text/event-stream\r\n\r\n")
            .await
            .unwrap();
        // Give SSE subscription a moment to register
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        let body = r#"{"device_id":"virt-usb-01","protocol":"SCSI","opcode":42}"#;
        let inspect_req = format!(
            "POST /api/v1/inspect HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let inspect_resp = send_http(addr, &inspect_req).await;
        assert!(inspect_resp.starts_with("HTTP/1.1 200 OK"));
        assert!(inspect_resp.contains("\"allowed\":false"));
        assert!(inspect_resp.contains("BLOCK_WRITE"));

        // Verify SSE received the COMMAND_REFUSED event
        let mut sse_buf = vec![0u8; 4096];
        let n = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            sse_stream.read(&mut sse_buf),
        )
        .await
        .expect("SSE timeout")
        .unwrap();
        let mut sse_text = String::from_utf8_lossy(&sse_buf[..n]).to_string();
        if !sse_text.contains("COMMAND_REFUSED") {
            let n2 = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                sse_stream.read(&mut sse_buf),
            )
            .await
            .expect("SSE second read timeout")
            .unwrap();
            sse_text.push_str(&String::from_utf8_lossy(&sse_buf[..n2]));
        }
        assert!(
            sse_text.contains("COMMAND_REFUSED"),
            "Expected COMMAND_REFUSED in SSE output, got: {sse_text}"
        );

        // 4. POST /api/v1/validate/daubert
        let daubert_resp = send_http(
            addr,
            "POST /api/v1/validate/daubert HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(daubert_resp.starts_with("HTTP/1.1 200 OK"));
        assert!(daubert_resp.contains("\"overall_passed\":true"));

        // 5. GET /api/v1/audit confirms intact hash chain
        let audit_resp = send_http(
            addr,
            "GET /api/v1/audit HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(audit_resp.starts_with("HTTP/1.1 200 OK"));
        assert!(audit_resp.contains("\"chain_valid\":true"));

        server_handle.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
