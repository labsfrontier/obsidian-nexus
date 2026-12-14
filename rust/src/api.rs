//! Async Axum 0.8 HTTP + Server-Sent Events (SSE) IPC server for `obsidian-core`.

use std::convert::Infallible;
use std::io::Write;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures::stream::{self, Stream, StreamExt};
use serde::de::DeserializeOwned;
use serde::Serialize;
use tokio::net::TcpListener;
use tokio::sync::broadcast;
use tokio_stream::wrappers::BroadcastStream;

use crate::error::NexusError;
use crate::model::{
    now_ms, CampaignListResponse, CampaignRunReport, DetectionRule, EmulateRequest, HardenRequest,
    HardeningReport, HealthResponse, IngestRequest, IngestResponse, ResetResponse, RuleListResponse,
    StreamEnvelope, ToggleRuleRequest, TopologySnapshot, VaultVerifyReport, WargameReport,
    WargameRequest,
};
use crate::purple::ObsidianEngine;
use crate::red_sim::list_campaigns;

/// Broadcast channel capacity for live War-Room SSE subscribers.
const STREAM_CHANNEL_CAPACITY: usize = 512;

/// Maximum telemetry events emitted individually to SSE per `/blue/ingest` batch.
const MAX_SSE_TELEMETRY_PER_BATCH: usize = 16;

/// Shared state mounted into the Axum router.
#[derive(Clone)]
pub struct AppState {
    pub engine: Arc<Mutex<ObsidianEngine>>,
    pub tx: broadcast::Sender<StreamEnvelope>,
}

impl AppState {
    /// Creates a new `AppState` wrapping `engine`.
    pub fn new(engine: ObsidianEngine) -> Self {
        let (tx, _rx) = broadcast::channel(STREAM_CHANNEL_CAPACITY);
        Self {
            engine: Arc::new(Mutex::new(engine)),
            tx,
        }
    }

    fn publish<T: Serialize>(&self, event_type: &str, payload: &T) {
        if let Ok(value) = serde_json::to_value(payload) {
            let envelope = StreamEnvelope {
                event_type: event_type.to_string(),
                timestamp_ms: now_ms(),
                payload: value,
            };
            let _ = self.tx.send(envelope);
        }
    }
}

#[derive(Debug, Serialize)]
struct ApiErrorBody {
    error: String,
}

struct ApiError(NexusError);

impl From<NexusError> for ApiError {
    fn from(err: NexusError) -> Self {
        Self(err)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = match &self.0 {
            NexusError::NotFound(_) => StatusCode::NOT_FOUND,
            NexusError::InvalidInput(_)
            | NexusError::InvalidRegex(_)
            | NexusError::Serialization(_)
            | NexusError::HexDecode(_) => StatusCode::BAD_REQUEST,
            NexusError::VaultIntegrity(_) | NexusError::Io(_) | NexusError::Internal(_) => {
                StatusCode::INTERNAL_SERVER_ERROR
            }
        };
        (
            status,
            Json(ApiErrorBody {
                error: self.0.to_string(),
            }),
        )
            .into_response()
    }
}

/// Builds the complete Axum 0.8 router exposing all `/api/v1/*` endpoints.
pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/api/v1/health", get(handle_health))
        .route("/api/v1/topology", get(handle_topology))
        .route("/api/v1/campaigns", get(handle_campaigns))
        .route("/api/v1/rules", get(handle_rules))
        .route("/api/v1/rules/{id}/toggle", post(handle_toggle_rule))
        .route("/api/v1/red/emulate", post(handle_red_emulate))
        .route("/api/v1/blue/ingest", post(handle_blue_ingest))
        .route("/api/v1/graph/harden", post(handle_graph_harden))
        .route("/api/v1/purple/wargame", post(handle_purple_wargame))
        .route("/api/v1/reset", post(handle_reset))
        .route("/api/v1/vault/verify", get(handle_vault_verify))
        .route("/api/v1/stream", get(handle_stream))
        .with_state(state)
}

/// Binds `bind_addr`, prints `OBSIDIAN_CORE_LISTEN=<addr>` to stderr, and serves HTTP/SSE.
pub async fn serve(bind_addr: &str, engine: ObsidianEngine) -> crate::error::Result<()> {
    let listener = TcpListener::bind(bind_addr).await?;
    let actual_addr = listener.local_addr()?;
    announce_listen_addr(actual_addr);

    let router = build_router(AppState::new(engine));
    axum::serve(listener, router)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

/// Prints the exact machine-readable startup handshake line consumed by `obsidian-ctl`.
pub fn announce_listen_addr(addr: SocketAddr) {
    let mut stderr = std::io::stderr();
    let _ = writeln!(stderr, "OBSIDIAN_CORE_LISTEN={addr}");
    let _ = stderr.flush();
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            let _ = sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
}

fn lock_engine(
    state: &AppState,
) -> std::result::Result<std::sync::MutexGuard<'_, ObsidianEngine>, ApiError> {
    state
        .engine
        .lock()
        .map_err(|_| ApiError(NexusError::Internal("engine mutex poisoned".into())))
}

fn parse_optional_json<T: DeserializeOwned + Default>(
    bytes: &Bytes,
) -> std::result::Result<T, ApiError> {
    if bytes.is_empty() || bytes.iter().all(u8::is_ascii_whitespace) {
        return Ok(T::default());
    }
    serde_json::from_slice(bytes).map_err(|err| ApiError(NexusError::Serialization(err)))
}

async fn handle_health(
    State(state): State<AppState>,
) -> std::result::Result<Json<HealthResponse>, ApiError> {
    let guard = lock_engine(&state)?;
    Ok(Json(guard.health()))
}

async fn handle_topology(
    State(state): State<AppState>,
) -> std::result::Result<Json<TopologySnapshot>, ApiError> {
    let guard = lock_engine(&state)?;
    Ok(Json(guard.topology_snapshot()))
}

async fn handle_campaigns() -> Json<CampaignListResponse> {
    Json(CampaignListResponse {
        campaigns: list_campaigns(),
    })
}

async fn handle_rules(
    State(state): State<AppState>,
) -> std::result::Result<Json<RuleListResponse>, ApiError> {
    let guard = lock_engine(&state)?;
    let rules = guard.detector.rules().to_vec();
    let active_count = guard.detector.active_rule_count();
    let total_count = rules.len();
    Ok(Json(RuleListResponse {
        rules,
        active_count,
        total_count,
    }))
}

async fn handle_toggle_rule(
    State(state): State<AppState>,
    Path(rule_id): Path<String>,
    body: Bytes,
) -> std::result::Result<Json<DetectionRule>, ApiError> {
    let req: ToggleRuleRequest = parse_optional_json(&body)?;
    let mut guard = lock_engine(&state)?;
    let updated = guard.detector.toggle_rule(&rule_id, req.enabled)?;
    Ok(Json(updated))
}

async fn handle_red_emulate(
    State(state): State<AppState>,
    Json(req): Json<EmulateRequest>,
) -> std::result::Result<Json<CampaignRunReport>, ApiError> {
    let report = {
        let mut guard = lock_engine(&state)?;
        guard.run_campaign(&req.campaign_id, req.seed, req.autonomous_soar)?
    };
    for event in &report.events {
        state.publish("telemetry", event);
    }
    for alert in &report.alerts {
        state.publish("alert", alert);
    }
    for action in &report.soar_actions {
        state.publish("soar", action);
    }
    Ok(Json(report))
}

async fn handle_blue_ingest(
    State(state): State<AppState>,
    Json(req): Json<IngestRequest>,
) -> std::result::Result<Json<IngestResponse>, ApiError> {
    let response = {
        let mut guard = lock_engine(&state)?;
        guard.ingest_telemetry(&req.events, req.autonomous_soar)?
    };
    for event in req.events.iter().take(MAX_SSE_TELEMETRY_PER_BATCH) {
        state.publish("telemetry", event);
    }
    for alert in &response.alerts {
        state.publish("alert", alert);
    }
    for action in &response.soar_actions {
        state.publish("soar", action);
    }
    Ok(Json(response))
}

async fn handle_graph_harden(
    State(state): State<AppState>,
    body: Bytes,
) -> std::result::Result<Json<HardeningReport>, ApiError> {
    let req = if body.is_empty() || body.iter().all(u8::is_ascii_whitespace) {
        HardenRequest {
            max_cuts: 4,
            apply: true,
        }
    } else {
        serde_json::from_slice(&body).map_err(|err| ApiError(NexusError::Serialization(err)))?
    };
    let report = {
        let mut guard = lock_engine(&state)?;
        guard.harden_graph(req.max_cuts, req.apply)?
    };
    state.publish("hardening", &report);
    Ok(Json(report))
}

async fn handle_purple_wargame(
    State(state): State<AppState>,
    body: Bytes,
) -> std::result::Result<Json<WargameReport>, ApiError> {
    let req: WargameRequest = parse_optional_json(&body)?;
    let report = {
        let mut guard = lock_engine(&state)?;
        guard.run_wargame(&req)?
    };
    for camp in &report.post_hardening.campaigns {
        for alert in &camp.alerts {
            state.publish("alert", alert);
        }
        for action in &camp.soar_actions {
            state.publish("soar", action);
        }
    }
    state.publish(
        "wargame",
        &serde_json::json!({
            "seed": report.seed,
            "baseline_score": report.baseline.defense_score,
            "post_score": report.post_hardening.defense_score,
            "score_delta": report.score_delta,
            "crown_jewels_compromised": report.post_hardening.crown_jewels_compromised,
            "vault_root_hex": report.vault_root_hex,
        }),
    );
    Ok(Json(report))
}

async fn handle_reset(
    State(state): State<AppState>,
) -> std::result::Result<Json<ResetResponse>, ApiError> {
    let response = {
        let mut guard = lock_engine(&state)?;
        guard.reset_twin()?
    };
    state.publish("reset", &response);
    Ok(Json(response))
}

async fn handle_vault_verify(
    State(state): State<AppState>,
) -> std::result::Result<Json<VaultVerifyReport>, ApiError> {
    let mut guard = lock_engine(&state)?;
    Ok(Json(guard.verify_vault()))
}

async fn handle_stream(
    State(state): State<AppState>,
) -> Sse<impl Stream<Item = std::result::Result<Event, Infallible>>> {
    let rx = state.tx.subscribe();
    let initial_payload = state
        .engine
        .lock()
        .ok()
        .and_then(|guard| serde_json::to_string(&guard.health()).ok())
        .unwrap_or_else(|| "{\"status\":\"ok\"}".to_string());

    let initial = stream::once(async move {
        Ok::<Event, Infallible>(Event::default().event("telemetry").data(initial_payload))
    });

    let live = BroadcastStream::new(rx).filter_map(|item| async move {
        match item {
            Ok(envelope) => {
                let data = serde_json::to_string(&envelope.payload).ok()?;
                Some(Ok::<Event, Infallible>(
                    Event::default().event(envelope.event_type).data(data),
                ))
            }
            Err(_) => None,
        }
    });

    Sse::new(initial.chain(live)).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(10))
            .text("keep-alive"),
    )
}
