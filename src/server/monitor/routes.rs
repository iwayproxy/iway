use std::convert::Infallible;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{StatusCode, Uri, header};
use axum::middleware;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Json, Response};
use axum::routing::{get, post};
use serde::{Deserialize, Serialize};
use tokio::sync::OwnedSemaphorePermit;
use tokio_stream::StreamExt as _;
use tokio_stream::wrappers::BroadcastStream;
use tracing::info;

use crate::metrics::HistoryRange;

use super::MonitorState;
use super::auth::auth_and_headers;
use super::dashboard::render_dashboard_html;
use super::prometheus::render_prometheus_metrics;

pub(super) fn build_router(state: MonitorState) -> Router {
    Router::new()
        .route("/", get(dashboard_page))
        .route("/api/status", get(api_status))
        .route("/api/history", get(api_history))
        .route("/api/events", get(api_events))
        .route("/api/security/ban", post(api_security_ban))
        .route("/api/security/unban", post(api_security_unban))
        .route("/api/update/status", get(api_update_status))
        .route("/api/update/check", post(api_update_check))
        .route("/api/update/apply", post(api_update_apply))
        .route("/metrics", get(prometheus_metrics))
        .route("/healthz", get(healthz))
        .layer(DefaultBodyLimit::max(8 * 1024))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth_and_headers,
        ))
        .with_state(state)
}

async fn prometheus_metrics(State(state): State<MonitorState>) -> impl IntoResponse {
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        render_prometheus_metrics(&state.app),
    )
}

#[derive(Serialize)]
struct HealthPayload {
    status: &'static str,
    version: &'static str,
    git_commit: &'static str,
    uptime_secs: u64,
}

async fn healthz(State(state): State<MonitorState>) -> impl IntoResponse {
    let healthy = state.app.metrics().all_servers_running();
    let code = if healthy {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (
        code,
        Json(HealthPayload {
            status: if healthy { "ok" } else { "degraded" },
            version: crate::VERSION,
            git_commit: crate::GIT_COMMIT,
            uptime_secs: state.app.metrics().uptime_secs(),
        }),
    )
}

async fn api_status(State(state): State<MonitorState>) -> impl IntoResponse {
    Json(state.app.status_payload())
}

async fn api_history(State(state): State<MonitorState>, uri: Uri) -> impl IntoResponse {
    let range_str = uri
        .query()
        .and_then(|q| q.split('&').find_map(|pair| pair.strip_prefix("range=")));
    let range = HistoryRange::parse(range_str);
    Json(state.app.metrics().history_payload(range))
}

#[derive(Deserialize)]
struct BanRequest {
    ip: String,
    duration_secs: Option<u64>,
    reason: Option<String>,
}

#[derive(Deserialize)]
struct UnbanRequest {
    ip: String,
}

#[derive(Serialize)]
struct SecurityActionResponse {
    ok: bool,
    message: String,
}

impl SecurityActionResponse {
    fn reply(status: StatusCode, ok: bool, message: impl Into<String>) -> (StatusCode, Json<Self>) {
        (
            status,
            Json(Self {
                ok,
                message: message.into(),
            }),
        )
    }

    fn ok(message: impl Into<String>) -> (StatusCode, Json<Self>) {
        Self::reply(StatusCode::OK, true, message)
    }

    fn bad_request(message: impl Into<String>) -> (StatusCode, Json<Self>) {
        Self::reply(StatusCode::BAD_REQUEST, false, message)
    }
}

fn parse_canonical_ip(raw: &str) -> Option<IpAddr> {
    raw.trim()
        .parse::<IpAddr>()
        .ok()
        .map(|ip| ip.to_canonical())
}

async fn api_security_ban(
    State(state): State<MonitorState>,
    Json(payload): Json<BanRequest>,
) -> impl IntoResponse {
    let Some(ip) = parse_canonical_ip(&payload.ip) else {
        return SecurityActionResponse::bad_request("Invalid IP address");
    };
    let duration = payload.duration_secs.unwrap_or(900).clamp(60, 86_400 * 7);
    let reason = payload
        .reason
        .filter(|r| !r.trim().is_empty())
        .unwrap_or_else(|| "Manual ban from Monitor".to_string());
    state.app.ban_ip(ip, duration, reason, false);
    info!("[Monitor] Manually banned IP {} for {}s", ip, duration);
    SecurityActionResponse::ok(format!("Banned {ip} for {duration}s"))
}

async fn api_security_unban(
    State(state): State<MonitorState>,
    Json(payload): Json<UnbanRequest>,
) -> impl IntoResponse {
    let Some(ip) = parse_canonical_ip(&payload.ip) else {
        return SecurityActionResponse::bad_request("Invalid IP address");
    };
    let removed = state.app.unban_ip(ip);
    if removed {
        info!("[Monitor] Manually unbanned IP {}", ip);
    }
    let msg = if removed {
        format!("Unbanned {ip}")
    } else {
        format!("{ip} was not banned")
    };
    SecurityActionResponse::ok(msg)
}

#[derive(Serialize)]
struct UpdateActionResponse {
    ok: bool,
    message: String,
    status: crate::updater::UpdateStatusSnapshot,
}

async fn api_update_status(State(state): State<MonitorState>) -> impl IntoResponse {
    Json(state.updater.status_snapshot())
}

async fn api_update_check(State(state): State<MonitorState>) -> impl IntoResponse {
    match state.updater.check_latest().await {
        Ok(status) => (
            StatusCode::OK,
            Json(UpdateActionResponse {
                ok: true,
                message: status.message.clone(),
                status,
            }),
        ),
        Err(err) => {
            let status = state.updater.status_snapshot();
            let code = if err.to_string().contains("already in progress") {
                StatusCode::CONFLICT
            } else {
                StatusCode::BAD_GATEWAY
            };
            (
                code,
                Json(UpdateActionResponse {
                    ok: false,
                    message: format!("{err:#}"),
                    status,
                }),
            )
        }
    }
}

async fn api_update_apply(State(state): State<MonitorState>) -> impl IntoResponse {
    match state.updater.start_apply().await {
        Ok(status) => {
            info!("[Monitor] Self-update triggered from dashboard");
            (
                StatusCode::ACCEPTED,
                Json(UpdateActionResponse {
                    ok: true,
                    message: status.message.clone(),
                    status,
                }),
            )
        }
        Err(err) => {
            let status = state.updater.status_snapshot();
            let msg = format!("{err:#}");
            let code = if msg.contains("already in progress") {
                StatusCode::CONFLICT
            } else {
                StatusCode::BAD_REQUEST
            };
            (
                code,
                Json(UpdateActionResponse {
                    ok: false,
                    message: msg,
                    status,
                }),
            )
        }
    }
}

struct CancelOnToken<S> {
    inner: S,
    cancelled: std::pin::Pin<Box<tokio_util::sync::WaitForCancellationFutureOwned>>,
}

impl<S: tokio_stream::Stream + Unpin> tokio_stream::Stream for CancelOnToken<S> {
    type Item = S::Item;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        if self.cancelled.as_mut().poll(cx).is_ready() {
            return std::task::Poll::Ready(None);
        }
        std::pin::Pin::new(&mut self.inner).poll_next(cx)
    }
}

async fn api_events(State(state): State<MonitorState>) -> Response {
    let Ok(permit) = Arc::clone(&state.sse_slots).try_acquire_owned() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "Too many active monitor clients",
        )
            .into_response();
    };

    let cancel_token = state.sse_revocation.load_full().as_ref().clone();
    let initial_payload =
        serde_json::to_string(&state.app.status_payload()).unwrap_or_else(|_| "{}".to_string());
    let rx = state.tx.subscribe();

    let initial_stream = tokio_stream::once(Ok::<Event, Infallible>(
        Event::default().event("init").data(initial_payload),
    ));

    let live_stream = BroadcastStream::new(rx).filter_map(move |item| {
        let _keep_permit: &OwnedSemaphorePermit = &permit;
        match item {
            Ok(data) => Some(Ok::<Event, Infallible>(
                Event::default().event("tick").data(data.as_ref()),
            )),
            Err(_) => None,
        }
    });

    let stream = CancelOnToken {
        inner: initial_stream.chain(live_stream),
        cancelled: Box::pin(cancel_token.cancelled_owned()),
    };
    Sse::new(stream)
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
        .into_response()
}

async fn dashboard_page(State(state): State<MonitorState>) -> Html<String> {
    let snapshot = state.app.snapshot();
    let theme = state.default_theme.load();
    Html(render_dashboard_html(&snapshot, theme.as_str()))
}
