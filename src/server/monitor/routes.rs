use std::convert::Infallible;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{HeaderValue, Method, StatusCode, Uri, header};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Json, Response};
use axum::routing::{get, post};
use serde::Serialize;
use tokio::sync::OwnedSemaphorePermit;
use tokio_stream::StreamExt as _;
use tokio_stream::wrappers::BroadcastStream;
use tracing::info;

use crate::metrics::HistoryRange;

use super::MonitorState;
use super::dashboard::render_dashboard_html;
use super::prometheus::render_prometheus_metrics;

pub(super) fn build_router(state: MonitorState) -> Router {
    Router::new()
        .route("/", get(dashboard_page))
        .route("/api/status", get(api_status))
        .route("/api/history", get(api_history))
        .route("/api/events", get(api_events))
        .route("/api/update/status", get(api_update_status))
        .route("/api/update/check", post(api_update_check))
        .route("/api/update/apply", post(api_update_apply))
        .route("/metrics", get(prometheus_metrics))
        .route("/healthz", get(healthz))
        .layer(DefaultBodyLimit::max(8 * 1024))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security_headers_and_csrf,
        ))
        .with_state(state)
}

/// Splits an HTTP `Host` / authority header into `(lowercase_hostname, optional_port)`.
fn split_authority(raw: &str) -> Option<(String, Option<u16>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('/') || trimmed.contains(char::is_whitespace) {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (addr, tail) = rest.split_once(']')?;
        let port = if tail.is_empty() {
            None
        } else {
            let p = tail.strip_prefix(':')?.parse::<u16>().ok()?;
            Some(p)
        };
        return Some((addr.to_ascii_lowercase(), port));
    }
    if let Some((host, port_str)) = trimmed.rsplit_once(':')
        && !host.contains(':')
    {
        let port = port_str.parse::<u16>().ok()?;
        return Some((host.to_ascii_lowercase(), Some(port)));
    }
    Some((trimmed.to_ascii_lowercase(), None))
}

fn origin_authority(raw: &str) -> Option<String> {
    let rest = raw
        .trim()
        .strip_prefix("http://")
        .or_else(|| raw.trim().strip_prefix("https://"))?;
    let authority = rest.split('/').next()?;
    let (host, port) = split_authority(authority)?;
    let default_port = if raw.trim().starts_with("https://") {
        443
    } else {
        80
    };
    let effective_port = port.unwrap_or(default_port);
    Some(format!("{host}:{effective_port}"))
}

fn host_matches_origin_or_referer(host_raw: &str, url_raw: &str) -> bool {
    let Some(origin_auth) = origin_authority(url_raw) else {
        return false;
    };
    let Some((h_host, h_port)) = split_authority(host_raw) else {
        return false;
    };
    let default_port = if url_raw.trim().starts_with("https://") {
        443
    } else {
        80
    };
    let host_auth = format!("{h_host}:{}", h_port.unwrap_or(default_port));
    host_auth == origin_auth
}

/// Detects direct DNS-rebinding `Host` headers targeting Monitor's non-standard listen port
/// (e.g. `Host: evil.example:9090`), while permitting:
/// - `localhost` / `*.localhost` and any IPv4/IPv6 literal (`127.0.0.1:9090`, `<server-ip>:9090`),
/// - reverse proxies forwarding a custom domain without Monitor's raw listen port (`monitor.example.com`).
fn is_direct_dns_rebind_host(host_raw: &str, local_port: u16) -> bool {
    let Some((host, port)) = split_authority(host_raw) else {
        return true;
    };
    if local_port == 80 || local_port == 443 || port != Some(local_port) {
        return false;
    }
    let is_local_name = host == "localhost" || host.ends_with(".localhost");
    let is_ip = host.parse::<IpAddr>().is_ok();
    !(is_local_name || is_ip)
}

fn forbidden_close(msg: &'static str) -> Response {
    let mut res = (StatusCode::FORBIDDEN, msg).into_response();
    res.headers_mut()
        .insert(header::CONNECTION, HeaderValue::from_static("close"));
    res
}

async fn security_headers_and_csrf(
    State(state): State<MonitorState>,
    req: Request,
    next: Next,
) -> Response {
    let host_header = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok());
    if let Some(host) = host_header
        && is_direct_dns_rebind_host(host, state.local_port)
    {
        return forbidden_close("Host header rejected (DNS rebinding protection)");
    }

    if !matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS) {
        if let Some(sfs) = req
            .headers()
            .get("sec-fetch-site")
            .and_then(|v| v.to_str().ok())
        {
            let sfs_low = sfs.trim().to_ascii_lowercase();
            if sfs_low != "same-origin" && sfs_low != "none" {
                return forbidden_close("Cross-site request blocked");
            }
        }
        if let Some(origin) = req
            .headers()
            .get(header::ORIGIN)
            .and_then(|v| v.to_str().ok())
        {
            let Some(host) = host_header else {
                return forbidden_close("Missing Host header");
            };
            if !host_matches_origin_or_referer(host, origin) {
                return forbidden_close("Cross-origin request blocked");
            }
        } else if let Some(referer) = req
            .headers()
            .get(header::REFERER)
            .and_then(|v| v.to_str().ok())
        {
            let Some(host) = host_header else {
                return forbidden_close("Missing Host header");
            };
            if !host_matches_origin_or_referer(host, referer) {
                return forbidden_close("Cross-origin referer blocked");
            }
        }
        // Require a non-simple header (`X-Iway-Monitor: 1` or `Content-Type: application/json`)
        // so browser `<form>` / `sendBeacon` / `no-cors` simple POSTs cannot trigger mutations
        // even without `Sec-Fetch-Site`.
        let has_monitor_hdr = req
            .headers()
            .get("x-iway-monitor")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.trim() == "1");
        let is_json = req
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| {
                v.split(';')
                    .next()
                    .is_some_and(|ct| ct.trim().eq_ignore_ascii_case("application/json"))
            });
        if !has_monitor_hdr && !is_json {
            return forbidden_close(
                "Missing required X-Iway-Monitor or application/json header on POST",
            );
        }
    }

    let mut res = next.run(req).await;
    let headers = res.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'",
        ),
    );
    res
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

    let cancel_token = state.shutdown.clone();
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
