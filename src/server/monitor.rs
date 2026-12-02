use std::collections::VecDeque;
use std::convert::Infallible;
use std::fmt::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Error, Result, bail};
use async_trait::async_trait;
use axum::Router;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderValue, StatusCode, Uri, header};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Json, Response};
use axum::routing::{get, post};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, broadcast, watch::Receiver};
use tokio::task::JoinHandle;
use tokio_stream::StreamExt as _;
use tokio_stream::wrappers::BroadcastStream;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::authenticate::tuic::SecretBytes;
use crate::metrics::{HistoryRange, MetricsSnapshot, ServerMetrics};

use super::{Server, ServerStatus};

const MONITOR_AUTH_MAX_FAILURES: usize = 10;
const MONITOR_AUTH_WINDOW: Duration = Duration::from_secs(300);
const MONITOR_AUTH_LOCKOUT: Duration = Duration::from_secs(300);

struct AuthRateState {
    failures: VecDeque<Instant>,
    locked_until: Option<Instant>,
}

#[derive(Clone)]
struct MonitorState {
    metrics: Arc<ServerMetrics>,
    tx: broadcast::Sender<String>,
    auth_token: Option<Arc<SecretBytes>>,
    auth_rate: Arc<DashMap<IpAddr, AuthRateState>>,
    sse_slots: Arc<Semaphore>,
    default_theme: Arc<str>,
}

pub struct MonitorServer {
    name: &'static str,
    listen_addr: SocketAddr,
    auth_token: Option<Arc<SecretBytes>>,
    default_theme: Arc<str>,
    refresh_interval: Duration,
    max_clients: usize,
    shutdown_grace_period: Duration,
    listener: Option<TcpListener>,
    status: ServerStatus,
    metrics: Arc<ServerMetrics>,
    shutdown_rx: Option<Receiver<()>>,
    shutdown: CancellationToken,
    sampler_task: Option<JoinHandle<()>>,
    server_task: Option<JoinHandle<Result<(), Error>>>,
}

impl MonitorServer {
    pub fn new_with_config(
        config: Arc<crate::config::Config>,
        shutdown_rx: Option<Receiver<()>>,
        metrics: Arc<ServerMetrics>,
    ) -> Result<Self, Error> {
        let monitor = config.monitor();
        let listen_addr: SocketAddr = monitor
            .listen_addr()
            .parse()
            .with_context(|| "Failed to parse [monitor].listen_addr")?;

        let auth_token = monitor
            .auth_token()
            .map(|token| Arc::new(SecretBytes::from_slice(token.as_bytes())));

        metrics.register_server("Monitor", &listen_addr.to_string(), "Initializing");

        Ok(Self {
            name: "Monitor",
            listen_addr,
            auth_token,
            default_theme: Arc::from(monitor.theme()),
            refresh_interval: monitor.refresh_interval(),
            max_clients: monitor.max_clients(),
            shutdown_grace_period: config.runtime().shutdown_grace_period(),
            listener: None,
            status: ServerStatus::Initializing(Instant::now()),
            metrics,
            shutdown_rx,
            shutdown: CancellationToken::new(),
            sampler_task: None,
            server_task: None,
        })
    }
}

#[async_trait]
impl Server for MonitorServer {
    fn name(&self) -> &'static str {
        self.name
    }

    async fn init(&mut self) -> Result<Instant, Error> {
        let instant = Instant::now();

        if !self.listen_addr.ip().is_loopback() && self.auth_token.is_none() {
            warn!(
                "[Monitor] Binding to non-loopback address {} without auth_token; consider setting [monitor].auth_token",
                self.listen_addr
            );
        }

        let listener = TcpListener::bind(self.listen_addr)
            .await
            .with_context(|| format!("Failed to bind monitor server to {}", self.listen_addr))?;

        let local_addr = listener.local_addr().unwrap_or(self.listen_addr);
        self.metrics
            .register_server(self.name, &local_addr.to_string(), "Initialized");
        info!("[Monitor] Bound HTTP monitor on http://{}", local_addr);

        self.listener = Some(listener);
        self.status = ServerStatus::Initialized(instant);
        Ok(instant)
    }

    async fn start(&mut self) -> Result<Instant, Error> {
        let instant = Instant::now();

        match self.status() {
            ServerStatus::Initialized(_) => {}
            ServerStatus::Initializing(_) => bail!("Server is still initializing"),
            ServerStatus::Running(_) => bail!("Server is already running"),
            ServerStatus::Stopped(stopped_at) => {
                bail!("Cannot start: server was stopped at {stopped_at:?}")
            }
        }

        let listener = self
            .listener
            .take()
            .context("Monitor listener not initialized; call init() first")?;

        let (tx, _rx) = broadcast::channel::<String>(32);
        let state = MonitorState {
            metrics: Arc::clone(&self.metrics),
            tx: tx.clone(),
            auth_token: self.auth_token.clone(),
            auth_rate: Arc::new(DashMap::new()),
            sse_slots: Arc::new(Semaphore::new(self.max_clients.max(1))),
            default_theme: Arc::clone(&self.default_theme),
        };

        // Prime the history buffer with an initial sample so the page renders populated immediately.
        self.metrics.record_history_sample();

        let sampler_metrics = Arc::clone(&self.metrics);
        let sampler_shutdown = self.shutdown.clone();
        let refresh_interval = self.refresh_interval;
        self.sampler_task = Some(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(refresh_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            ticker.tick().await;

            loop {
                tokio::select! {
                    biased;
                    _ = sampler_shutdown.cancelled() => break,
                    _ = ticker.tick() => {
                        if tx.receiver_count() > 0 {
                            let snapshot = sampler_metrics.sample();
                            if let Ok(json) = serde_json::to_string(&snapshot) {
                                let _ = tx.send(json);
                            }
                        } else {
                            // Zero-allocation atomic-only history update while no browser is connected.
                            sampler_metrics.record_history_sample();
                        }
                    }
                }
            }
        }));

        let app = build_router(state);
        let shutdown = self.shutdown.clone();
        let mut shutdown_rx = self.shutdown_rx.take();

        self.server_task = Some(tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async move {
                tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => {}
                    _ = wait_for_shutdown(&mut shutdown_rx) => {
                        shutdown.cancel();
                    }
                }
            })
            .await
            .context("Monitor HTTP server error")
        }));

        self.status = ServerStatus::Running(instant);
        self.metrics.set_server_status(self.name, "Running");
        info!("[Monitor] Monitor dashboard started");
        Ok(instant)
    }

    async fn stop(&mut self) -> Result<Instant, Error> {
        let instant = Instant::now();

        info!("[Monitor] Stopping monitor server");
        self.shutdown.cancel();
        self.listener = None;
        self.status = ServerStatus::Stopped(instant);
        self.metrics.set_server_status(self.name, "Stopped");

        if let Some(sampler_task) = self.sampler_task.take() {
            let _ = sampler_task.await;
        }

        if let Some(server_task) = self.server_task.take() {
            match tokio::time::timeout(self.shutdown_grace_period, server_task).await {
                Ok(join_res) => join_res.context("Monitor server task failed")??,
                Err(_) => {
                    debug!("[Monitor] Monitor server shutdown exceeded grace period");
                }
            }
        }

        info!("[Monitor] Monitor server stopped");
        Ok(instant)
    }

    fn status(&self) -> &ServerStatus {
        &self.status
    }
}

async fn wait_for_shutdown(shutdown_rx: &mut Option<Receiver<()>>) {
    if let Some(rx) = shutdown_rx {
        let _ = rx.changed().await;
    } else {
        std::future::pending::<()>().await;
    }
}

fn build_router(state: MonitorState) -> Router {
    Router::new()
        .route("/", get(dashboard_page))
        .route("/api/status", get(api_status))
        .route("/api/history", get(api_history))
        .route("/api/events", get(api_events))
        .route("/api/security/ban", post(api_security_ban))
        .route("/api/security/unban", post(api_security_unban))
        .route("/healthz", get(healthz))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth_and_headers,
        ))
        .with_state(state)
}

async fn auth_and_headers(
    State(state): State<MonitorState>,
    request: Request,
    next: Next,
) -> Response {
    if let Some(expected) = state.auth_token.as_ref() {
        let client_ip = request
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ci| ci.0.ip());
        let now = Instant::now();

        if let Some(ip) = client_ip
            && let Some(entry) = state.auth_rate.get(&ip)
            && let Some(until) = entry.locked_until
            && until > now
        {
            let retry_after = until.saturating_duration_since(now).as_secs().max(1);
            let mut resp = (
                StatusCode::TOO_MANY_REQUESTS,
                "Too many failed authentication attempts",
            )
                .into_response();
            if let Ok(val) = HeaderValue::from_str(&retry_after.to_string()) {
                resp.headers_mut().insert(header::RETRY_AFTER, val);
            }
            apply_security_headers(resp.headers_mut());
            return resp;
        }

        let authorized = request
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|header_val| verify_authorization_header(header_val, expected));

        if !authorized {
            if let Some(ip) = client_ip {
                if state.auth_rate.len() >= 1024 && !state.auth_rate.contains_key(&ip) {
                    state.auth_rate.retain(|_, st| {
                        st.locked_until.is_some_and(|u| u > now)
                            || st.failures.back().is_some_and(|t| {
                                now.saturating_duration_since(*t) < MONITOR_AUTH_WINDOW
                            })
                    });
                }
                let mut entry = state.auth_rate.entry(ip).or_insert_with(|| AuthRateState {
                    failures: VecDeque::new(),
                    locked_until: None,
                });
                while entry
                    .failures
                    .front()
                    .is_some_and(|t| now.saturating_duration_since(*t) >= MONITOR_AUTH_WINDOW)
                {
                    entry.failures.pop_front();
                }
                entry.failures.push_back(now);
                if entry.failures.len() >= MONITOR_AUTH_MAX_FAILURES {
                    entry.locked_until = Some(now + MONITOR_AUTH_LOCKOUT);
                    warn!(
                        "[Monitor] Rate-limiting monitor auth from {} after {} failed attempts",
                        ip,
                        entry.failures.len()
                    );
                }
            }
            let mut resp = (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
            resp.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Basic realm=\"iWay Monitor\""),
            );
            apply_security_headers(resp.headers_mut());
            return resp;
        }

        if let Some(ip) = client_ip {
            state.auth_rate.remove(&ip);
        }
    }

    let mut response = next.run(request).await;
    apply_security_headers(response.headers_mut());
    response
}

fn apply_security_headers(headers: &mut axum::http::HeaderMap) {
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self' data:",
        ),
    );
}

fn verify_authorization_header(header_value: &str, expected: &[u8]) -> bool {
    if let Some(token) = header_value.strip_prefix("Bearer ") {
        return ct_eq_bytes(token.trim().as_bytes(), expected);
    }

    if let Some(encoded) = header_value.strip_prefix("Basic ")
        && let Some(decoded) = decode_base64(encoded.trim().as_bytes())
        && let Some(colon_pos) = decoded.iter().position(|&b| b == b':')
    {
        let password = &decoded[colon_pos + 1..];
        return ct_eq_bytes(password, expected);
    }

    false
}

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.ct_eq(b))
}

fn decode_base64(input: &[u8]) -> Option<Vec<u8>> {
    if input.is_empty() {
        return None;
    }

    let (chunks, remainder) = input.as_chunks::<4>();
    if !remainder.is_empty() {
        return None;
    }

    let mut out = Vec::with_capacity(chunks.len() * 3);
    for chunk in chunks {
        let mut vals = [0u8; 4];
        let mut pad = 0usize;
        for (i, &b) in chunk.iter().enumerate() {
            if b == b'=' {
                if i < 2 {
                    return None;
                }
                pad += 1;
                vals[i] = 0;
            } else {
                if pad > 0 {
                    return None;
                }
                vals[i] = match b {
                    b'A'..=b'Z' => b - b'A',
                    b'a'..=b'z' => b - b'a' + 26,
                    b'0'..=b'9' => b - b'0' + 52,
                    b'+' => 62,
                    b'/' => 63,
                    _ => return None,
                };
            }
        }

        out.push((vals[0] << 2) | (vals[1] >> 4));
        if pad < 2 {
            out.push((vals[1] << 4) | (vals[2] >> 2));
        }
        if pad < 1 {
            out.push((vals[2] << 6) | vals[3]);
        }
    }

    Some(out)
}

#[derive(Serialize)]
struct HealthPayload {
    status: &'static str,
    version: &'static str,
    git_commit: &'static str,
    uptime_secs: u64,
}

async fn healthz(State(state): State<MonitorState>) -> impl IntoResponse {
    let snapshot = state.metrics.snapshot();
    let healthy = state.metrics.all_servers_running();
    let code = if healthy {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (
        code,
        Json(HealthPayload {
            status: if healthy { "ok" } else { "degraded" },
            version: snapshot.version,
            git_commit: snapshot.git_commit,
            uptime_secs: snapshot.uptime_secs,
        }),
    )
}

async fn api_status(State(state): State<MonitorState>) -> impl IntoResponse {
    Json(state.metrics.status_payload())
}

async fn api_history(State(state): State<MonitorState>, uri: Uri) -> impl IntoResponse {
    let range_str = uri
        .query()
        .and_then(|q| q.split('&').find_map(|pair| pair.strip_prefix("range=")));
    let range = HistoryRange::parse(range_str);
    Json(state.metrics.history_payload(range))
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

async fn api_security_ban(
    State(state): State<MonitorState>,
    Json(payload): Json<BanRequest>,
) -> impl IntoResponse {
    let Ok(ip) = payload
        .ip
        .trim()
        .parse::<IpAddr>()
        .map(|ip| ip.to_canonical())
    else {
        return (
            StatusCode::BAD_REQUEST,
            Json(SecurityActionResponse {
                ok: false,
                message: "Invalid IP address".to_string(),
            }),
        );
    };
    let duration = payload.duration_secs.unwrap_or(900).clamp(60, 86_400 * 7);
    let reason = payload
        .reason
        .filter(|r| !r.trim().is_empty())
        .unwrap_or_else(|| "Manual ban from Monitor".to_string());
    state.metrics.ban_ip(ip, duration, reason, false);
    info!("[Monitor] Manually banned IP {} for {}s", ip, duration);
    (
        StatusCode::OK,
        Json(SecurityActionResponse {
            ok: true,
            message: format!("Banned {ip} for {duration}s"),
        }),
    )
}

async fn api_security_unban(
    State(state): State<MonitorState>,
    Json(payload): Json<UnbanRequest>,
) -> impl IntoResponse {
    let Ok(ip) = payload
        .ip
        .trim()
        .parse::<IpAddr>()
        .map(|ip| ip.to_canonical())
    else {
        return (
            StatusCode::BAD_REQUEST,
            Json(SecurityActionResponse {
                ok: false,
                message: "Invalid IP address".to_string(),
            }),
        );
    };
    let removed = state.metrics.unban_ip(ip);
    if removed {
        info!("[Monitor] Manually unbanned IP {}", ip);
    }
    (
        StatusCode::OK,
        Json(SecurityActionResponse {
            ok: true,
            message: if removed {
                format!("Unbanned {ip}")
            } else {
                format!("{ip} was not banned")
            },
        }),
    )
}

async fn api_events(State(state): State<MonitorState>) -> Response {
    let Ok(permit) = Arc::clone(&state.sse_slots).try_acquire_owned() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "Too many active monitor clients",
        )
            .into_response();
    };

    let initial_payload =
        serde_json::to_string(&state.metrics.status_payload()).unwrap_or_else(|_| "{}".to_string());
    let rx = state.tx.subscribe();

    let initial_stream = tokio_stream::once(Ok::<Event, Infallible>(
        Event::default().event("init").data(initial_payload),
    ));

    let live_stream = BroadcastStream::new(rx).filter_map(move |item| {
        let _keep_permit: &OwnedSemaphorePermit = &permit;
        match item {
            Ok(data) => Some(Ok::<Event, Infallible>(
                Event::default().event("tick").data(data),
            )),
            Err(_) => None,
        }
    });

    let stream = initial_stream.chain(live_stream);
    Sse::new(stream)
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
        .into_response()
}

async fn dashboard_page(State(state): State<MonitorState>) -> Html<String> {
    let snapshot = state.metrics.snapshot();
    Html(render_dashboard_html(&snapshot, &state.default_theme))
}

fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut val = bytes as f64;
    let mut idx = 0;
    while val >= 1024.0 && idx < UNITS.len() - 1 {
        val /= 1024.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{bytes} B")
    } else {
        format!("{val:.2} {}", UNITS[idx])
    }
}

fn format_uptime(secs: u64) -> String {
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3_600;
    let mins = (secs % 3_600) / 60;
    let rem = secs % 60;
    if days > 0 {
        format!("{days}d {hours:02}h {mins:02}m {rem:02}s")
    } else {
        format!("{hours:02}h {mins:02}m {rem:02}s")
    }
}

fn render_dashboard_html(s: &MetricsSnapshot, default_theme: &str) -> String {
    let mut server_badges = String::new();
    for srv in &s.servers {
        let dot_class = match srv.status.as_str() {
            "Running" => "dot-ok",
            "Stopped" => "dot-err",
            _ => "dot-warn",
        };
        let _ = write!(
            server_badges,
            "<div class=\"srv-pill\"><span class=\"dot {dot_class}\"></span><strong>{}</strong><span class=\"muted\">{}</span><span class=\"tag\">{}</span></div>",
            escape_html(&srv.name),
            escape_html(&srv.listen_addr),
            escape_html(&srv.status),
        );
    }

    let safe_theme = match default_theme {
        "midnight" | "obsidian" | "terminal" | "daylight" | "nord" => default_theme,
        _ => "midnight",
    };

    format!(
        r##"<!DOCTYPE html>
<html lang="en" data-theme="{default_theme}" data-density="comfortable">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>iWay Runtime Monitor</title>
<script>
(() => {{
  const validThemes = new Set(['midnight', 'obsidian', 'terminal', 'daylight', 'nord']);
  try {{
    const savedTheme = localStorage.getItem('iway-monitor-theme');
    if (savedTheme && validThemes.has(savedTheme)) {{
      document.documentElement.setAttribute('data-theme', savedTheme);
    }}
    const savedDensity = localStorage.getItem('iway-monitor-density');
    if (savedDensity === 'compact' || savedDensity === 'comfortable') {{
      document.documentElement.setAttribute('data-density', savedDensity);
    }}
  }} catch (_) {{}}
}})();
</script>
<style>
  :root, :root[data-theme="midnight"] {{
    --font-sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, ui-sans-serif, sans-serif;
    --font-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    --radius-card: 12px;
    --radius-ctrl: 8px;
    --bg: #0b1120;
    --panel: #111a2e;
    --surface: #0d1527;
    --surface-hover: #15213a;
    --ctrl-bg: #152038;
    --ctrl-active: #1d3054;
    --tag-bg: #17243f;
    --badge-bg: #192847;
    --border: #1f2d4d;
    --border-soft: #16223d;
    --shadow: none;
    --text: #e2e8f0;
    --muted: #8aa0c2;
    --cyan: #38bdf8;
    --green: #34d399;
    --amber: #fbbf24;
    --rose: #fb7185;
    --live-bg: #13262f;
    --live-warn-bg: #2f2413;
    --pill-ok-bg: #12332a;
    --pill-warn-bg: #332812;
    --pill-info-bg: #122b3d;
    --pill-err-bg: #381622;
    --chart-grid: #182542;
    --chart-tx: #38bdf8;
    --chart-rx: #34d399;
    --chart-relay: #fbbf24;
  }}

  :root[data-theme="obsidian"] {{
    --radius-card: 10px;
    --radius-ctrl: 7px;
    --bg: #09090b;
    --panel: #111114;
    --surface: #0c0c0f;
    --surface-hover: #18181c;
    --ctrl-bg: #18181b;
    --ctrl-active: #27272a;
    --tag-bg: #1c1c21;
    --badge-bg: #1f1f26;
    --border: #27272a;
    --border-soft: #1c1c20;
    --shadow: 0 1px 0 rgba(255,255,255,0.03) inset;
    --text: #fafafa;
    --muted: #a1a1aa;
    --cyan: #38bdf8;
    --green: #22c55e;
    --amber: #f59e0b;
    --rose: #f43f5e;
    --live-bg: #0f2417;
    --live-warn-bg: #291d0a;
    --pill-ok-bg: #0f291a;
    --pill-warn-bg: #2b1f0a;
    --pill-info-bg: #0f2233;
    --pill-err-bg: #2f1119;
    --chart-grid: #27272a;
    --chart-tx: #e4e4e7;
    --chart-rx: #22c55e;
    --chart-relay: #f59e0b;
  }}

  :root[data-theme="terminal"] {{
    --font-sans: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    --radius-card: 4px;
    --radius-ctrl: 3px;
    --bg: #050a07;
    --panel: #09130d;
    --surface: #060d09;
    --surface-hover: #0e1e14;
    --ctrl-bg: #0b1810;
    --ctrl-active: #142c1d;
    --tag-bg: #0e2015;
    --badge-bg: #0f2618;
    --border: #1a3a26;
    --border-soft: #12291b;
    --shadow: 0 0 0 1px rgba(34,197,94,0.06);
    --text: #d1fae5;
    --muted: #6ee7b7;
    --cyan: #22d3ee;
    --green: #22c55e;
    --amber: #f59e0b;
    --rose: #fb7185;
    --live-bg: #0b2615;
    --live-warn-bg: #2a1e07;
    --pill-ok-bg: #0b2916;
    --pill-warn-bg: #2a1d06;
    --pill-info-bg: #09252d;
    --pill-err-bg: #2e1118;
    --chart-grid: #153120;
    --chart-tx: #22c55e;
    --chart-rx: #f59e0b;
    --chart-relay: #22d3ee;
  }}

  :root[data-theme="daylight"] {{
    --radius-card: 12px;
    --radius-ctrl: 8px;
    --bg: #f1f5f9;
    --panel: #ffffff;
    --surface: #f8fafc;
    --surface-hover: #f1f5f9;
    --ctrl-bg: #f8fafc;
    --ctrl-active: #e0e7ff;
    --tag-bg: #e2e8f0;
    --badge-bg: #dbeafe;
    --border: #cbd5e1;
    --border-soft: #e2e8f0;
    --shadow: 0 1px 3px rgba(15,23,42,0.06), 0 1px 2px rgba(15,23,42,0.04);
    --text: #0f172a;
    --muted: #475569;
    --cyan: #2563eb;
    --green: #059669;
    --amber: #d97706;
    --rose: #dc2626;
    --live-bg: #dcfce7;
    --live-warn-bg: #fef3c7;
    --pill-ok-bg: #dcfce7;
    --pill-warn-bg: #fef3c7;
    --pill-info-bg: #dbeafe;
    --pill-err-bg: #fee2e2;
    --chart-grid: #cbd5e1;
    --chart-tx: #2563eb;
    --chart-rx: #059669;
    --chart-relay: #d97706;
  }}

  :root[data-theme="nord"] {{
    --radius-card: 10px;
    --radius-ctrl: 7px;
    --bg: #2e3440;
    --panel: #3b4252;
    --surface: #323846;
    --surface-hover: #434c5e;
    --ctrl-bg: #434c5e;
    --ctrl-active: #4c566a;
    --tag-bg: #434c5e;
    --badge-bg: #434c5e;
    --border: #4c566a;
    --border-soft: #434c5e;
    --shadow: none;
    --text: #eceff4;
    --muted: #b6c2d4;
    --cyan: #88c0d0;
    --green: #a3be8c;
    --amber: #ebcb8b;
    --rose: #bf616a;
    --live-bg: #36453e;
    --live-warn-bg: #4a4337;
    --pill-ok-bg: #35473e;
    --pill-warn-bg: #4d4536;
    --pill-info-bg: #334652;
    --pill-err-bg: #4f343c;
    --chart-grid: #4c566a;
    --chart-tx: #88c0d0;
    --chart-rx: #a3be8c;
    --chart-relay: #ebcb8b;
  }}

  * {{ box-sizing:border-box; margin:0; padding:0; }}
  body {{
    font-family: var(--font-sans);
    background: var(--bg); color: var(--text); line-height: 1.45; padding: 24px;
    transition: background-color 0.2s ease, color 0.2s ease;
  }}
  .wrap {{ max-width: 1240px; margin: 0 auto; display: flex; flex-direction: column; gap: 18px; }}
  header {{
    display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:12px;
    background:var(--panel); border:1px solid var(--border); border-radius:var(--radius-card);
    padding:16px 20px; box-shadow:var(--shadow);
  }}
  .brand {{ display:flex; flex-wrap:wrap; align-items:center; gap:10px; }}
  .brand h1 {{ font-size:1.2rem; letter-spacing:0.02em; }}
  .badge {{ font-size:0.75rem; padding:3px 9px; border-radius:999px; background:var(--badge-bg); color:var(--cyan); font-weight:600; }}
  .meta {{ display:flex; flex-wrap:wrap; align-items:center; gap:10px; font-size:0.84rem; color:var(--muted); }}
  .live-pill {{ display:inline-flex; align-items:center; gap:7px; padding:4px 10px; border-radius:999px; background:var(--live-bg); color:var(--green); font-weight:600; font-size:0.78rem; }}
  .live-pill.reconnecting {{ background:var(--live-warn-bg); color:var(--amber); }}
  .dot {{ width:8px; height:8px; border-radius:50%; display:inline-block; }}
  .dot-ok {{ background:var(--green); box-shadow:0 0 8px var(--green); }}
  .dot-warn {{ background:var(--amber); }}
  .dot-err {{ background:var(--rose); }}
  .servers {{ display:flex; flex-wrap:wrap; gap:10px; }}
  .health-strip {{ display:flex; flex-wrap:wrap; gap:8px; }}
  .health-pill {{
    display:inline-flex; align-items:center; gap:7px; padding:5px 10px;
    background:var(--surface); border:1px solid var(--border); border-radius:var(--radius-ctrl);
    font-size:0.78rem; color:var(--muted); font-variant-numeric:tabular-nums;
  }}
  .health-pill strong {{ color:var(--text); font-weight:600; }}
  .health-pill.warn {{ border-color:var(--amber); color:var(--amber); }}
  .health-pill.err {{ border-color:var(--rose); color:var(--rose); }}
  .health-pill.clickable {{ cursor:pointer; }}
  .health-pill.clickable:hover {{ border-color:var(--cyan); }}
  .toast {{
    position:fixed; right:20px; bottom:20px; z-index:50; pointer-events:none;
    opacity:0; transform:translateY(8px); transition:opacity 0.16s ease, transform 0.16s ease;
    background:var(--panel); color:var(--text); border:1px solid var(--border);
    border-radius:var(--radius-ctrl); padding:9px 14px; font-size:0.82rem; font-weight:600;
    box-shadow:0 10px 26px rgba(0,0,0,0.32); max-width:360px;
  }}
  .toast.visible {{ opacity:1; transform:translateY(0); }}
  .toast.ok {{ border-color:var(--green); color:var(--green); }}
  .toast.err {{ border-color:var(--rose); color:var(--rose); }}
  .srv-pill {{
    display:inline-flex; align-items:center; gap:8px; padding:8px 12px;
    background:var(--panel); border:1px solid var(--border); border-radius:var(--radius-ctrl);
    font-size:0.85rem; box-shadow:var(--shadow);
  }}
  .tag {{ font-size:0.72rem; padding:2px 7px; border-radius:6px; background:var(--tag-bg); color:var(--text); }}
  .muted {{ color:var(--muted); }}
  .kpis {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(210px,1fr)); gap:14px; }}
  .card {{
    background:var(--panel); border:1px solid var(--border); border-radius:var(--radius-card);
    padding:16px 18px; box-shadow:var(--shadow);
  }}
  .kpi-label {{ font-size:0.78rem; text-transform:uppercase; letter-spacing:0.06em; color:var(--muted); }}
  .kpi-val {{ font-size:1.65rem; font-weight:700; margin-top:6px; font-variant-numeric:tabular-nums; }}
  .kpi-sub {{ font-size:0.82rem; color:var(--muted); margin-top:4px; font-variant-numeric:tabular-nums; }}
  .charts-section {{ display:flex; flex-direction:column; gap:10px; }}
  .charts-bar {{ display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:10px; }}
  .charts-bar-meta {{ display:flex; align-items:center; gap:8px; font-size:0.82rem; color:var(--muted); }}
  .range-group {{
    display:inline-flex; align-items:center; gap:4px; padding:3px;
    background:var(--panel); border:1px solid var(--border); border-radius:var(--radius-ctrl);
  }}
  .range-btn {{
    background:transparent; color:var(--muted); border:1px solid transparent; border-radius:6px;
    padding:4px 9px; font-size:0.78rem; font-weight:600; cursor:pointer; font-family:inherit;
  }}
  .range-btn:hover {{ color:var(--text); background:var(--surface-hover); }}
  .range-btn.active {{ background:var(--ctrl-active); color:var(--text); border-color:var(--cyan); }}
  .charts {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(340px,1fr)); gap:14px; }}
  .chart-head {{ display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:8px; margin-bottom:10px; font-size:0.9rem; }}
  .legend {{ display:flex; flex-wrap:wrap; gap:10px; font-size:0.78rem; color:var(--muted); font-variant-numeric:tabular-nums; }}
  .legend span {{ display:inline-flex; align-items:center; gap:5px; }}
  .legend strong {{ color:var(--text); font-weight:600; }}
  .chart-stage {{ position:relative; }}
  .chart-plot {{
    position:relative; background:var(--surface); border-radius:var(--radius-ctrl);
    border:1px solid var(--border-soft); overflow:hidden; cursor:crosshair; touch-action:none;
  }}
  svg.spark {{ width:100%; height:140px; display:block; }}
  .chart-y-axis {{
    position:absolute; inset:6px auto 6px 8px; display:flex; flex-direction:column;
    justify-content:space-between; pointer-events:none; font-size:0.68rem; line-height:1;
    color:var(--muted); font-family:var(--font-mono); font-variant-numeric:tabular-nums;
    text-shadow:0 1px 2px var(--surface);
  }}
  .chart-x-axis {{
    display:flex; justify-content:space-between; margin-top:5px; font-size:0.7rem;
    color:var(--muted); font-family:var(--font-mono); font-variant-numeric:tabular-nums;
  }}
  .chart-crosshair {{
    position:absolute; top:0; bottom:0; width:0; border-left:1px dashed var(--muted);
    opacity:0; pointer-events:none; transform:translateX(-0.5px);
  }}
  .chart-crosshair.visible {{ opacity:0.75; }}
  .chart-dot {{
    position:absolute; width:8px; height:8px; border-radius:50%; pointer-events:none;
    transform:translate(-50%,-50%); border:2px solid var(--surface);
    box-shadow:0 0 0 1px rgba(0,0,0,0.25); opacity:0;
  }}
  .chart-dot.visible {{ opacity:1; }}
  .chart-dot.active {{ width:10px; height:10px; box-shadow:0 0 0 3px var(--ctrl-active); }}
  .chart-tip {{
    position:absolute; top:8px; z-index:10; pointer-events:none; opacity:0;
    background:var(--panel); border:1px solid var(--border); border-radius:var(--radius-ctrl);
    padding:7px 10px; font-size:0.76rem; color:var(--text); min-width:152px;
    box-shadow:0 8px 20px rgba(0,0,0,0.28); font-variant-numeric:tabular-nums;
    transition:opacity 0.1s ease;
  }}
  .chart-tip.visible {{ opacity:1; }}
  .chart-tip-time {{ font-size:0.7rem; color:var(--muted); margin-bottom:4px; font-family:var(--font-mono); }}
  .chart-tip-row {{ display:flex; justify-content:space-between; align-items:center; gap:12px; line-height:1.45; }}
  .chart-tip-lbl {{ display:inline-flex; align-items:center; gap:5px; color:var(--muted); }}
  .chart-tip-val {{ font-family:var(--font-mono); font-weight:600; color:var(--text); }}
  .protos {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(340px,1fr)); gap:14px; }}
  .proto-title {{ display:flex; justify-content:space-between; align-items:center; margin-bottom:12px; }}
  .proto-title h2 {{ font-size:1rem; }}
  .bar-wrap {{ margin-bottom:14px; }}
  .bar-meta {{ display:flex; justify-content:space-between; font-size:0.8rem; color:var(--muted); margin-bottom:5px; }}
  .bar {{ height:8px; background:var(--tag-bg); border-radius:999px; overflow:hidden; }}
  .bar-fill {{ height:100%; background:linear-gradient(90deg,var(--cyan),var(--green)); width:0%; transition:width 0.3s ease; }}
  table.kv {{ width:100%; border-collapse:collapse; font-size:0.86rem; font-variant-numeric:tabular-nums; }}
  table.kv tr {{ border-top:1px solid var(--border-soft); }}
  table.kv td {{ padding:7px 0; }}
  table.kv td:last-child {{ text-align:right; font-weight:600; }}
  .c-cyan {{ color:var(--cyan); }} .c-green {{ color:var(--green); }} .c-amber {{ color:var(--amber); }} .c-rose {{ color:var(--rose); }}
  .conn-head {{ display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:12px; margin-bottom:14px; }}
  .tabs {{ display:flex; flex-wrap:wrap; gap:8px; }}
  .tab-btn {{
    background:var(--ctrl-bg); color:var(--muted); border:1px solid var(--border); border-radius:var(--radius-ctrl);
    padding:7px 12px; font-size:0.84rem; font-weight:600; cursor:pointer; display:inline-flex; align-items:center; gap:7px;
    font-family:inherit;
  }}
  .tab-btn.active {{ background:var(--ctrl-active); color:var(--text); border-color:var(--cyan); }}
  .tab-count {{ font-size:0.75rem; padding:1px 7px; border-radius:999px; background:var(--surface); color:var(--cyan); font-variant-numeric:tabular-nums; }}
  .controls {{ display:flex; flex-wrap:wrap; align-items:center; gap:8px; }}
  .search-box, .theme-select {{
    background:var(--surface); border:1px solid var(--border); color:var(--text); border-radius:var(--radius-ctrl);
    padding:6px 10px; font-size:0.82rem; outline:none; font-family:inherit;
  }}
  .search-box {{ min-width:220px; padding:7px 11px; font-size:0.84rem; }}
  .search-box:focus, .theme-select:focus {{ border-color:var(--cyan); }}
  .ctrl-btn {{
    background:var(--ctrl-bg); color:var(--text); border:1px solid var(--border); border-radius:var(--radius-ctrl);
    padding:6px 11px; font-size:0.82rem; font-weight:600; cursor:pointer; font-family:inherit;
  }}
  .ctrl-btn:hover, .tab-btn:hover {{ border-color:var(--cyan); }}
  .ctrl-btn.paused {{ background:var(--live-warn-bg); color:var(--amber); border-color:var(--amber); }}
  .ctrl-btn.active {{ background:var(--pill-err-bg); color:var(--rose); border-color:var(--rose); }}
  .tag-list {{ display:inline-flex; flex-wrap:wrap; gap:4px; }}
  .detail-cell {{ max-width:360px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }}
  .table-wrap {{ overflow-x:auto; }}
  table.conn {{ width:100%; border-collapse:collapse; font-size:0.83rem; font-variant-numeric:tabular-nums; }}
  .conn-card {{ position:relative; }}
  table.conn th {{
    text-align:left; font-size:0.74rem; text-transform:uppercase; letter-spacing:0.05em;
    color:var(--muted); padding:8px 10px; border-bottom:1px solid var(--border); white-space:nowrap;
  }}
  table.conn th.sortable {{ cursor:pointer; user-select:none; }}
  table.conn th.sortable:hover {{ color:var(--text); }}
  table.conn th.sorted {{ color:var(--cyan); }}
  .sort-arrow {{ font-size:0.65rem; margin-left:4px; opacity:0.85; }}
  .row-actions {{ display:inline-flex; align-items:center; gap:4px; white-space:nowrap; }}
  .act-btn {{
    border:1px solid var(--border); background:var(--ctrl-bg); color:var(--muted);
    border-radius:5px; padding:2px 6px; font-size:0.71rem; font-weight:600; cursor:pointer;
    font-family:inherit; user-select:none;
  }}
  .act-btn:hover {{ border-color:var(--cyan); color:var(--text); }}
  .act-btn.danger {{ color:var(--rose); }}
  .act-btn.danger:hover {{ border-color:var(--rose); background:var(--pill-err-bg); }}
  .act-btn.ok {{ color:var(--green); }}
  .act-btn.ok:hover {{ border-color:var(--green); background:var(--pill-ok-bg); }}
  table.conn td {{ padding:8px 10px; border-bottom:1px solid var(--border-soft); vertical-align:middle; user-select:text; }}
  table.conn tbody tr:hover td {{ background:var(--surface-hover); }}
  table.conn tbody tr.selected td {{ background:var(--ctrl-active); }}
  .copy-wrap {{ display:inline-flex; align-items:center; gap:6px; max-width:100%; }}
  .copy-text {{ overflow:hidden; text-overflow:ellipsis; }}
  .copy-btn {{
    opacity:0; border:1px solid var(--border); background:var(--ctrl-bg); color:var(--muted);
    border-radius:5px; padding:2px 4px; line-height:1; cursor:pointer;
    display:inline-flex; align-items:center; justify-content:center; flex-shrink:0; user-select:none;
    transition:opacity 0.12s ease, border-color 0.12s ease, color 0.12s ease;
  }}
  table.conn tbody tr:hover .copy-btn,
  table.conn tbody tr.selected .copy-btn,
  .copy-btn:focus-visible,
  .copy-btn.copied {{ opacity:1; }}
  .copy-btn:hover {{ border-color:var(--cyan); color:var(--text); }}
  .copy-btn.copied {{ border-color:var(--green); color:var(--green); background:var(--pill-ok-bg); }}
  .hold-pill {{
    position:absolute; right:18px; bottom:10px; z-index:5; pointer-events:none;
    opacity:0; transform:translateY(4px); transition:opacity 0.12s ease, transform 0.12s ease;
    font-size:0.74rem; font-weight:600; padding:4px 9px; border-radius:999px;
    background:var(--live-warn-bg); color:var(--amber); border:1px solid var(--amber);
    white-space:nowrap; box-shadow:0 4px 12px rgba(0,0,0,0.2);
  }}
  .hold-pill.visible {{ opacity:1; transform:translateY(0); }}
  .mono {{ font-family: var(--font-mono); font-size:0.8rem; }}
  .num {{ text-align:right; white-space:nowrap; }}
  .pill {{ display:inline-block; padding:2px 8px; border-radius:999px; font-size:0.74rem; font-weight:600; white-space:nowrap; }}
  .pill-ok {{ background:var(--pill-ok-bg); color:var(--green); }}
  .pill-warn {{ background:var(--pill-warn-bg); color:var(--amber); }}
  .pill-info {{ background:var(--pill-info-bg); color:var(--cyan); }}
  .pill-err {{ background:var(--pill-err-bg); color:var(--rose); }}
  .empty {{ text-align:center; color:var(--muted); padding:24px 10px !important; }}

  /* Compact density mode */
  :root[data-density="compact"] body {{ padding: 12px; }}
  :root[data-density="compact"] .wrap {{ gap: 10px; }}
  :root[data-density="compact"] header {{ padding: 10px 14px; }}
  :root[data-density="compact"] .card {{ padding: 11px 14px; }}
  :root[data-density="compact"] .kpis,
  :root[data-density="compact"] .charts,
  :root[data-density="compact"] .protos {{ gap: 10px; }}
  :root[data-density="compact"] .kpi-val {{ font-size: 1.32rem; margin-top: 3px; }}
  :root[data-density="compact"] svg.spark {{ height: 105px; }}
  :root[data-density="compact"] table.kv td {{ padding: 4px 0; font-size: 0.81rem; }}
  :root[data-density="compact"] table.conn th,
  :root[data-density="compact"] table.conn td {{ padding: 4px 8px; font-size: 0.78rem; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand">
      <h1>iWay Runtime Monitor</h1>
      <span class="badge" id="version">v{version}</span>
      <span class="tag mono" id="commit" title="{git_commit_full}">{git_commit}</span>
    </div>
    <div class="meta">
      <span>Uptime: <strong id="uptime">{uptime}</strong></span>
      <span>Workers: <strong id="workers">{workers}</strong></span>
      <select class="theme-select" id="theme-select" aria-label="Theme">
        <option value="midnight">Midnight Ops</option>
        <option value="obsidian">Obsidian Minimal</option>
        <option value="terminal">Terminal Console</option>
        <option value="daylight">Daylight Clean</option>
        <option value="nord">Nordic Frost</option>
      </select>
      <button class="ctrl-btn" id="density-btn" type="button" title="Toggle layout density">Compact</button>
      <span class="live-pill" id="sse-state"><span class="dot dot-ok" id="sse-dot"></span><span id="sse-text">Live</span></span>
    </div>
  </header>

  <section class="servers" id="servers">{server_badges}</section>
  <section class="health-strip" id="health-strip">
    <div class="health-pill" id="proc-rss-pill">RSS <strong id="proc-rss">—</strong></div>
    <div class="health-pill" id="proc-fds-pill">Open FDs <strong id="proc-fds">—</strong></div>
    <div class="health-pill clickable" id="sec-pill" title="Click to view banned clients">Auto-Ban <strong id="sec-summary">—</strong></div>
    <span id="cert-pills" style="display:contents"></span>
  </section>

  <section class="kpis">
    <div class="card">
      <div class="kpi-label">Active Connections</div>
      <div class="kpi-val" id="total-conns">{total_conns}</div>
      <div class="kpi-sub">TUIC <span id="kpi-tuic-conns">{tuic_conns}</span> · Trojan <span id="kpi-trojan-conns">{trojan_conns}</span></div>
    </div>
    <div class="card">
      <div class="kpi-label">Throughput (Live)</div>
      <div class="kpi-val"><span class="c-cyan" id="tx-bps">{tx_bps}/s</span></div>
      <div class="kpi-sub">↓ RX <span class="c-green" id="rx-bps">{rx_bps}/s</span></div>
    </div>
    <div class="card">
      <div class="kpi-label">Total Transferred</div>
      <div class="kpi-val" id="total-bytes">{total_bytes}</div>
      <div class="kpi-sub">↑ <span id="total-tx">{total_tx}</span> · ↓ <span id="total-rx">{total_rx}</span></div>
    </div>
    <div class="card">
      <div class="kpi-label">Active Relays &amp; UDP</div>
      <div class="kpi-val" id="total-relays">{total_relays}</div>
      <div class="kpi-sub">UDP Associations: <span id="total-udp">{total_udp}</span></div>
    </div>
  </section>

  <section class="charts-section">
    <div class="charts-bar">
      <div class="charts-bar-meta">
        <strong>History Window</strong>
        <span class="tag mono" id="chart-res">10s bucket</span>
      </div>
      <div class="range-group" role="group" aria-label="History range">
        <button class="range-btn" type="button" data-range="5m">5m</button>
        <button class="range-btn" type="button" data-range="15m">15m</button>
        <button class="range-btn active" type="button" data-range="1h">1h</button>
        <button class="range-btn" type="button" data-range="6h">6h</button>
        <button class="range-btn" type="button" data-range="24h">24h</button>
        <button class="range-btn" type="button" data-range="7d">7d</button>
      </div>
    </div>
    <div class="charts">
      <div class="card">
        <div class="chart-head">
          <strong>Throughput History (<span id="bw-range-lbl">1h</span>)</strong>
          <div class="legend">
            <span><i class="dot" style="background:var(--chart-tx)"></i>TX <strong id="chart-bw-cur-a">{tx_bps}/s</strong></span>
            <span><i class="dot" style="background:var(--chart-rx)"></i>RX <strong id="chart-bw-cur-b">{rx_bps}/s</strong></span>
            <span class="muted" id="chart-bw-peak">Peak: 0 B/s</span>
          </div>
        </div>
        <div class="chart-stage" id="stage-bw">
          <div class="chart-plot" id="plot-bw" data-chart="bw">
            <svg class="spark" id="chart-bw" viewBox="0 0 600 140" preserveAspectRatio="none"></svg>
            <div class="chart-y-axis">
              <span id="bw-y-max">0 B/s</span>
              <span id="bw-y-mid">0 B/s</span>
              <span>0</span>
            </div>
            <div class="chart-crosshair" id="bw-crosshair"></div>
            <div class="chart-dot" id="bw-dot-b"></div>
            <div class="chart-dot" id="bw-dot-a"></div>
          </div>
          <div class="chart-tip" id="bw-tip"></div>
          <div class="chart-x-axis">
            <span id="bw-x-start">—</span>
            <span id="bw-x-mid">—</span>
            <span>Now</span>
          </div>
        </div>
      </div>
      <div class="card">
        <div class="chart-head">
          <strong>Active Connections &amp; Relays (<span id="conn-range-lbl">1h</span>)</strong>
          <div class="legend">
            <span><i class="dot" style="background:var(--chart-tx)"></i>Conns <strong id="chart-conn-cur-a">{total_conns}</strong></span>
            <span><i class="dot" style="background:var(--chart-relay)"></i>Relays <strong id="chart-conn-cur-b">{total_relays}</strong></span>
            <span class="muted" id="chart-conn-peak">Peak: 0</span>
          </div>
        </div>
        <div class="chart-stage" id="stage-conn">
          <div class="chart-plot" id="plot-conn" data-chart="conn">
            <svg class="spark" id="chart-conn" viewBox="0 0 600 140" preserveAspectRatio="none"></svg>
            <div class="chart-y-axis">
              <span id="conn-y-max">1</span>
              <span id="conn-y-mid">0</span>
              <span>0</span>
            </div>
            <div class="chart-crosshair" id="conn-crosshair"></div>
            <div class="chart-dot" id="conn-dot-b"></div>
            <div class="chart-dot" id="conn-dot-a"></div>
          </div>
          <div class="chart-tip" id="conn-tip"></div>
          <div class="chart-x-axis">
            <span id="conn-x-start">—</span>
            <span id="conn-x-mid">—</span>
            <span>Now</span>
          </div>
        </div>
      </div>
    </div>
  </section>

  <section class="protos">
    <div class="card">
      <div class="proto-title"><h2>TUIC v5</h2><span class="muted">QUIC / UDP / TCP</span></div>
      <div class="bar-wrap">
        <div class="bar-meta"><span>Connection Slots</span><span id="tuic-slot-label">{tuic_conns} / {tuic_max}</span></div>
        <div class="bar"><div class="bar-fill" id="tuic-slot-bar"></div></div>
      </div>
      <table class="kv">
        <tr><td class="muted">Total Accepted</td><td id="tuic-total-conns">{tuic_total_conns}</td></tr>
        <tr><td class="muted">Handshake Failures</td><td id="tuic-hs-fail">{tuic_hs_fail}</td></tr>
        <tr><td class="muted">Auth (OK / Fail)</td><td id="tuic-auth">{tuic_auth_ok} / {tuic_auth_fail}</td></tr>
        <tr><td class="muted">TCP Relays (Active / Total / Dial Fail)</td><td id="tuic-tcp">{tuic_tcp_act} / {tuic_tcp_tot} / {tuic_tcp_fail}</td></tr>
        <tr><td class="muted">UDP Sessions (Active / Total)</td><td id="tuic-udp-sess">{tuic_udp_act} / {tuic_udp_tot}</td></tr>
        <tr><td class="muted">UDP Packets (TX / RX)</td><td id="tuic-udp-pkt">{tuic_udp_tx} / {tuic_udp_rx}</td></tr>
        <tr><td class="muted">Traffic (↑ TX / ↓ RX)</td><td id="tuic-traffic">{tuic_tx} / {tuic_rx}</td></tr>
      </table>
    </div>
    <div class="card">
      <div class="proto-title"><h2>Trojan</h2><span class="muted">TLS 1.3 / Fallback / UDP</span></div>
      <div class="bar-wrap">
        <div class="bar-meta"><span>Connection Slots</span><span id="trojan-slot-label">{trojan_conns} / {trojan_max}</span></div>
        <div class="bar"><div class="bar-fill" id="trojan-slot-bar"></div></div>
      </div>
      <table class="kv">
        <tr><td class="muted">Total Accepted</td><td id="trojan-total-conns">{trojan_total_conns}</td></tr>
        <tr><td class="muted">TLS Handshake Failures</td><td id="trojan-hs-fail">{trojan_hs_fail}</td></tr>
        <tr><td class="muted">Authenticated Requests</td><td id="trojan-auth-ok">{trojan_auth_ok}</td></tr>
        <tr><td class="muted">Fallbacks (Plaintext / TLS)</td><td id="trojan-fallbacks">{trojan_fb_plain} / {trojan_fb_tls}</td></tr>
        <tr><td class="muted">TCP Relays (Active / Total / Dial Fail)</td><td id="trojan-tcp">{trojan_tcp_act} / {trojan_tcp_tot} / {trojan_tcp_fail}</td></tr>
        <tr><td class="muted">UDP Sessions (Active / Total)</td><td id="trojan-udp-sess">{trojan_udp_act} / {trojan_udp_tot}</td></tr>
        <tr><td class="muted">Traffic (↑ TX / ↓ RX)</td><td id="trojan-traffic">{trojan_tx} / {trojan_rx}</td></tr>
      </table>
    </div>
  </section>

  <section class="card conn-card">
    <div class="conn-head">
      <div class="tabs">
        <button class="tab-btn active" data-tab="outgoing" id="tab-outgoing">Outgoing <span class="tab-count" id="cnt-outgoing">{outgoing_cnt}</span></button>
        <button class="tab-btn" data-tab="incoming" id="tab-incoming">Incoming <span class="tab-count" id="cnt-incoming">{incoming_cnt}</span></button>
        <button class="tab-btn" data-tab="closed" id="tab-closed">Recent Closed <span class="tab-count" id="cnt-closed">{closed_cnt}</span></button>
        <button class="tab-btn" data-tab="clients" id="tab-clients">Clients <span class="tab-count" id="cnt-clients">{clients_cnt}</span></button>
        <button class="tab-btn" data-tab="events" id="tab-events">Security Events <span class="tab-count" id="cnt-events">{events_cnt}</span></button>
      </div>
      <div class="controls">
        <button class="ctrl-btn" id="failures-only-btn" type="button" style="display:none" title="Show only clients with auth failures, handshake failures, fallbacks, or active bans">Failures Only</button>
        <input type="search" class="search-box" id="conn-filter" placeholder="Filter IP, target, protocol, event…">
        <button class="ctrl-btn" id="export-csv-btn" type="button" title="Export visible rows as CSV">CSV</button>
        <button class="ctrl-btn" id="export-json-btn" type="button" title="Export visible rows as JSON">JSON</button>
        <button class="ctrl-btn" id="pause-btn" type="button">Pause</button>
      </div>
    </div>
    <div class="table-wrap" id="conn-table-wrap">
      <table class="conn" id="conn-table">
        <thead id="conn-thead"></thead>
        <tbody id="conn-tbody">
          <tr><td class="empty" colspan="8">Waiting for live connection telemetry…</td></tr>
        </tbody>
      </table>
    </div>
    <span class="hold-pill" id="hold-pill" title="Table updates pause automatically while text is highlighted">Selection held</span>
  </section>
</div>
<div class="toast" id="toast" role="status" aria-live="polite"></div>
<script>
(() => {{
  const VALID_RANGES = new Set(['5m', '15m', '1h', '6h', '24h', '7d']);
  let history = [];
  let activeRange = '1h';
  try {{
    const savedRange = localStorage.getItem('iway-monitor-range');
    if (savedRange && VALID_RANGES.has(savedRange)) activeRange = savedRange;
  }} catch (_) {{}}
  let activeWindowSecs = 3600;
  let activeBucketSecs = 10;
  let historyReqSeq = 0;
  let latestSnap = null;
  let activeTab = 'outgoing';
  let paused = false;
  let failuresOnly = false;
  let selectingInTable = false;
  let deferredRender = false;
  let selectedRowKey = null;
  let lastRenderedHead = null;
  let lastRenderedBody = null;
  let lastServersHtml = null;
  let lastCertsHtml = null;
  let lastVisibleRows = [];
  const sortState = {{
    outgoing: {{ col: 'id', dir: 'desc' }},
    incoming: {{ col: 'id', dir: 'desc' }},
    closed: {{ col: 'id', dir: 'desc' }},
    clients: {{ col: 'last_seen_secs', dir: 'desc' }},
    events: {{ col: 'timestamp_secs', dir: 'desc' }},
  }};

  const $ = (id) => document.getElementById(id);
  const ICON_COPY = '<svg width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="5" y="5" width="9" height="9" rx="1.5"/><path d="M3 11H2.5A1.5 1.5 0 0 1 1 9.5v-7A1.5 1.5 0 0 1 2.5 1h7A1.5 1.5 0 0 1 11 2.5V3"/></svg>';
  const ICON_CHECK = '<svg width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 8.5l3.5 3.5L13 4.5"/></svg>';
  const fmtBytes = (b) => {{
    const u = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
    let v = Number(b) || 0, i = 0;
    while (v >= 1024 && i < u.length - 1) {{ v /= 1024; i++; }}
    return i === 0 ? `${{v}} B` : `${{v.toFixed(2)}} ${{u[i]}}`;
  }};
  const fmtUptime = (s) => {{
    const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600);
    const m = Math.floor((s % 3600) / 60), r = s % 60;
    const p = (n) => String(n).padStart(2, '0');
    return d > 0 ? `${{d}}d ${{p(h)}}h ${{p(m)}}m ${{p(r)}}s` : `${{p(h)}}h ${{p(m)}}m ${{p(r)}}s`;
  }};
  const fmtDurationMs = (ms) => {{
    if (ms < 1000) return `${{ms}}ms`;
    if (ms < 60000) return `${{(ms / 1000).toFixed(1)}}s`;
    return fmtUptime(Math.floor(ms / 1000));
  }};
  const fmtTimestamp = (secs) => {{
    if (!secs) return '—';
    const d = new Date(secs * 1000);
    const now = new Date();
    const p = (n) => String(n).padStart(2, '0');
    const t = `${{p(d.getHours())}}:${{p(d.getMinutes())}}:${{p(d.getSeconds())}}`;
    if (d.getFullYear() === now.getFullYear() && d.getMonth() === now.getMonth() && d.getDate() === now.getDate()) {{
      return t;
    }}
    return `${{p(d.getMonth() + 1)}}-${{p(d.getDate())}} ${{t}}`;
  }};
  const esc = (str) => String(str).replace(/[&<>"']/g, (c) => ({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[c]));
  const copyCell = (val, cls = '') =>
    `<div class="copy-wrap"><span class="copy-text ${{cls}}">${{esc(val)}}</span><button class="copy-btn" type="button" data-copy="${{esc(val)}}" title="Copy" aria-label="Copy">${{ICON_COPY}}</button></div>`;
  const copyText = (text) => {{
    if (navigator.clipboard && navigator.clipboard.writeText) {{
      return navigator.clipboard.writeText(text).catch(() => fallbackCopy(text));
    }}
    return fallbackCopy(text);
  }};
  const fallbackCopy = (text) => {{
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    try {{ document.execCommand('copy'); }} catch (_) {{}}
    document.body.removeChild(ta);
    return Promise.resolve();
  }};

  const hasTableSelection = () => {{
    const sel = window.getSelection ? window.getSelection() : null;
    if (!sel || sel.isCollapsed || !sel.rangeCount) return false;
    const table = $('conn-table');
    if (!table) return false;
    const inTable = (n) => n && (n === table || table.contains(n.nodeType === 1 ? n : n.parentNode));
    return inTable(sel.anchorNode) || inTable(sel.focusNode);
  }};
  const updateHoldIndicator = () => {{
    const held = !paused && hasTableSelection();
    $('hold-pill').classList.toggle('visible', held);
  }};

  const statePill = (st) => {{
    const low = String(st || '').toLowerCase();
    let cls = 'pill-info';
    if (low === 'active' || low === 'relaying' || low === 'closed' || low === 'authenticated') cls = 'pill-ok';
    else if (low.includes('fail') || low.includes('timeout')) cls = 'pill-err';
    else if (low.includes('probe') || low.includes('fallback') || low.includes('connect') || low.includes('handshak') || low.includes('auth')) cls = 'pill-warn';
    return `<span class="pill ${{cls}}">${{esc(st)}}</span>`;
  }};

  const updateTabCounts = (s) => {{
    if (!s) return;
    $('cnt-incoming').textContent = (s.incoming_connections || []).length;
    $('cnt-outgoing').textContent = (s.outgoing_connections || []).length;
    $('cnt-closed').textContent = (s.recent_closed || []).length;
    $('cnt-clients').textContent = (s.clients || []).length;
    $('cnt-events').textContent = (s.recent_client_events || []).length;
  }};

  const extractIp = (addr) => {{
    const s = String(addr || '').trim();
    if (s.startsWith('[')) {{
      const end = s.indexOf(']');
      return end > 1 ? s.slice(1, end) : s;
    }}
    const lastColon = s.lastIndexOf(':');
    if (lastColon > 0 && s.indexOf(':') === lastColon) return s.slice(0, lastColon);
    return s;
  }};

  const cmpVal = (a, b) => {{
    if (typeof a === 'number' && typeof b === 'number') return a - b;
    return String(a ?? '').localeCompare(String(b ?? ''), undefined, {{ numeric: true, sensitivity: 'base' }});
  }};

  const sortRows = (rows, tab, getters) => {{
    const st = sortState[tab];
    if (!st || !getters[st.col]) return rows;
    const getter = getters[st.col];
    const mult = st.dir === 'asc' ? 1 : -1;
    return [...rows].sort((a, b) => cmpVal(getter(a), getter(b)) * mult);
  }};

  const renderHead = (cols, tab) => {{
    const st = sortState[tab] || {{}};
    return '<tr>' + cols.map((c) => {{
      const cls = [c.num ? 'num' : '', c.col ? 'sortable' : '', st.col === c.col ? 'sorted' : ''].filter(Boolean).join(' ');
      const arrow = st.col === c.col ? `<span class="sort-arrow">${{st.dir === 'asc' ? '&#9650;' : '&#9660;'}}</span>` : '';
      return `<th${{cls ? ` class="${{cls}}"` : ''}}${{c.col ? ` data-sort="${{c.col}}"` : ''}}>${{c.label}}${{arrow}}</th>`;
    }}).join('') + '</tr>';
  }};

  const switchTab = (tab, filterText) => {{
    activeTab = tab;
    document.querySelectorAll('.tab-btn').forEach((b) => b.classList.toggle('active', b.dataset.tab === tab));
    if (filterText !== undefined) {{
      $('conn-filter').value = filterText;
    }}
    renderConnections(true);
  }};

  const renderConnections = (force = false) => {{
    if (!latestSnap) return;
    updateTabCounts(latestSnap);
    $('failures-only-btn').style.display = activeTab === 'clients' ? '' : 'none';

    if (!force && (selectingInTable || hasTableSelection())) {{
      deferredRender = true;
      updateHoldIndicator();
      return;
    }}
    deferredRender = false;
    updateHoldIndicator();

    const incoming = latestSnap.incoming_connections || [];
    const outgoing = latestSnap.outgoing_connections || [];
    const closed = latestSnap.recent_closed || [];
    const clients = latestSnap.clients || [];
    const events = latestSnap.recent_client_events || [];

    const q = ($('conn-filter').value || '').trim().toLowerCase();
    const thead = $('conn-thead');
    const tbody = $('conn-tbody');

    let headHtml = '';
    let bodyHtml = '';

    if (activeTab === 'incoming') {{
      headHtml = renderHead([
        {{ col: 'id', label: 'ID' }},
        {{ col: 'protocol', label: 'Protocol' }},
        {{ col: 'peer_addr', label: 'Client Address' }},
        {{ col: 'state', label: 'State' }},
        {{ col: 'active_streams', label: 'Streams', num: true }},
        {{ col: 'bytes_tx', label: '↑ TX', num: true }},
        {{ col: 'bytes_rx', label: '↓ RX', num: true }},
        {{ col: 'duration_secs', label: 'Duration', num: true }},
      ], 'incoming');
      const filtered = incoming.filter((c) => !q || `${{c.id}} ${{c.protocol}} ${{c.peer_addr}} ${{c.state}}`.toLowerCase().includes(q));
      const rows = sortRows(filtered, 'incoming', {{
        id: (c) => c.id, protocol: (c) => c.protocol, peer_addr: (c) => c.peer_addr,
        state: (c) => c.state, active_streams: (c) => c.active_streams,
        bytes_tx: (c) => c.bytes_tx, bytes_rx: (c) => c.bytes_rx, duration_secs: (c) => c.duration_secs,
      }});
      lastVisibleRows = rows;
      bodyHtml = rows.length ? rows.map((c) => {{
        const key = `in:${{c.id}}`;
        const ip = extractIp(c.peer_addr);
        return `<tr data-row-key="${{esc(key)}}">` +
          `<td class="mono muted">#${{c.id}}</td>` +
          `<td><span class="tag">${{esc(c.protocol)}}</span></td>` +
          `<td class="mono"><div class="copy-wrap">${{copyCell(c.peer_addr)}}<button class="act-btn" type="button" data-drill-tab="clients" data-drill-ip="${{esc(ip)}}" title="Inspect client IP">Client</button></div></td>` +
          `<td>${{statePill(c.state)}}</td>` +
          `<td class="num">${{c.active_streams}}</td>` +
          `<td class="num c-cyan">${{fmtBytes(c.bytes_tx)}}</td>` +
          `<td class="num c-green">${{fmtBytes(c.bytes_rx)}}</td>` +
          `<td class="num muted">${{fmtUptime(c.duration_secs)}}</td>` +
          `</tr>`;
      }}).join('') : '<tr><td class="empty" colspan="8">No matching active incoming connections</td></tr>';
    }} else if (activeTab === 'outgoing') {{
      headHtml = renderHead([
        {{ col: 'id', label: 'ID' }},
        {{ col: 'protocol', label: 'Type' }},
        {{ col: 'client_addr', label: 'Client' }},
        {{ col: 'target', label: 'Target' }},
        {{ col: 'resolved_addr', label: 'Resolved Upstream' }},
        {{ col: 'state', label: 'State' }},
        {{ col: 'bytes', label: '↑ TX / ↓ RX', num: true }},
        {{ col: 'duration_secs', label: 'Duration', num: true }},
      ], 'outgoing');
      const filtered = outgoing.filter((c) => !q || `${{c.id}} ${{c.incoming_id || ''}} ${{c.protocol}} ${{c.client_addr}} ${{c.target}} ${{c.resolved_addr || ''}} ${{c.state}}`.toLowerCase().includes(q));
      const rows = sortRows(filtered, 'outgoing', {{
        id: (c) => c.id, protocol: (c) => c.protocol, client_addr: (c) => c.client_addr,
        target: (c) => c.target, resolved_addr: (c) => c.resolved_addr || '',
        state: (c) => c.state, bytes: (c) => c.bytes_tx + c.bytes_rx, duration_secs: (c) => c.duration_secs,
      }});
      lastVisibleRows = rows;
      bodyHtml = rows.length ? rows.map((c) => {{
        const key = `out:${{c.id}}`;
        return `<tr data-row-key="${{esc(key)}}">` +
          `<td class="mono muted">#${{c.id}}${{c.incoming_id ? ` <span title="Incoming #${{c.incoming_id}}">(&larr;#${{c.incoming_id}})</span>` : ''}}</td>` +
          `<td><span class="tag">${{esc(c.protocol)}}</span></td>` +
          `<td class="mono">${{copyCell(c.client_addr)}}</td>` +
          `<td class="mono">${{copyCell(c.target)}}</td>` +
          `<td class="mono muted">${{c.resolved_addr ? copyCell(c.resolved_addr) : '—'}}</td>` +
          `<td>${{statePill(c.state)}}</td>` +
          `<td class="num"><span class="c-cyan">${{fmtBytes(c.bytes_tx)}}</span> / <span class="c-green">${{fmtBytes(c.bytes_rx)}}</span></td>` +
          `<td class="num muted">${{fmtUptime(c.duration_secs)}}</td>` +
          `</tr>`;
      }}).join('') : '<tr><td class="empty" colspan="8">No matching active outgoing connections</td></tr>';
    }} else if (activeTab === 'closed') {{
      headHtml = renderHead([
        {{ col: 'id', label: 'ID' }},
        {{ col: 'protocol', label: 'Type' }},
        {{ col: 'client_addr', label: 'Client' }},
        {{ col: 'target', label: 'Target' }},
        {{ col: 'resolved_addr', label: 'Resolved Upstream' }},
        {{ col: 'outcome', label: 'Outcome' }},
        {{ col: 'bytes', label: '↑ TX / ↓ RX', num: true }},
        {{ col: 'duration_ms', label: 'Duration', num: true }},
      ], 'closed');
      const filtered = closed.filter((c) => !q || `${{c.id}} ${{c.protocol}} ${{c.client_addr}} ${{c.target}} ${{c.resolved_addr || ''}} ${{c.outcome}}`.toLowerCase().includes(q));
      const rows = sortRows(filtered, 'closed', {{
        id: (c) => c.id, protocol: (c) => c.protocol, client_addr: (c) => c.client_addr,
        target: (c) => c.target, resolved_addr: (c) => c.resolved_addr || '',
        outcome: (c) => c.outcome, bytes: (c) => c.bytes_tx + c.bytes_rx, duration_ms: (c) => c.duration_ms,
      }});
      lastVisibleRows = rows;
      bodyHtml = rows.length ? rows.map((c) => {{
        const key = `cl:${{c.id}}`;
        return `<tr data-row-key="${{esc(key)}}">` +
          `<td class="mono muted">#${{c.id}}</td>` +
          `<td><span class="tag">${{esc(c.protocol)}}</span></td>` +
          `<td class="mono">${{copyCell(c.client_addr)}}</td>` +
          `<td class="mono">${{copyCell(c.target)}}</td>` +
          `<td class="mono muted">${{c.resolved_addr ? copyCell(c.resolved_addr) : '—'}}</td>` +
          `<td>${{statePill(c.outcome)}}</td>` +
          `<td class="num"><span class="c-cyan">${{fmtBytes(c.bytes_tx)}}</span> / <span class="c-green">${{fmtBytes(c.bytes_rx)}}</span></td>` +
          `<td class="num muted">${{fmtDurationMs(c.duration_ms)}}</td>` +
          `</tr>`;
      }}).join('') : '<tr><td class="empty" colspan="8">No matching recent closed connections</td></tr>';
    }} else if (activeTab === 'clients') {{
      headHtml = renderHead([
        {{ col: 'ip', label: 'Client IP' }},
        {{ col: 'protocols', label: 'Protocols' }},
        {{ col: 'total_connections', label: 'Conns', num: true }},
        {{ col: 'bytes', label: '↑ TX / ↓ RX', num: true }},
        {{ col: 'auth_successes', label: 'Auth OK', num: true }},
        {{ col: 'auth_failures', label: 'Auth Fail', num: true }},
        {{ col: 'handshake_failures', label: 'HS Fail', num: true }},
        {{ col: 'fallbacks', label: 'Fallbacks', num: true }},
        {{ col: 'last_event', label: 'Status / Last Event' }},
        {{ col: 'last_seen_secs', label: 'Last Seen', num: true }},
        {{ col: null, label: 'Actions' }},
      ], 'clients');
      const filtered = clients.filter((c) => {{
        if (failuresOnly && !(c.is_banned || c.auth_failures > 0 || c.handshake_failures > 0 || c.fallbacks > 0)) return false;
        if (!q) return true;
        return `${{c.ip}} ${{(c.protocols || []).join(' ')}} ${{c.last_event}} ${{c.is_banned ? 'banned' : ''}}`.toLowerCase().includes(q);
      }});
      const rows = sortRows(filtered, 'clients', {{
        ip: (c) => c.ip, protocols: (c) => (c.protocols || []).join(','),
        total_connections: (c) => c.total_connections, bytes: (c) => (c.bytes_tx || 0) + (c.bytes_rx || 0),
        auth_successes: (c) => c.auth_successes, auth_failures: (c) => c.auth_failures,
        handshake_failures: (c) => c.handshake_failures, fallbacks: (c) => c.fallbacks,
        last_event: (c) => c.last_event, last_seen_secs: (c) => c.last_seen_secs,
      }});
      lastVisibleRows = rows;
      bodyHtml = rows.length ? rows.map((c) => {{
        const key = `cli:${{c.ip}}`;
        const protos = (c.protocols || []).map((p) => `<span class="tag">${{esc(p)}}</span>`).join('');
        const statusCell = (c.is_banned ? '<span class="pill pill-err" style="margin-right:5px">Banned</span>' : '') + statePill(c.last_event);
        const banBtn = c.is_banned
          ? `<button class="act-btn ok" type="button" data-unban-ip="${{esc(c.ip)}}" title="Unban this IP">Unban</button>`
          : `<button class="act-btn danger" type="button" data-ban-ip="${{esc(c.ip)}}" title="Ban this IP for 15 minutes">Ban</button>`;
        return `<tr data-row-key="${{esc(key)}}">` +
          `<td class="mono">${{copyCell(c.ip)}}</td>` +
          `<td><div class="tag-list">${{protos || '<span class="muted">—</span>'}}</div></td>` +
          `<td class="num">${{c.total_connections}}</td>` +
          `<td class="num"><span class="c-cyan">${{fmtBytes(c.bytes_tx || 0)}}</span> / <span class="c-green">${{fmtBytes(c.bytes_rx || 0)}}</span></td>` +
          `<td class="num ${{c.auth_successes > 0 ? 'c-green' : 'muted'}}">${{c.auth_successes}}</td>` +
          `<td class="num ${{c.auth_failures > 0 ? 'c-rose' : 'muted'}}">${{c.auth_failures}}</td>` +
          `<td class="num ${{c.handshake_failures > 0 ? 'c-rose' : 'muted'}}">${{c.handshake_failures}}</td>` +
          `<td class="num ${{c.fallbacks > 0 ? 'c-amber' : 'muted'}}">${{c.fallbacks}}</td>` +
          `<td>${{statusCell}}</td>` +
          `<td class="num muted" title="First seen: ${{esc(fmtTimestamp(c.first_seen_secs))}}">${{esc(fmtTimestamp(c.last_seen_secs))}}</td>` +
          `<td><div class="row-actions">` +
            `<button class="act-btn" type="button" data-drill-tab="outgoing" data-drill-ip="${{esc(c.ip)}}" title="View outgoing connections for this IP">Conns</button>` +
            `<button class="act-btn" type="button" data-drill-tab="events" data-drill-ip="${{esc(c.ip)}}" title="View security events for this IP">Events</button>` +
            `${{banBtn}}` +
          `</div></td>` +
          `</tr>`;
      }}).join('') : '<tr><td class="empty" colspan="11">No matching client records</td></tr>';
    }} else {{
      headHtml = renderHead([
        {{ col: 'timestamp_secs', label: 'Time' }},
        {{ col: 'protocol', label: 'Protocol' }},
        {{ col: 'event_type', label: 'Event' }},
        {{ col: 'client_addr', label: 'Client Address' }},
        {{ col: 'detail', label: 'Detail' }},
        {{ col: null, label: 'Actions' }},
      ], 'events');
      const filtered = events.filter((e) => !q || `${{e.protocol}} ${{e.event_type}} ${{e.client_ip}} ${{e.client_addr}} ${{e.detail}}`.toLowerCase().includes(q));
      const rows = sortRows(filtered, 'events', {{
        timestamp_secs: (e) => e.timestamp_secs, protocol: (e) => e.protocol,
        event_type: (e) => e.event_type, client_addr: (e) => e.client_addr, detail: (e) => e.detail,
      }});
      const bannedSet = new Set((latestSnap.banned_ips || []).map((b) => b.ip));
      lastVisibleRows = rows;
      bodyHtml = rows.length ? rows.map((e) => {{
        const key = `ev:${{e.id}}`;
        const isBanned = bannedSet.has(e.client_ip);
        const banAction = isBanned
          ? `<button class="act-btn ok" type="button" data-unban-ip="${{esc(e.client_ip)}}" title="Unban this IP">Unban</button>`
          : `<button class="act-btn danger" type="button" data-ban-ip="${{esc(e.client_ip)}}" title="Ban this IP for 15 minutes">Ban</button>`;
        return `<tr data-row-key="${{esc(key)}}">` +
          `<td class="mono muted">${{esc(fmtTimestamp(e.timestamp_secs))}}</td>` +
          `<td><span class="tag">${{esc(e.protocol)}}</span></td>` +
          `<td>${{statePill(e.event_type)}}</td>` +
          `<td class="mono">${{copyCell(e.client_addr)}}</td>` +
          `<td class="detail-cell" title="${{esc(e.detail)}}">${{copyCell(e.detail)}}</td>` +
          `<td><div class="row-actions">` +
            `<button class="act-btn" type="button" data-drill-tab="clients" data-drill-ip="${{esc(e.client_ip)}}" title="Inspect client profile">Client</button>` +
            `${{banAction}}` +
          `</div></td>` +
          `</tr>`;
      }}).join('') : '<tr><td class="empty" colspan="6">No matching security or failure events</td></tr>';
    }}

    if (lastRenderedHead !== headHtml) {{
      thead.innerHTML = headHtml;
      lastRenderedHead = headHtml;
    }}
    if (lastRenderedBody !== bodyHtml) {{
      tbody.innerHTML = bodyHtml;
      lastRenderedBody = bodyHtml;
      applySelectedRow();
    }}
  }};

  const applySelectedRow = () => {{
    const rows = $('conn-tbody').querySelectorAll('tr[data-row-key]');
    rows.forEach((tr) => tr.classList.toggle('selected', Boolean(selectedRowKey && tr.dataset.rowKey === selectedRowKey)));
  }};

  const downloadFile = (filename, content, mime) => {{
    const blob = new Blob([content], {{ type: mime }});
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }};

  const exportVisible = (fmt) => {{
    const rows = lastVisibleRows || [];
    const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
    if (fmt === 'json') {{
      downloadFile(`iway-${{activeTab}}-${{stamp}}.json`, JSON.stringify(rows, null, 2), 'application/json');
      return;
    }}
    if (!rows.length) return;
    const keys = Object.keys(rows[0]);
    const csvCell = (v) => {{
      const s = Array.isArray(v) ? v.join(';') : (v === null || v === undefined ? '' : String(v));
      return /[",\n\r]/.test(s) ? `"${{s.replace(/"/g, '""')}}"` : s;
    }};
    const lines = [keys.join(','), ...rows.map((r) => keys.map((k) => csvCell(r[k])).join(','))];
    downloadFile(`iway-${{activeTab}}-${{stamp}}.csv`, lines.join('\n'), 'text/csv;charset=utf-8');
  }};

  $('export-csv-btn').addEventListener('click', () => exportVisible('csv'));
  $('export-json-btn').addEventListener('click', () => exportVisible('json'));

  $('conn-thead').addEventListener('click', (ev) => {{
    const th = ev.target.closest('th[data-sort]');
    if (!th) return;
    const col = th.dataset.sort;
    const st = sortState[activeTab] || {{ col, dir: 'desc' }};
    if (st.col === col) {{
      st.dir = st.dir === 'asc' ? 'desc' : 'asc';
    }} else {{
      st.col = col;
      st.dir = 'desc';
    }}
    sortState[activeTab] = st;
    renderConnections(true);
  }});

  let toastTimer = null;
  const showToast = (msg, kind = 'ok') => {{
    const el = $('toast');
    if (!el) return;
    el.textContent = msg;
    el.className = `toast visible ${{kind}}`;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.remove('visible'), 2600);
  }};

  $('sec-pill').addEventListener('click', () => {{
    failuresOnly = false;
    $('failures-only-btn').classList.remove('active');
    switchTab('clients', 'banned');
  }});

  const postSecurityAction = (endpoint, body, btn) => {{
    if (btn) btn.disabled = true;
    fetch(endpoint, {{
      method: 'POST',
      credentials: 'same-origin',
      headers: {{ 'Content-Type': 'application/json' }},
      body: JSON.stringify(body),
    }})
      .then(async (res) => {{
        const data = await res.json().catch(() => null);
        if (!res.ok) {{
          showToast((data && data.message) || `Request failed (HTTP ${{res.status}})`, 'err');
          return null;
        }}
        if (data && data.message) showToast(data.message, 'ok');
        const statusRes = await fetch('/api/status', {{ cache: 'no-store', credentials: 'same-origin' }});
        return statusRes.ok ? statusRes.json() : null;
      }})
      .then((payload) => {{
        if (payload && payload.snapshot) {{
          applySnapshot(payload.snapshot);
          renderConnections(true);
        }}
      }})
      .catch((err) => showToast(`Network error: ${{err && err.message ? err.message : 'failed'}}`, 'err'))
      .finally(() => {{ if (btn) btn.disabled = false; }});
  }};

  const tableWrap = $('conn-table-wrap');
  tableWrap.addEventListener('pointerdown', () => {{
    selectingInTable = true;
  }});
  const finishPointerSelection = () => {{
    if (!selectingInTable) return;
    selectingInTable = false;
    setTimeout(() => {{
      updateHoldIndicator();
      if (!paused && deferredRender && !hasTableSelection()) renderConnections(true);
    }}, 120);
  }};
  window.addEventListener('pointerup', finishPointerSelection);
  window.addEventListener('pointercancel', finishPointerSelection);
  document.addEventListener('selectionchange', () => {{
    updateHoldIndicator();
    if (!paused && deferredRender && !selectingInTable && !hasTableSelection()) {{
      renderConnections(true);
    }}
  }});
  document.addEventListener('keydown', (ev) => {{
    if (ev.key === 'Escape' && selectedRowKey) {{
      selectedRowKey = null;
      $('conn-tbody').querySelectorAll('tr.selected').forEach((tr) => tr.classList.remove('selected'));
    }}
  }});
  $('conn-tbody').addEventListener('click', (ev) => {{
    const drillBtn = ev.target.closest('button[data-drill-tab]');
    if (drillBtn) {{
      ev.stopPropagation();
      switchTab(drillBtn.dataset.drillTab, drillBtn.dataset.drillIp || '');
      return;
    }}
    const banBtn = ev.target.closest('button[data-ban-ip]');
    if (banBtn) {{
      ev.stopPropagation();
      postSecurityAction('/api/security/ban', {{ ip: banBtn.dataset.banIp, duration_secs: 900 }}, banBtn);
      return;
    }}
    const unbanBtn = ev.target.closest('button[data-unban-ip]');
    if (unbanBtn) {{
      ev.stopPropagation();
      postSecurityAction('/api/security/unban', {{ ip: unbanBtn.dataset.unbanIp }}, unbanBtn);
      return;
    }}
    const copyBtn = ev.target.closest('.copy-btn');
    if (copyBtn) {{
      ev.stopPropagation();
      const val = copyBtn.dataset.copy || '';
      copyText(val).then(() => {{
        copyBtn.classList.add('copied');
        copyBtn.innerHTML = ICON_CHECK;
        copyBtn.title = 'Copied!';
        clearTimeout(copyBtn._t);
        copyBtn._t = setTimeout(() => {{
          copyBtn.classList.remove('copied');
          copyBtn.innerHTML = ICON_COPY;
          copyBtn.title = 'Copy';
        }}, 1200);
      }});
      return;
    }}
    if (hasTableSelection()) return;
    const tr = ev.target.closest('tr[data-row-key]');
    if (!tr) return;
    const key = tr.dataset.rowKey;
    selectedRowKey = selectedRowKey === key ? null : key;
    $('conn-tbody').querySelectorAll('tr.selected').forEach((el) => el.classList.remove('selected'));
    if (selectedRowKey) tr.classList.add('selected');
  }});

  document.querySelectorAll('.tab-btn').forEach((btn) => {{
    btn.addEventListener('click', () => switchTab(btn.dataset.tab));
  }});
  $('conn-filter').addEventListener('input', () => renderConnections(true));
  $('failures-only-btn').addEventListener('click', () => {{
    failuresOnly = !failuresOnly;
    $('failures-only-btn').classList.toggle('active', failuresOnly);
    renderConnections(true);
  }});
  $('pause-btn').addEventListener('click', () => {{
    paused = !paused;
    $('pause-btn').textContent = paused ? 'Resume' : 'Pause';
    $('pause-btn').classList.toggle('paused', paused);
    updateHoldIndicator();
    if (!paused) renderConnections(true);
  }});

  const cssVar = (name, fallback) =>
    getComputedStyle(document.documentElement).getPropertyValue(name).trim() || fallback;

  const chartState = {{}};
  let hoverChartKey = null;
  let hoverRatio = null;

  const fmtAgo = (deltaSecs) => {{
    const s = Math.max(0, Math.round(deltaSecs || 0));
    if (s === 0) return 'Now';
    if (s < 60) return `-${{s}}s`;
    if (s < 3600) {{
      const m = Math.floor(s / 60), r = s % 60;
      return r ? `-${{m}}m ${{String(r).padStart(2, '0')}}s` : `-${{m}}m`;
    }}
    if (s < 86400) {{
      const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60);
      return m ? `-${{h}}h ${{String(m).padStart(2, '0')}}m` : `-${{h}}h`;
    }}
    const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600);
    return h ? `-${{d}}d ${{h}}h` : `-${{d}}d`;
  }};

  const fmtClock = (tsSecs, windowSecs) => {{
    if (!tsSecs) return '';
    const d = new Date(tsSecs * 1000);
    const p = (n) => String(n).padStart(2, '0');
    if (windowSecs >= 86400) {{
      return `${{p(d.getMonth() + 1)}}-${{p(d.getDate())}} ${{p(d.getHours())}}:${{p(d.getMinutes())}}`;
    }}
    if (windowSecs >= 21600) {{
      return `${{p(d.getHours())}}:${{p(d.getMinutes())}}`;
    }}
    return `${{p(d.getHours())}}:${{p(d.getMinutes())}}:${{p(d.getSeconds())}}`;
  }};

  const fmtBucketLabel = (secs) => {{
    if (secs <= 1) return '1s live';
    if (secs < 60) return `${{secs}}s bucket`;
    if (secs < 3600) return `${{Math.round(secs / 60)}}m bucket`;
    return `${{Math.round(secs / 3600)}}h bucket`;
  }};

  const syncRangeControls = () => {{
    document.querySelectorAll('.range-btn').forEach((btn) => {{
      btn.classList.toggle('active', btn.dataset.range === activeRange);
    }});
    $('bw-range-lbl').textContent = activeRange;
    $('conn-range-lbl').textContent = activeRange;
    $('chart-res').textContent = fmtBucketLabel(activeBucketSecs);
  }};
  syncRangeControls();

  const loadHistory = (range) => {{
    const seq = ++historyReqSeq;
    activeRange = range;
    syncRangeControls();
    fetch(`/api/history?range=${{encodeURIComponent(range)}}`, {{ cache: 'no-store', credentials: 'same-origin' }})
      .then((res) => (res.ok ? res.json() : null))
      .then((payload) => {{
        if (!payload || seq !== historyReqSeq) return;
        activeRange = payload.range || range;
        activeWindowSecs = payload.window_secs || 3600;
        activeBucketSecs = payload.bucket_secs || 1;
        history = Array.isArray(payload.points) ? payload.points : [];
        syncRangeControls();
        redrawCharts();
      }})
      .catch(() => {{}});
  }};

  document.querySelectorAll('.range-btn').forEach((btn) => {{
    btn.addEventListener('click', () => {{
      const next = btn.dataset.range;
      if (!VALID_RANGES.has(next)) return;
      try {{ localStorage.setItem('iway-monitor-range', next); }} catch (_) {{}}
      loadHistory(next);
    }});
  }});

  const renderChart = (cfg) => {{
    const {{ key, svgId, seriesA, seriesB, colorA, colorB, peakId, curAId, curBId, fmtVal, integerScale }} = cfg;
    const svg = $(svgId);
    const len = seriesA.length;
    const rawMax = Math.max(0, ...seriesA, ...seriesB);
    let maxVal = Math.max(1, rawMax);
    if (integerScale && maxVal > 1 && maxVal % 2 === 1) maxVal += 1;

    $(peakId).textContent = `Peak: ${{fmtVal(rawMax)}}`;
    $(`${{key}}-y-max`).textContent = fmtVal(maxVal);
    $(`${{key}}-y-mid`).textContent = fmtVal(integerScale ? Math.round(maxVal / 2) : maxVal / 2);

    if (len > 0) {{
      $(curAId).textContent = fmtVal(seriesA[len - 1]);
      $(curBId).textContent = fmtVal(seriesB[len - 1]);
      const latest = history[len - 1] || {{}};
      const first = history[0] || latest;
      const mid = history[Math.floor((len - 1) / 2)] || latest;
      const latestUp = latest.uptime_secs || 0;
      const axisLbl = (pt) => {{
        const clock = fmtClock(pt.timestamp_secs, activeWindowSecs);
        const ago = fmtAgo(latestUp - (pt.uptime_secs || 0));
        return clock && activeWindowSecs >= 3600 ? `${{clock}} (${{ago}})` : ago;
      }};
      $(`${{key}}-x-start`).textContent = len > 1 ? axisLbl(first) : 'Now';
      $(`${{key}}-x-mid`).textContent = len > 2 ? axisLbl(mid) : '';
    }} else {{
      $(`${{key}}-x-start`).textContent = '—';
      $(`${{key}}-x-mid`).textContent = '—';
    }}

    const xOf = (i) => (len <= 1 ? 600 : (i / (len - 1)) * 600);
    const yOf = (v) => 130 - (v / maxVal) * 120;
    const toPath = (arr) => arr.map((v, i) => `${{i === 0 ? 'M' : 'L'}}${{xOf(i).toFixed(1)}},${{yOf(v).toFixed(1)}}`).join(' ');
    const toArea = (arr) => arr.length >= 2
      ? `${{toPath(arr)}} L${{xOf(arr.length - 1).toFixed(1)}},130 L${{xOf(0).toFixed(1)}},130 Z`
      : '';

    const pA = len >= 2 ? toPath(seriesA) : '';
    const pB = len >= 2 ? toPath(seriesB) : '';
    const aA = toArea(seriesA);
    const aB = toArea(seriesB);
    const gridColor = cssVar('--chart-grid', '#182542');

    svg.innerHTML =
      `<defs>` +
      `<linearGradient id="grad-${{key}}-a" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="${{colorA}}" stop-opacity="0.24"/><stop offset="100%" stop-color="${{colorA}}" stop-opacity="0"/></linearGradient>` +
      `<linearGradient id="grad-${{key}}-b" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="${{colorB}}" stop-opacity="0.2"/><stop offset="100%" stop-color="${{colorB}}" stop-opacity="0"/></linearGradient>` +
      `</defs>` +
      `<line x1="0" y1="10" x2="600" y2="10" stroke="${{gridColor}}" stroke-dasharray="3 4" opacity="0.7"/>` +
      `<line x1="0" y1="70" x2="600" y2="70" stroke="${{gridColor}}" stroke-dasharray="4 4"/>` +
      `<line x1="0" y1="130" x2="600" y2="130" stroke="${{gridColor}}" opacity="0.7"/>` +
      (aB ? `<path d="${{aB}}" fill="url(#grad-${{key}}-b)"/>` : '') +
      (aA ? `<path d="${{aA}}" fill="url(#grad-${{key}}-a)"/>` : '') +
      (pB ? `<path d="${{pB}}" fill="none" stroke="${{colorB}}" stroke-width="2" vector-effect="non-scaling-stroke"/>` : '') +
      (pA ? `<path d="${{pA}}" fill="none" stroke="${{colorA}}" stroke-width="2" vector-effect="non-scaling-stroke"/>` : '');

    chartState[key] = {{ ...cfg, maxVal, len, xOf, yOf }};
  }};

  const updateChartIndicators = () => {{
    ['bw', 'conn'].forEach((key) => {{
      const st = chartState[key];
      if (!st) return;
      const cross = $(`${{key}}-crosshair`);
      const dotA = $(`${{key}}-dot-a`);
      const dotB = $(`${{key}}-dot-b`);
      const tip = $(`${{key}}-tip`);

      if (!st.len) {{
        cross.classList.remove('visible');
        dotA.classList.remove('visible', 'active');
        dotB.classList.remove('visible', 'active');
        tip.classList.remove('visible');
        return;
      }}

      const hovering = hoverRatio !== null;
      const idx = hovering
        ? Math.min(st.len - 1, Math.max(0, Math.round(hoverRatio * (st.len - 1))))
        : st.len - 1;
      const xPct = (st.xOf(idx) / 600) * 100;
      const yAPct = (st.yOf(st.seriesA[idx]) / 140) * 100;
      const yBPct = (st.yOf(st.seriesB[idx]) / 140) * 100;

      dotA.style.left = `${{xPct}}%`;
      dotA.style.top = `${{yAPct}}%`;
      dotA.style.background = st.colorA;
      dotA.classList.add('visible');
      dotA.classList.toggle('active', hovering);

      dotB.style.left = `${{xPct}}%`;
      dotB.style.top = `${{yBPct}}%`;
      dotB.style.background = st.colorB;
      dotB.classList.add('visible');
      dotB.classList.toggle('active', hovering);

      cross.style.left = `${{xPct}}%`;
      cross.classList.toggle('visible', hovering);

      if (hovering && hoverChartKey === key) {{
        const pt = history[idx] || {{}};
        const latestUptime = history[history.length - 1]?.uptime_secs || pt.uptime_secs || 0;
        const ago = fmtAgo(latestUptime - (pt.uptime_secs || 0));
        const clock = fmtClock(pt.timestamp_secs, activeWindowSecs);
        const timeText = clock ? `${{clock}} · ${{ago}}` : `${{ago}} · up ${{fmtUptime(pt.uptime_secs || 0)}}`;
        let rowsHtml =
          `<div class="chart-tip-row"><span class="chart-tip-lbl"><i class="dot" style="background:${{st.colorA}}"></i>${{esc(st.labelA)}}</span><span class="chart-tip-val">${{esc(st.fmtVal(st.seriesA[idx]))}}</span></div>` +
          `<div class="chart-tip-row"><span class="chart-tip-lbl"><i class="dot" style="background:${{st.colorB}}"></i>${{esc(st.labelB)}}</span><span class="chart-tip-val">${{esc(st.fmtVal(st.seriesB[idx]))}}</span></div>`;
        if (key === 'conn' && pt.active_udp_sessions !== undefined) {{
          rowsHtml += `<div class="chart-tip-row"><span class="chart-tip-lbl"><i class="dot" style="background:var(--green)"></i>UDP</span><span class="chart-tip-val">${{pt.active_udp_sessions}}</span></div>`;
        }}
        tip.innerHTML = `<div class="chart-tip-time">${{esc(timeText)}}</div>${{rowsHtml}}`;
        tip.classList.add('visible');
        if (xPct > 62) {{
          tip.style.left = 'auto';
          tip.style.right = `${{Math.max(2, 100 - xPct + 2)}}%`;
        }} else {{
          tip.style.right = 'auto';
          tip.style.left = `${{Math.min(70, xPct + 2)}}%`;
        }}
      }} else {{
        tip.classList.remove('visible');
      }}
    }});
  }};

  document.querySelectorAll('.chart-plot').forEach((plot) => {{
    const key = plot.dataset.chart;
    const onMove = (ev) => {{
      const rect = plot.getBoundingClientRect();
      if (!rect.width) return;
      hoverChartKey = key;
      hoverRatio = Math.min(1, Math.max(0, (ev.clientX - rect.left) / rect.width));
      updateChartIndicators();
    }};
    plot.addEventListener('pointermove', onMove);
    plot.addEventListener('pointerdown', onMove);
    plot.addEventListener('pointerleave', () => {{
      hoverChartKey = null;
      hoverRatio = null;
      updateChartIndicators();
    }});
  }});

  const applySnapshot = (s) => {{
    latestSnap = s;
    $('version').textContent = `v${{s.version}}`;
    $('commit').textContent = s.git_commit;
    $('commit').title = s.git_commit_full || s.git_commit;
    $('uptime').textContent = fmtUptime(s.uptime_secs);
    $('workers').textContent = s.worker_threads;

    const serversHtml = (s.servers || []).map((srv) => {{
      const dot = srv.status === 'Running' ? 'dot-ok' : (srv.status === 'Stopped' ? 'dot-err' : 'dot-warn');
      return `<div class="srv-pill"><span class="dot ${{dot}}"></span><strong>${{esc(srv.name)}}</strong><span class="muted">${{esc(srv.listen_addr)}}</span><span class="tag">${{esc(srv.status)}}</span></div>`;
    }}).join('');
    if (serversHtml !== lastServersHtml) {{
      $('servers').innerHTML = serversHtml;
      lastServersHtml = serversHtml;
    }}

    if (s.process) {{
      $('proc-rss').textContent = s.process.rss_bytes != null ? fmtBytes(s.process.rss_bytes) : 'N/A';
      $('proc-fds').textContent = s.process.open_fds != null
        ? (s.process.fd_limit != null ? `${{s.process.open_fds}} / ${{s.process.fd_limit}}` : String(s.process.open_fds))
        : 'N/A';
      const fdHigh = s.process.open_fds != null && s.process.fd_limit && (s.process.open_fds / s.process.fd_limit) > 0.8;
      $('proc-fds-pill').classList.toggle('warn', Boolean(fdHigh));
    }}
    if (s.security) {{
      const secState = s.security.auto_ban_enabled ? 'On' : 'Off';
      $('sec-summary').textContent = `${{secState}} · ${{s.security.active_bans}} banned · ${{s.security.banned_rejections}} blocked`;
      $('sec-pill').classList.toggle('warn', s.security.active_bans > 0);
    }}
    const certsHtml = (s.certificates || []).map((cert) => {{
      let cls = '';
      let txt = 'Loaded';
      if (cert.days_remaining != null) {{
        if (cert.days_remaining <= 0) {{ cls = ' err'; txt = 'Expired'; }}
        else if (cert.days_remaining < 3) {{ cls = ' err'; txt = `${{cert.days_remaining}}d left`; }}
        else if (cert.days_remaining < 14) {{ cls = ' warn'; txt = `${{cert.days_remaining}}d left`; }}
        else {{ txt = `${{cert.days_remaining}}d left`; }}
      }}
      return `<div class="health-pill${{cls}}" title="${{esc(cert.path)}}">${{esc(cert.protocol)}} Cert <strong>${{esc(txt)}}</strong></div>`;
    }}).join('');
    if (certsHtml !== lastCertsHtml) {{
      $('cert-pills').innerHTML = certsHtml;
      lastCertsHtml = certsHtml;
    }}

    $('total-conns').textContent = s.total_active_connections;
    $('kpi-tuic-conns').textContent = s.tuic.active_connections;
    $('kpi-trojan-conns').textContent = s.trojan.active_connections;
    $('tx-bps').textContent = `${{fmtBytes(s.tx_bps)}}/s`;
    $('rx-bps').textContent = `${{fmtBytes(s.rx_bps)}}/s`;
    $('total-bytes').textContent = fmtBytes(s.total_bytes_tx + s.total_bytes_rx);
    $('total-tx').textContent = fmtBytes(s.total_bytes_tx);
    $('total-rx').textContent = fmtBytes(s.total_bytes_rx);
    $('total-relays').textContent = s.total_active_relays;
    $('total-udp').textContent = s.total_active_udp_sessions;

    const tuicPct = s.tuic.max_connections ? Math.min(100, (s.tuic.active_connections / s.tuic.max_connections) * 100) : 0;
    $('tuic-slot-label').textContent = `${{s.tuic.active_connections}} / ${{s.tuic.max_connections}}`;
    $('tuic-slot-bar').style.width = `${{tuicPct.toFixed(1)}}%`;
    $('tuic-total-conns').textContent = s.tuic.total_connections;
    $('tuic-hs-fail').textContent = s.tuic.handshake_failures;
    $('tuic-auth').textContent = `${{s.tuic.auth_successes}} / ${{s.tuic.auth_failures}}`;
    $('tuic-tcp').textContent = `${{s.tuic.active_tcp_relays}} / ${{s.tuic.total_tcp_relays}} / ${{s.tuic.tcp_dial_failures}}`;
    $('tuic-udp-sess').textContent = `${{s.tuic.active_udp_sessions}} / ${{s.tuic.total_udp_sessions}}`;
    $('tuic-udp-pkt').textContent = `${{s.tuic.udp_packets_tx}} / ${{s.tuic.udp_packets_rx}}`;
    $('tuic-traffic').textContent = `${{fmtBytes(s.tuic.bytes_tx)}} / ${{fmtBytes(s.tuic.bytes_rx)}}`;

    const trojanPct = s.trojan.max_connections ? Math.min(100, (s.trojan.active_connections / s.trojan.max_connections) * 100) : 0;
    $('trojan-slot-label').textContent = `${{s.trojan.active_connections}} / ${{s.trojan.max_connections}}`;
    $('trojan-slot-bar').style.width = `${{trojanPct.toFixed(1)}}%`;
    $('trojan-total-conns').textContent = s.trojan.total_connections;
    $('trojan-hs-fail').textContent = s.trojan.tls_handshake_failures;
    $('trojan-auth-ok').textContent = s.trojan.auth_successes;
    $('trojan-fallbacks').textContent = `${{s.trojan.plaintext_fallbacks}} / ${{s.trojan.tls_fallbacks}}`;
    $('trojan-tcp').textContent = `${{s.trojan.active_tcp_relays}} / ${{s.trojan.total_tcp_relays}} / ${{s.trojan.tcp_dial_failures}}`;
    $('trojan-udp-sess').textContent = `${{s.trojan.active_udp_sessions}} / ${{s.trojan.total_udp_sessions}}`;
    $('trojan-traffic').textContent = `${{fmtBytes(s.trojan.bytes_tx)}} / ${{fmtBytes(s.trojan.bytes_rx)}}`;

    updateTabCounts(s);
    if (!paused) renderConnections();
  }};

  const redrawCharts = () => {{
    const txColor = cssVar('--chart-tx', '#38bdf8');
    const rxColor = cssVar('--chart-rx', '#34d399');
    const relayColor = cssVar('--chart-relay', '#fbbf24');
    renderChart({{
      key: 'bw',
      svgId: 'chart-bw',
      seriesA: history.map(p => p.tx_bps),
      seriesB: history.map(p => p.rx_bps),
      labelA: 'TX',
      labelB: 'RX',
      colorA: txColor,
      colorB: rxColor,
      peakId: 'chart-bw-peak',
      curAId: 'chart-bw-cur-a',
      curBId: 'chart-bw-cur-b',
      fmtVal: (v) => `${{fmtBytes(v)}}/s`,
      integerScale: false,
    }});
    renderChart({{
      key: 'conn',
      svgId: 'chart-conn',
      seriesA: history.map(p => p.active_connections),
      seriesB: history.map(p => p.active_relays),
      labelA: 'Conns',
      labelB: 'Relays',
      colorA: txColor,
      colorB: relayColor,
      peakId: 'chart-conn-peak',
      curAId: 'chart-conn-cur-a',
      curBId: 'chart-conn-cur-b',
      fmtVal: (v) => String(v),
      integerScale: true,
    }});
    updateChartIndicators();
  }};

  const pushLiveHistoryPoint = (snap) => {{
    const pt = {{
      timestamp_secs: Math.floor(Date.now() / 1000),
      uptime_secs: snap.uptime_secs,
      active_connections: snap.total_active_connections,
      active_relays: snap.total_active_relays,
      active_udp_sessions: snap.total_active_udp_sessions,
      tx_bps: snap.tx_bps,
      rx_bps: snap.rx_bps,
      _n: 1,
      _txSum: snap.tx_bps,
      _rxSum: snap.rx_bps,
    }};
    const bucket = Math.max(1, activeBucketSecs);
    if (bucket > 1 && history.length > 0) {{
      const last = history[history.length - 1];
      if (Math.floor(last.uptime_secs / bucket) === Math.floor(pt.uptime_secs / bucket)) {{
        const n = (last._n || 1) + 1;
        const txSum = (last._txSum ?? last.tx_bps) + pt.tx_bps;
        const rxSum = (last._rxSum ?? last.rx_bps) + pt.rx_bps;
        last.timestamp_secs = pt.timestamp_secs;
        last.uptime_secs = pt.uptime_secs;
        last.active_connections = Math.max(last.active_connections, pt.active_connections);
        last.active_relays = Math.max(last.active_relays, pt.active_relays);
        last.active_udp_sessions = Math.max(last.active_udp_sessions, pt.active_udp_sessions);
        last.tx_bps = Math.round(txSum / n);
        last.rx_bps = Math.round(rxSum / n);
        last._n = n;
        last._txSum = txSum;
        last._rxSum = rxSum;
      }} else {{
        history.push(pt);
      }}
    }} else {{
      history.push(pt);
    }}
    const cutoff = pt.uptime_secs - activeWindowSecs;
    while (history.length > 1 && history[0].uptime_secs < cutoff) {{
      history.shift();
    }}
  }};

  const themeSelect = $('theme-select');
  const densityBtn = $('density-btn');
  const syncThemeControls = () => {{
    const currentTheme = document.documentElement.getAttribute('data-theme') || 'midnight';
    themeSelect.value = currentTheme;
    const isCompact = document.documentElement.getAttribute('data-density') === 'compact';
    densityBtn.textContent = isCompact ? 'Comfortable' : 'Compact';
  }};
  syncThemeControls();

  themeSelect.addEventListener('change', () => {{
    const next = themeSelect.value;
    document.documentElement.setAttribute('data-theme', next);
    try {{ localStorage.setItem('iway-monitor-theme', next); }} catch (_) {{}}
    redrawCharts();
  }});
  densityBtn.addEventListener('click', () => {{
    const isCompact = document.documentElement.getAttribute('data-density') === 'compact';
    const next = isCompact ? 'comfortable' : 'compact';
    document.documentElement.setAttribute('data-density', next);
    try {{ localStorage.setItem('iway-monitor-density', next); }} catch (_) {{}}
    syncThemeControls();
  }});

  const es = new EventSource('/api/events');
  es.addEventListener('init', (ev) => {{
    const payload = JSON.parse(ev.data);
    if (!history.length && Array.isArray(payload.history)) {{
      history = payload.history;
    }}
    applySnapshot(payload.snapshot);
    redrawCharts();
    loadHistory(activeRange);
  }});
  es.addEventListener('tick', (ev) => {{
    const snap = JSON.parse(ev.data);
    pushLiveHistoryPoint(snap);
    applySnapshot(snap);
    redrawCharts();
  }});
  es.onopen = () => {{
    $('sse-state').classList.remove('reconnecting');
    $('sse-dot').className = 'dot dot-ok';
    $('sse-text').textContent = 'Live';
  }};
  es.onerror = () => {{
    $('sse-state').classList.add('reconnecting');
    $('sse-dot').className = 'dot dot-warn';
    $('sse-text').textContent = 'Reconnecting…';
  }};
}})();
</script>
</body>
</html>"##,
        default_theme = safe_theme,
        version = escape_html(s.version),
        git_commit = escape_html(s.git_commit),
        git_commit_full = escape_html(s.git_commit_full),
        uptime = format_uptime(s.uptime_secs),
        workers = s.worker_threads,
        server_badges = server_badges,
        total_conns = s.total_active_connections,
        tuic_conns = s.tuic.active_connections,
        trojan_conns = s.trojan.active_connections,
        tx_bps = format_bytes(s.tx_bps),
        rx_bps = format_bytes(s.rx_bps),
        total_bytes = format_bytes(s.total_bytes_tx.saturating_add(s.total_bytes_rx)),
        total_tx = format_bytes(s.total_bytes_tx),
        total_rx = format_bytes(s.total_bytes_rx),
        total_relays = s.total_active_relays,
        total_udp = s.total_active_udp_sessions,
        tuic_max = s.tuic.max_connections,
        tuic_total_conns = s.tuic.total_connections,
        tuic_hs_fail = s.tuic.handshake_failures,
        tuic_auth_ok = s.tuic.auth_successes,
        tuic_auth_fail = s.tuic.auth_failures,
        tuic_tcp_act = s.tuic.active_tcp_relays,
        tuic_tcp_tot = s.tuic.total_tcp_relays,
        tuic_tcp_fail = s.tuic.tcp_dial_failures,
        tuic_udp_act = s.tuic.active_udp_sessions,
        tuic_udp_tot = s.tuic.total_udp_sessions,
        tuic_udp_tx = s.tuic.udp_packets_tx,
        tuic_udp_rx = s.tuic.udp_packets_rx,
        tuic_tx = format_bytes(s.tuic.bytes_tx),
        tuic_rx = format_bytes(s.tuic.bytes_rx),
        trojan_max = s.trojan.max_connections,
        trojan_total_conns = s.trojan.total_connections,
        trojan_hs_fail = s.trojan.tls_handshake_failures,
        trojan_auth_ok = s.trojan.auth_successes,
        trojan_fb_plain = s.trojan.plaintext_fallbacks,
        trojan_fb_tls = s.trojan.tls_fallbacks,
        trojan_tcp_act = s.trojan.active_tcp_relays,
        trojan_tcp_tot = s.trojan.total_tcp_relays,
        trojan_tcp_fail = s.trojan.tcp_dial_failures,
        trojan_udp_act = s.trojan.active_udp_sessions,
        trojan_udp_tot = s.trojan.total_udp_sessions,
        trojan_tx = format_bytes(s.trojan.bytes_tx),
        trojan_rx = format_bytes(s.trojan.bytes_rx),
        outgoing_cnt = s.outgoing_connections.len(),
        incoming_cnt = s.incoming_connections.len(),
        closed_cnt = s.recent_closed.len(),
        clients_cnt = s.clients.len(),
        events_cnt = s.recent_client_events.len(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metrics::ClientEventKind;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    #[test]
    fn verifies_bearer_and_basic_authorization() {
        let secret = b"top-secret";
        assert!(verify_authorization_header("Bearer top-secret", secret));
        assert!(!verify_authorization_header("Bearer wrong", secret));
        // base64("admin:top-secret") == "YWRtaW46dG9wLXNlY3JldA=="
        assert!(verify_authorization_header(
            "Basic YWRtaW46dG9wLXNlY3JldA==",
            secret
        ));
        assert!(!verify_authorization_header(
            "Basic YWRtaW46d3Jvbmc=",
            secret
        ));
    }

    #[test]
    fn dashboard_html_escapes_and_renders_metrics() {
        let metrics = ServerMetrics::new();
        metrics.register_server("TUIC <v5>", "[::]:443", "Running");
        metrics.record_client_event(
            "Trojan",
            ClientEventKind::AuthFailed,
            "203.0.113.42:54321".parse().unwrap(),
            "Invalid Trojan password hash",
        );
        let html = render_dashboard_html(&metrics.snapshot(), "nord");
        assert!(html.contains("iWay Runtime Monitor"));
        assert!(html.contains("TUIC &lt;v5&gt;"));
        assert!(html.contains("/api/events"));
        assert!(html.contains("data-theme=\"nord\""));
        assert!(html.contains("id=\"theme-select\""));
        assert!(html.contains("id=\"density-btn\""));
        assert!(html.contains("id=\"tab-clients\""));
        assert!(html.contains("id=\"tab-events\""));
        assert!(html.contains("id=\"failures-only-btn\""));
        assert!(html.contains("id=\"hold-pill\""));
        assert!(html.contains("id=\"conn-table\""));
        assert!(html.contains("id=\"bw-crosshair\""));
        assert!(html.contains("id=\"conn-crosshair\""));
        assert!(html.contains("id=\"bw-tip\""));
        assert!(html.contains("id=\"conn-tip\""));
        assert!(html.contains("data-range=\"24h\""));
        assert!(html.contains("data-range=\"7d\""));
        assert!(html.contains("id=\"export-csv-btn\""));
        assert!(html.contains("id=\"export-json-btn\""));
        assert!(html.contains("id=\"health-strip\""));
        assert!(html.contains("/api/history?range="));
    }

    #[tokio::test]
    async fn monitor_server_serves_dashboard_status_and_enforces_auth() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let metrics = Arc::new(ServerMetrics::new());
        metrics.register_server("TUIC v5", "[::]:443", "Running");
        let _incoming =
            metrics.track_incoming("TUIC v5", "192.0.2.55:50000".parse().unwrap(), "Active");
        let _outgoing = metrics.track_outgoing(
            "TUIC TCP",
            "192.0.2.55:50000",
            "example.com:443",
            "Relaying",
            Some(_incoming.entry()),
        );
        metrics.record_client_connection("198.51.100.99".parse().unwrap(), "TUIC v5");
        metrics.record_client_event(
            "TUIC v5",
            ClientEventKind::AuthFailed,
            "198.51.100.99:40001".parse().unwrap(),
            "Invalid authentication token",
        );
        metrics.record_client_event(
            "Trojan",
            ClientEventKind::HandshakeFailed,
            "198.51.100.99:40002".parse().unwrap(),
            "TLS handshake timed out",
        );
        let (tx, _rx) = broadcast::channel(8);
        let state = MonitorState {
            metrics: Arc::clone(&metrics),
            tx,
            auth_token: Some(Arc::new(SecretBytes::from_slice(b"secret123"))),
            auth_rate: Arc::new(DashMap::new()),
            sse_slots: Arc::new(Semaphore::new(4)),
            default_theme: Arc::from("midnight"),
        };

        let shutdown = CancellationToken::new();
        let server_shutdown = shutdown.clone();
        let server_task = tokio::spawn(async move {
            axum::serve(listener, build_router(state))
                .with_graceful_shutdown(async move {
                    server_shutdown.cancelled().await;
                })
                .await
                .unwrap();
        });

        // Unauthenticated request should receive 401
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"GET /api/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut unauth_resp = String::new();
        tokio::time::timeout(
            Duration::from_secs(2),
            stream.read_to_string(&mut unauth_resp),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(unauth_resp.starts_with("HTTP/1.1 401"));
        assert!(
            unauth_resp
                .to_ascii_lowercase()
                .contains("www-authenticate: basic")
        );

        // Authenticated request to /healthz should return 200 OK
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(
                b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret123\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        let mut health_resp = String::new();
        tokio::time::timeout(
            Duration::from_secs(2),
            stream.read_to_string(&mut health_resp),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(health_resp.starts_with("HTTP/1.1 200"));
        assert!(health_resp.contains("\"status\":\"ok\""));

        // Authenticated request to /api/status should return 200 JSON
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(
                b"GET /api/status HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret123\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        let mut ok_resp = String::new();
        tokio::time::timeout(Duration::from_secs(2), stream.read_to_string(&mut ok_resp))
            .await
            .unwrap()
            .unwrap();
        assert!(ok_resp.starts_with("HTTP/1.1 200"));
        assert!(ok_resp.contains("\"TUIC v5\""));
        assert!(ok_resp.contains("192.0.2.55:50000"));
        assert!(ok_resp.contains("example.com:443"));
        assert!(ok_resp.contains("\"clients\""));
        assert!(ok_resp.contains("\"recent_client_events\""));
        assert!(ok_resp.contains("198.51.100.99"));
        assert!(ok_resp.contains("Invalid authentication token"));
        assert!(ok_resp.contains("TLS handshake timed out"));

        // Authenticated request to /api/history?range=24h should return 200 JSON
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(
                b"GET /api/history?range=24h HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret123\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        let mut hist_resp = String::new();
        tokio::time::timeout(
            Duration::from_secs(2),
            stream.read_to_string(&mut hist_resp),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(hist_resp.starts_with("HTTP/1.1 200"));
        assert!(hist_resp.contains("\"range\":\"24h\""));
        assert!(hist_resp.contains("\"window_secs\":86400"));

        // Authenticated POST /api/security/ban and /unban should manage IP bans
        let ban_body = r#"{"ip":"198.51.100.99","duration_secs":600}"#;
        let ban_req = format!(
            "POST /api/security/ban HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret123\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            ban_body.len(),
            ban_body
        );
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(ban_req.as_bytes()).await.unwrap();
        let mut ban_resp = String::new();
        tokio::time::timeout(Duration::from_secs(2), stream.read_to_string(&mut ban_resp))
            .await
            .unwrap()
            .unwrap();
        assert!(ban_resp.starts_with("HTTP/1.1 200"));
        assert!(metrics.is_ip_banned("198.51.100.99".parse().unwrap()));

        let unban_body = r#"{"ip":"198.51.100.99"}"#;
        let unban_req = format!(
            "POST /api/security/unban HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret123\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            unban_body.len(),
            unban_body
        );
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(unban_req.as_bytes()).await.unwrap();
        let mut unban_resp = String::new();
        tokio::time::timeout(
            Duration::from_secs(2),
            stream.read_to_string(&mut unban_resp),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(unban_resp.starts_with("HTTP/1.1 200"));
        assert!(!metrics.is_ip_banned("198.51.100.99".parse().unwrap()));

        // Authenticated request to / should render HTML dashboard
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(
                b"GET / HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret123\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        let mut html_resp = String::new();
        tokio::time::timeout(
            Duration::from_secs(2),
            stream.read_to_string(&mut html_resp),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(html_resp.starts_with("HTTP/1.1 200"));
        assert!(html_resp.contains("iWay Runtime Monitor"));

        shutdown.cancel();
        tokio::time::timeout(Duration::from_secs(2), server_task)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn monitor_auth_rate_limits_repeated_failures() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let metrics = Arc::new(ServerMetrics::new());
        let (tx, _rx) = broadcast::channel(4);
        let state = MonitorState {
            metrics,
            tx,
            auth_token: Some(Arc::new(SecretBytes::from_slice(b"real-secret"))),
            auth_rate: Arc::new(DashMap::new()),
            sse_slots: Arc::new(Semaphore::new(4)),
            default_theme: Arc::from("midnight"),
        };

        let shutdown = CancellationToken::new();
        let server_shutdown = shutdown.clone();
        let server_task = tokio::spawn(async move {
            axum::serve(
                listener,
                build_router(state).into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async move {
                server_shutdown.cancelled().await;
            })
            .await
            .unwrap();
        });

        for _ in 0..MONITOR_AUTH_MAX_FAILURES {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            stream
                .write_all(
                    b"GET /api/status HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer wrong\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
            let mut resp = String::new();
            tokio::time::timeout(Duration::from_secs(2), stream.read_to_string(&mut resp))
                .await
                .unwrap()
                .unwrap();
            assert!(resp.starts_with("HTTP/1.1 401"));
        }

        // Next attempt should be rate-limited with 429 Too Many Requests
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(
                b"GET /api/status HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer real-secret\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        let mut resp = String::new();
        tokio::time::timeout(Duration::from_secs(2), stream.read_to_string(&mut resp))
            .await
            .unwrap()
            .unwrap();
        assert!(resp.starts_with("HTTP/1.1 429"));
        assert!(resp.to_ascii_lowercase().contains("retry-after:"));

        shutdown.cancel();
        tokio::time::timeout(Duration::from_secs(2), server_task)
            .await
            .unwrap()
            .unwrap();
    }
}
