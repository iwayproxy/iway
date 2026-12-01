use std::convert::Infallible;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Error, Result, bail};
use async_trait::async_trait;
use axum::Router;
use axum::extract::{Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Json, Response};
use axum::routing::get;
use serde::Serialize;
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, broadcast, watch::Receiver};
use tokio::task::JoinHandle;
use tokio_stream::StreamExt as _;
use tokio_stream::wrappers::BroadcastStream;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::authenticate::tuic::SecretBytes;
use crate::metrics::{MetricsSnapshot, ServerMetrics};

use super::{Server, ServerStatus};

#[derive(Clone)]
struct MonitorState {
    metrics: Arc<ServerMetrics>,
    tx: broadcast::Sender<String>,
    auth_token: Option<Arc<SecretBytes>>,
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
            sse_slots: Arc::new(Semaphore::new(self.max_clients.max(1))),
            default_theme: Arc::clone(&self.default_theme),
        };

        // Prime the history buffer with an initial sample so the page renders populated immediately.
        self.metrics.sample();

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
                        let snapshot = sampler_metrics.sample();
                        if tx.receiver_count() > 0
                            && let Ok(json) = serde_json::to_string(&snapshot)
                        {
                            let _ = tx.send(json);
                        }
                    }
                }
            }
        }));

        let app = build_router(state);
        let shutdown = self.shutdown.clone();
        let mut shutdown_rx = self.shutdown_rx.take();

        self.server_task = Some(tokio::spawn(async move {
            axum::serve(listener, app)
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
        .route("/api/events", get(api_events))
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
        let authorized = request
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|header_val| verify_authorization_header(header_val, expected));

        if !authorized {
            let mut resp = (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
            resp.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Basic realm=\"iWay Monitor\""),
            );
            apply_security_headers(resp.headers_mut());
            return resp;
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
  .charts {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(340px,1fr)); gap:14px; }}
  .chart-head {{ display:flex; justify-content:space-between; align-items:center; margin-bottom:10px; font-size:0.9rem; }}
  .legend {{ display:flex; gap:12px; font-size:0.78rem; color:var(--muted); }}
  .legend span {{ display:inline-flex; align-items:center; gap:5px; }}
  svg.spark {{ width:100%; height:140px; display:block; background:var(--surface); border-radius:var(--radius-ctrl); border:1px solid var(--border-soft); }}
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
  .table-wrap {{ overflow-x:auto; }}
  table.conn {{ width:100%; border-collapse:collapse; font-size:0.83rem; font-variant-numeric:tabular-nums; }}
  table.conn th {{
    text-align:left; font-size:0.74rem; text-transform:uppercase; letter-spacing:0.05em;
    color:var(--muted); padding:8px 10px; border-bottom:1px solid var(--border); white-space:nowrap;
  }}
  table.conn td {{ padding:8px 10px; border-bottom:1px solid var(--border-soft); vertical-align:middle; }}
  table.conn tr:hover td {{ background:var(--surface-hover); }}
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

  <section class="charts">
    <div class="card">
      <div class="chart-head">
        <strong>Throughput History (5m)</strong>
        <div class="legend">
          <span><i class="dot" style="background:var(--chart-tx)"></i>TX</span>
          <span><i class="dot" style="background:var(--chart-rx)"></i>RX</span>
          <span class="muted" id="chart-bw-peak">Peak: 0 B/s</span>
        </div>
      </div>
      <svg class="spark" id="chart-bw" viewBox="0 0 600 140" preserveAspectRatio="none"></svg>
    </div>
    <div class="card">
      <div class="chart-head">
        <strong>Active Connections &amp; Relays (5m)</strong>
        <div class="legend">
          <span><i class="dot" style="background:var(--chart-tx)"></i>Conns</span>
          <span><i class="dot" style="background:var(--chart-relay)"></i>Relays</span>
          <span class="muted" id="chart-conn-peak">Peak: 0</span>
        </div>
      </div>
      <svg class="spark" id="chart-conn" viewBox="0 0 600 140" preserveAspectRatio="none"></svg>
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

  <section class="card">
    <div class="conn-head">
      <div class="tabs">
        <button class="tab-btn active" data-tab="outgoing" id="tab-outgoing">Outgoing <span class="tab-count" id="cnt-outgoing">{outgoing_cnt}</span></button>
        <button class="tab-btn" data-tab="incoming" id="tab-incoming">Incoming <span class="tab-count" id="cnt-incoming">{incoming_cnt}</span></button>
        <button class="tab-btn" data-tab="closed" id="tab-closed">Recent Closed <span class="tab-count" id="cnt-closed">{closed_cnt}</span></button>
      </div>
      <div class="controls">
        <input type="search" class="search-box" id="conn-filter" placeholder="Filter IP, target, protocol, state…">
        <button class="ctrl-btn" id="pause-btn">Pause</button>
      </div>
    </div>
    <div class="table-wrap">
      <table class="conn">
        <thead id="conn-thead"></thead>
        <tbody id="conn-tbody">
          <tr><td class="empty" colspan="8">Waiting for live connection telemetry…</td></tr>
        </tbody>
      </table>
    </div>
  </section>
</div>
<script>
(() => {{
  const MAX_POINTS = 300;
  let history = [];
  let latestSnap = null;
  let activeTab = 'outgoing';
  let paused = false;

  const $ = (id) => document.getElementById(id);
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
  const esc = (str) => String(str).replace(/[&<>"']/g, (c) => ({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[c]));

  const statePill = (st) => {{
    const low = String(st || '').toLowerCase();
    let cls = 'pill-info';
    if (low === 'active' || low === 'relaying' || low === 'closed') cls = 'pill-ok';
    else if (low.includes('fail')) cls = 'pill-err';
    else if (low.includes('connect') || low.includes('handshak') || low.includes('auth')) cls = 'pill-warn';
    return `<span class="pill ${{cls}}">${{esc(st)}}</span>`;
  }};

  const renderConnections = () => {{
    if (!latestSnap) return;
    const incoming = latestSnap.incoming_connections || [];
    const outgoing = latestSnap.outgoing_connections || [];
    const closed = latestSnap.recent_closed || [];

    $('cnt-incoming').textContent = incoming.length;
    $('cnt-outgoing').textContent = outgoing.length;
    $('cnt-closed').textContent = closed.length;

    const q = ($('conn-filter').value || '').trim().toLowerCase();
    const thead = $('conn-thead');
    const tbody = $('conn-tbody');

    if (activeTab === 'incoming') {{
      thead.innerHTML = '<tr><th>ID</th><th>Protocol</th><th>Client Address</th><th>State</th><th class="num">Streams</th><th class="num">↑ TX</th><th class="num">↓ RX</th><th class="num">Duration</th></tr>';
      const rows = incoming.filter((c) => !q || `${{c.id}} ${{c.protocol}} ${{c.peer_addr}} ${{c.state}}`.toLowerCase().includes(q));
      tbody.innerHTML = rows.length ? rows.map((c) =>
        `<tr>` +
        `<td class="mono muted">#${{c.id}}</td>` +
        `<td><span class="tag">${{esc(c.protocol)}}</span></td>` +
        `<td class="mono">${{esc(c.peer_addr)}}</td>` +
        `<td>${{statePill(c.state)}}</td>` +
        `<td class="num">${{c.active_streams}}</td>` +
        `<td class="num c-cyan">${{fmtBytes(c.bytes_tx)}}</td>` +
        `<td class="num c-green">${{fmtBytes(c.bytes_rx)}}</td>` +
        `<td class="num muted">${{fmtUptime(c.duration_secs)}}</td>` +
        `</tr>`
      ).join('') : '<tr><td class="empty" colspan="8">No matching active incoming connections</td></tr>';
    }} else if (activeTab === 'outgoing') {{
      thead.innerHTML = '<tr><th>ID</th><th>Type</th><th>Client</th><th>Target</th><th>Resolved Upstream</th><th>State</th><th class="num">↑ TX / ↓ RX</th><th class="num">Duration</th></tr>';
      const rows = outgoing.filter((c) => !q || `${{c.id}} ${{c.incoming_id || ''}} ${{c.protocol}} ${{c.client_addr}} ${{c.target}} ${{c.resolved_addr || ''}} ${{c.state}}`.toLowerCase().includes(q));
      tbody.innerHTML = rows.length ? rows.map((c) =>
        `<tr>` +
        `<td class="mono muted">#${{c.id}}${{c.incoming_id ? ` <span title="Incoming #${{c.incoming_id}}">(&larr;#${{c.incoming_id}})</span>` : ''}}</td>` +
        `<td><span class="tag">${{esc(c.protocol)}}</span></td>` +
        `<td class="mono">${{esc(c.client_addr)}}</td>` +
        `<td class="mono">${{esc(c.target)}}</td>` +
        `<td class="mono muted">${{c.resolved_addr ? esc(c.resolved_addr) : '—'}}</td>` +
        `<td>${{statePill(c.state)}}</td>` +
        `<td class="num"><span class="c-cyan">${{fmtBytes(c.bytes_tx)}}</span> / <span class="c-green">${{fmtBytes(c.bytes_rx)}}</span></td>` +
        `<td class="num muted">${{fmtUptime(c.duration_secs)}}</td>` +
        `</tr>`
      ).join('') : '<tr><td class="empty" colspan="8">No matching active outgoing connections</td></tr>';
    }} else {{
      thead.innerHTML = '<tr><th>ID</th><th>Type</th><th>Client</th><th>Target</th><th>Resolved Upstream</th><th>Outcome</th><th class="num">↑ TX / ↓ RX</th><th class="num">Duration</th></tr>';
      const rows = closed.filter((c) => !q || `${{c.id}} ${{c.protocol}} ${{c.client_addr}} ${{c.target}} ${{c.resolved_addr || ''}} ${{c.outcome}}`.toLowerCase().includes(q));
      tbody.innerHTML = rows.length ? rows.map((c) =>
        `<tr>` +
        `<td class="mono muted">#${{c.id}}</td>` +
        `<td><span class="tag">${{esc(c.protocol)}}</span></td>` +
        `<td class="mono">${{esc(c.client_addr)}}</td>` +
        `<td class="mono">${{esc(c.target)}}</td>` +
        `<td class="mono muted">${{c.resolved_addr ? esc(c.resolved_addr) : '—'}}</td>` +
        `<td>${{statePill(c.outcome)}}</td>` +
        `<td class="num"><span class="c-cyan">${{fmtBytes(c.bytes_tx)}}</span> / <span class="c-green">${{fmtBytes(c.bytes_rx)}}</span></td>` +
        `<td class="num muted">${{fmtDurationMs(c.duration_ms)}}</td>` +
        `</tr>`
      ).join('') : '<tr><td class="empty" colspan="8">No matching recent closed connections</td></tr>';
    }}
  }};

  document.querySelectorAll('.tab-btn').forEach((btn) => {{
    btn.addEventListener('click', () => {{
      activeTab = btn.dataset.tab;
      document.querySelectorAll('.tab-btn').forEach((b) => b.classList.toggle('active', b === btn));
      renderConnections();
    }});
  }});
  $('conn-filter').addEventListener('input', renderConnections);
  $('pause-btn').addEventListener('click', () => {{
    paused = !paused;
    $('pause-btn').textContent = paused ? 'Resume' : 'Pause';
    $('pause-btn').classList.toggle('paused', paused);
    if (!paused) renderConnections();
  }});

  const cssVar = (name, fallback) =>
    getComputedStyle(document.documentElement).getPropertyValue(name).trim() || fallback;

  const renderChart = (svgId, seriesA, seriesB, colorA, colorB, peakId, fmtPeak) => {{
    const svg = $(svgId);
    const n = Math.max(seriesA.length, 2);
    const maxVal = Math.max(1, ...seriesA, ...seriesB);
    $(peakId).textContent = `Peak: ${{fmtPeak(maxVal)}}`;
    const toPath = (arr) => arr.map((v, i) => {{
      const x = (i / (n - 1)) * 600;
      const y = 132 - (v / maxVal) * 120;
      return `${{i === 0 ? 'M' : 'L'}}${{x.toFixed(1)}},${{y.toFixed(1)}}`;
    }}).join(' ');
    const pA = seriesA.length ? toPath(seriesA) : '';
    const pB = seriesB.length ? toPath(seriesB) : '';
    const gridColor = cssVar('--chart-grid', '#182542');
    svg.innerHTML =
      `<line x1="0" y1="72" x2="600" y2="72" stroke="${{gridColor}}" stroke-dasharray="4 4"/>` +
      (pB ? `<path d="${{pB}}" fill="none" stroke="${{colorB}}" stroke-width="2"/>` : '') +
      (pA ? `<path d="${{pA}}" fill="none" stroke="${{colorA}}" stroke-width="2"/>` : '');
  }};

  const applySnapshot = (s) => {{
    latestSnap = s;
    $('version').textContent = `v${{s.version}}`;
    $('commit').textContent = s.git_commit;
    $('commit').title = s.git_commit_full || s.git_commit;
    $('uptime').textContent = fmtUptime(s.uptime_secs);
    $('workers').textContent = s.worker_threads;

    $('servers').innerHTML = (s.servers || []).map((srv) => {{
      const dot = srv.status === 'Running' ? 'dot-ok' : (srv.status === 'Stopped' ? 'dot-err' : 'dot-warn');
      return `<div class="srv-pill"><span class="dot ${{dot}}"></span><strong>${{esc(srv.name)}}</strong><span class="muted">${{esc(srv.listen_addr)}}</span><span class="tag">${{esc(srv.status)}}</span></div>`;
    }}).join('');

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

    if (!paused) renderConnections();
  }};

  const redrawCharts = () => {{
    const txColor = cssVar('--chart-tx', '#38bdf8');
    const rxColor = cssVar('--chart-rx', '#34d399');
    const relayColor = cssVar('--chart-relay', '#fbbf24');
    renderChart('chart-bw', history.map(p => p.tx_bps), history.map(p => p.rx_bps), txColor, rxColor, 'chart-bw-peak', (v) => `${{fmtBytes(v)}}/s`);
    renderChart('chart-conn', history.map(p => p.active_connections), history.map(p => p.active_relays), txColor, relayColor, 'chart-conn-peak', (v) => String(v));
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
    history = (payload.history || []).slice(-MAX_POINTS);
    applySnapshot(payload.snapshot);
    redrawCharts();
  }});
  es.addEventListener('tick', (ev) => {{
    const snap = JSON.parse(ev.data);
    history.push({{
      uptime_secs: snap.uptime_secs,
      active_connections: snap.total_active_connections,
      active_relays: snap.total_active_relays,
      active_udp_sessions: snap.total_active_udp_sessions,
      tx_bps: snap.tx_bps,
      rx_bps: snap.rx_bps,
    }});
    if (history.length > MAX_POINTS) history.shift();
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
    )
}

#[cfg(test)]
mod tests {
    use super::*;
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
        let html = render_dashboard_html(&metrics.snapshot(), "nord");
        assert!(html.contains("iWay Runtime Monitor"));
        assert!(html.contains("TUIC &lt;v5&gt;"));
        assert!(html.contains("/api/events"));
        assert!(html.contains("data-theme=\"nord\""));
        assert!(html.contains("id=\"theme-select\""));
        assert!(html.contains("id=\"density-btn\""));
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
        let (tx, _rx) = broadcast::channel(8);
        let state = MonitorState {
            metrics: Arc::clone(&metrics),
            tx,
            auth_token: Some(Arc::new(SecretBytes::from_slice(b"secret123"))),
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
}
