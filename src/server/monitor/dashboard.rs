use std::fmt::Write as _;

use crate::metrics::MetricsSnapshot;

const DASHBOARD_CSS: &str = include_str!("dashboard.css");
const DASHBOARD_JS: &str = include_str!("dashboard.js");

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

pub(super) fn render_dashboard_html(s: &MetricsSnapshot, default_theme: &str) -> String {
    let mut server_badges = String::new();
    let mut running_servers = 0usize;
    for srv in &s.servers {
        if srv.status == "Running" {
            running_servers += 1;
        }
        let dot_class = match srv.status.as_str() {
            "Running" => "dot-ok",
            "Stopped" => "dot-err",
            _ => "dot-warn",
        };
        let _ = write!(
            server_badges,
            "<div class=\"srv-pill\"><div class=\"srv-main\"><span class=\"dot {dot_class}\"></span><strong>{}</strong></div><span class=\"srv-addr mono muted\">{}</span><span class=\"tag\">{}</span></div>",
            escape_html(&srv.name),
            escape_html(&srv.listen_addr),
            escape_html(&srv.status),
        );
    }
    if server_badges.is_empty() {
        server_badges.push_str("<div class=\"sys-empty muted\">No active listeners</div>");
    }
    let servers_summary = format!("{running_servers}/{} running", s.servers.len());

    let safe_theme = if crate::config::VALID_MONITOR_THEMES.contains(&default_theme) {
        default_theme
    } else {
        crate::config::DEFAULT_MONITOR_THEME
    };

    format!(
        r##"<!DOCTYPE html><html lang="en" data-theme="{default_theme}" data-density="comfortable"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>iWay Runtime Monitor</title>
<script>
(() => {{ const validThemes = new Set(['midnight', 'obsidian', 'terminal', 'daylight', 'nord', 'mono']); try {{ const savedTheme = localStorage.getItem('iway-monitor-theme');
if (savedTheme && validThemes.has(savedTheme)) {{ document.documentElement.setAttribute('data-theme', savedTheme); }}
const savedDensity = localStorage.getItem('iway-monitor-density'); if (savedDensity === 'compact' || savedDensity === 'comfortable') {{
document.documentElement.setAttribute('data-density', savedDensity); }} }} catch (_) {{}} }})();
</script>
<style>{css}</style>
</head><body><div class="wrap">
<header class="topbar">
  <div class="brand">
    <h1>iWay Runtime Monitor</h1>
    <span class="badge" id="version">v{version}</span>
    <span class="tag mono" id="commit" title="{git_commit_full}">{git_commit}</span>
  </div>
  <div class="topbar-right">
    <div class="runtime-meta">
      <span class="live-pill" id="sse-state"><span class="dot dot-ok" id="sse-dot"></span><span id="sse-text">Live</span></span>
      <span class="meta-item">Up <strong id="uptime">{uptime}</strong></span>
      <span class="meta-item">Workers <strong id="workers">{workers}</strong></span>
    </div>
    <div class="topbar-actions">
      <select class="theme-select" id="theme-select" aria-label="Theme">
        <option value="midnight">Midnight Ops</option>
        <option value="obsidian">Obsidian Minimal</option>
        <option value="terminal">Terminal Console</option>
        <option value="daylight">Daylight Clean</option>
        <option value="nord">Nordic Frost</option>
        <option value="mono">Mono Instrument</option>
      </select>
      <button class="ctrl-btn" id="update-btn" type="button" title="Check GitHub Releases for updates">Check Update</button>
      <button class="ctrl-btn" id="density-btn" type="button" title="Toggle layout density">Compact</button>
    </div>
  </div>
</header>

<section class="kpis">
  <div class="card kpi-card">
    <div class="kpi-top">
      <div class="kpi-label"><svg class="kpi-ico" width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="3" width="10" height="10" rx="2"/><path d="M6 1v2M10 1v2M6 13v2M10 13v2M1 6h2M1 10h2M13 6h2M13 10h2"/></svg>Active Connections</div>
      <div class="kpi-val" id="total-conns">{total_conns}</div>
      <div class="kpi-sub">TUIC <strong id="kpi-tuic-conns">{tuic_conns}</strong> · Trojan <strong id="kpi-trojan-conns">{trojan_conns}</strong></div>
    </div>
    <div class="kpi-viz"><div class="seg-bar" id="kpi-conn-seg" aria-hidden="true"></div></div>
  </div>
  <div class="card kpi-card">
    <div class="kpi-top">
      <div class="kpi-label"><svg class="kpi-ico" width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 13V3m0 0L2.5 5.5M5 3l2.5 2.5M11 3v10m0 0l-2.5-2.5M11 13l2.5-2.5"/></svg>Throughput (Live)</div>
      <div class="kpi-val"><span class="c-cyan" id="tx-bps">{tx_bps}/s</span></div>
      <div class="kpi-sub">↓ RX <strong class="c-green" id="rx-bps">{rx_bps}/s</strong></div>
    </div>
    <div class="kpi-viz"><div class="net-dots" id="kpi-net-dots" aria-hidden="true"></div></div>
  </div>
  <div class="card kpi-card">
    <div class="kpi-top">
      <div class="kpi-label"><svg class="kpi-ico" width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2.5 11.5h11a1 1 0 0 0 1-1v-2a1 1 0 0 0-.2-.6L12 4.5a1 1 0 0 0-.8-.4H4.8a1 1 0 0 0-.8.4L1.7 7.9a1 1 0 0 0-.2.6v2a1 1 0 0 0 1 1z"/><path d="M5 9.5h.01M7.5 9.5h.01M10 9.5h.01"/></svg>Total Transferred</div>
      <div class="kpi-val" id="total-bytes">{total_bytes}</div>
      <div class="kpi-sub">↑ <strong id="total-tx">{total_tx}</strong> · ↓ <strong id="total-rx">{total_rx}</strong></div>
    </div>
    <div class="kpi-viz"><div class="seg-bar" id="kpi-bytes-seg" aria-hidden="true"></div></div>
  </div>
  <div class="card kpi-card">
    <div class="kpi-top">
      <div class="kpi-label"><svg class="kpi-ico" width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="2" y="2.5" width="12" height="8.5" rx="1.5"/><path d="M5.5 13.5h5M8 11v2.5"/></svg>Active Relays &amp; UDP</div>
      <div class="kpi-val" id="total-relays">{total_relays}</div>
      <div class="kpi-sub">UDP Associations <strong id="total-udp">{total_udp}</strong></div>
    </div>
    <div class="kpi-viz"><div class="block-meter" id="kpi-relay-bars" aria-hidden="true"></div></div>
  </div>
</section>

<section class="bento-main">
  <div class="card trends-card">
    <div class="trends-head">
      <div class="charts-bar-meta">
        <h2>Telemetry Trends</h2>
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
    <div class="trends-stack">
      <div class="chart-panel">
        <div class="chart-head">
          <strong>Throughput (<span id="bw-range-lbl">1h</span>)</strong>
          <div class="legend">
            <span><i class="dot" style="background:var(--chart-tx)"></i>TX <strong id="chart-bw-cur-a">{tx_bps}/s</strong></span>
            <span><i class="dot" style="background:var(--chart-rx)"></i>RX <strong id="chart-bw-cur-b">{rx_bps}/s</strong></span>
            <span class="muted" id="chart-bw-peak">Peak: 0 B/s</span>
          </div>
        </div>
        <div class="chart-stage" id="stage-bw">
          <div class="chart-plot" id="plot-bw" data-chart="bw">
            <svg class="spark" id="chart-bw" viewBox="0 0 600 140" preserveAspectRatio="none"></svg>
            <div class="chart-y-axis"><span id="bw-y-max">0 B/s</span><span id="bw-y-mid">0 B/s</span><span>0</span></div>
            <div class="chart-crosshair" id="bw-crosshair"></div>
            <div class="chart-dot" id="bw-dot-b"></div>
            <div class="chart-dot" id="bw-dot-a"></div>
          </div>
          <div class="chart-tip" id="bw-tip"></div>
          <div class="chart-x-axis"><span id="bw-x-start">—</span><span id="bw-x-mid">—</span><span>Now</span></div>
        </div>
      </div>
      <div class="chart-panel">
        <div class="chart-head">
          <strong>Connections &amp; Relays (<span id="conn-range-lbl">1h</span>)</strong>
          <div class="legend">
            <span><i class="dot" style="background:var(--chart-tx)"></i>Conns <strong id="chart-conn-cur-a">{total_conns}</strong></span>
            <span><i class="dot" style="background:var(--chart-relay)"></i>Relays <strong id="chart-conn-cur-b">{total_relays}</strong></span>
            <span class="muted" id="chart-conn-peak">Peak: 0</span>
          </div>
        </div>
        <div class="chart-stage" id="stage-conn">
          <div class="chart-plot" id="plot-conn" data-chart="conn">
            <svg class="spark" id="chart-conn" viewBox="0 0 600 140" preserveAspectRatio="none"></svg>
            <div class="chart-y-axis"><span id="conn-y-max">1</span><span id="conn-y-mid">0</span><span>0</span></div>
            <div class="chart-crosshair" id="conn-crosshair"></div>
            <div class="chart-dot" id="conn-dot-b"></div>
            <div class="chart-dot" id="conn-dot-a"></div>
          </div>
          <div class="chart-tip" id="conn-tip"></div>
          <div class="chart-x-axis"><span id="conn-x-start">—</span><span id="conn-x-mid">—</span><span>Now</span></div>
        </div>
      </div>
    </div>
  </div>

  <aside class="card system-card">
    <div class="sys-section">
      <div class="sys-head">
        <h2>Listeners</h2>
        <span class="muted sys-sub" id="servers-count">{servers_summary}</span>
      </div>
      <div class="servers" id="servers">{server_badges}</div>
    </div>
    <div class="sys-section">
      <div class="sys-head">
        <h2>Runtime &amp; Security</h2>
      </div>
      <div class="health-strip" id="health-strip">
        <div class="health-pill" id="proc-rss-pill"><span class="hp-k">Memory RSS</span><strong id="proc-rss">—</strong></div>
        <div class="health-pill" id="proc-fds-pill"><span class="hp-k">Open FDs</span><strong id="proc-fds">—</strong></div>
        <div class="health-pill health-span" id="dns-pill" title="DNS cache hit rate and entry count"><span class="hp-k">DNS Cache</span><strong id="dns-summary">—</strong></div>
        <div class="health-pill health-span clickable" id="sec-pill" title="Click to view banned clients"><span class="hp-k">Auto-Ban</span><strong id="sec-summary">—</strong></div>
      </div>
    </div>
    <div class="sys-section">
      <div class="sys-head">
        <h2>TLS Certificates</h2>
      </div>
      <div class="cert-list" id="cert-pills"><div class="sys-empty muted">Waiting for certificate telemetry…</div></div>
    </div>
  </aside>
</section>

<section class="protos">
  <div class="card proto-card" id="proto-tuic">
    <div class="proto-title">
      <div class="proto-head-left">
        <h2>TUIC v5</h2>
        <span class="tag proto-badge" id="tuic-state-badge">QUIC</span>
      </div>
      <span class="muted mono proto-sub">QUIC / UDP / TCP</span>
    </div>
    <div class="bar-wrap">
      <div class="bar-meta"><span>Connection Slots</span><span id="tuic-slot-label">{tuic_conns} / {tuic_max}</span></div>
      <div class="bar"><div class="bar-fill" id="tuic-slot-bar"></div></div>
      <div class="dot-matrix" id="tuic-slot-matrix" aria-hidden="true"></div>
    </div>
    <div class="stat-grid">
      <div class="stat-cell"><span class="stat-k">Accepted</span><strong class="stat-v" id="tuic-total-conns">{tuic_total_conns}</strong></div>
      <div class="stat-cell"><span class="stat-k">HS Failures</span><strong class="stat-v" id="tuic-hs-fail">{tuic_hs_fail}</strong></div>
      <div class="stat-cell"><span class="stat-k">Auth (OK / Fail)</span><strong class="stat-v" id="tuic-auth">{tuic_auth_ok} / {tuic_auth_fail}</strong></div>
      <div class="stat-cell"><span class="stat-k">TCP (Act/Tot/Fail)</span><strong class="stat-v" id="tuic-tcp">{tuic_tcp_act} / {tuic_tcp_tot} / {tuic_tcp_fail}</strong></div>
      <div class="stat-cell"><span class="stat-k">UDP Sessions</span><strong class="stat-v" id="tuic-udp-sess">{tuic_udp_act} / {tuic_udp_tot}</strong></div>
      <div class="stat-cell"><span class="stat-k">UDP Pkts (TX/RX)</span><strong class="stat-v" id="tuic-udp-pkt">{tuic_udp_tx} / {tuic_udp_rx}</strong></div>
      <div class="stat-cell span-2"><span class="stat-k">Traffic (↑ TX / ↓ RX)</span><strong class="stat-v" id="tuic-traffic">{tuic_tx} / {tuic_rx}</strong></div>
    </div>
  </div>

  <div class="card proto-card" id="proto-trojan">
    <div class="proto-title">
      <div class="proto-head-left">
        <h2>Trojan</h2>
        <span class="tag proto-badge" id="trojan-state-badge">TLS 1.3</span>
      </div>
      <span class="muted mono proto-sub">TLS 1.3 / Fallback / UDP</span>
    </div>
    <div class="bar-wrap">
      <div class="bar-meta"><span>Connection Slots</span><span id="trojan-slot-label">{trojan_conns} / {trojan_max}</span></div>
      <div class="bar"><div class="bar-fill" id="trojan-slot-bar"></div></div>
      <div class="dot-matrix" id="trojan-slot-matrix" aria-hidden="true"></div>
    </div>
    <div class="stat-grid">
      <div class="stat-cell"><span class="stat-k">Accepted</span><strong class="stat-v" id="trojan-total-conns">{trojan_total_conns}</strong></div>
      <div class="stat-cell"><span class="stat-k">TLS HS Fail</span><strong class="stat-v" id="trojan-hs-fail">{trojan_hs_fail}</strong></div>
      <div class="stat-cell"><span class="stat-k">Auth OK</span><strong class="stat-v" id="trojan-auth-ok">{trojan_auth_ok}</strong></div>
      <div class="stat-cell"><span class="stat-k">Fallbacks (P/T)</span><strong class="stat-v" id="trojan-fallbacks">{trojan_fb_plain} / {trojan_fb_tls}</strong></div>
      <div class="stat-cell"><span class="stat-k">TCP (Act/Tot/Fail)</span><strong class="stat-v" id="trojan-tcp">{trojan_tcp_act} / {trojan_tcp_tot} / {trojan_tcp_fail}</strong></div>
      <div class="stat-cell"><span class="stat-k">UDP Sessions</span><strong class="stat-v" id="trojan-udp-sess">{trojan_udp_act} / {trojan_udp_tot}</strong></div>
      <div class="stat-cell"><span class="stat-k">UDP Pkts (TX/RX)</span><strong class="stat-v" id="trojan-udp-pkt">{trojan_udp_tx} / {trojan_udp_rx}</strong></div>
      <div class="stat-cell"><span class="stat-k">Traffic (↑ / ↓)</span><strong class="stat-v" id="trojan-traffic">{trojan_tx} / {trojan_rx}</strong></div>
    </div>
  </div>
</section>

<section class="card conn-card">
  <div class="conn-toolbar-top">
    <div class="tabs">
      <button class="tab-btn active" data-tab="outgoing" id="tab-outgoing">Outgoing <span class="tab-count" id="cnt-outgoing">{outgoing_cnt}</span></button>
      <button class="tab-btn" data-tab="incoming" id="tab-incoming">Incoming <span class="tab-count" id="cnt-incoming">{incoming_cnt}</span></button>
      <button class="tab-btn" data-tab="closed" id="tab-closed">Recent Closed <span class="tab-count" id="cnt-closed">{closed_cnt}</span></button>
      <button class="tab-btn" data-tab="clients" id="tab-clients">Clients <span class="tab-count" id="cnt-clients">{clients_cnt}</span></button>
      <button class="tab-btn" data-tab="users" id="tab-users">Users <span class="tab-count" id="cnt-users">{users_cnt}</span></button>
      <button class="tab-btn" data-tab="events" id="tab-events">Security Events <span class="tab-count" id="cnt-events">{events_cnt}</span></button>
    </div>
    <div class="conn-global-actions">
      <button class="ctrl-btn" id="export-csv-btn" type="button" title="Export visible rows as CSV">CSV</button>
      <button class="ctrl-btn" id="export-json-btn" type="button" title="Export visible rows as JSON">JSON</button>
      <button class="ctrl-btn" id="pause-btn" type="button">Pause</button>
    </div>
  </div>
  <div class="conn-toolbar-sub">
    <div class="search-wrap">
      <svg class="search-ico" width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="7" cy="7" r="4.8"/><path d="M10.7 10.7L14 14"/></svg>
      <input type="search" class="search-box" id="conn-filter" placeholder="Filter IP, target, protocol, event…">
    </div>
    <div class="conn-context-actions">
      <span class="rows-meta muted" id="rows-meta"></span>
      <button class="ctrl-btn" id="ban-ip-btn" type="button" style="display:none" title="Manually ban an IPv4 or IPv6 address">+ Ban IP</button>
      <button class="ctrl-btn" id="failures-only-btn" type="button" style="display:none" title="Show only clients with auth failures, handshake failures, fallbacks, or active bans">Failures Only</button>
    </div>
  </div>
  <div class="table-wrap" id="conn-table-wrap">
    <table class="conn" id="conn-table"><thead id="conn-thead"></thead><tbody id="conn-tbody"><tr><td class="empty" colspan="8">Waiting for live connection telemetry…</td></tr></tbody></table>
  </div>
  <span class="hold-pill" id="hold-pill" title="Table updates pause automatically while text is highlighted">Selection held</span>
</section>
</div><div class="toast" id="toast" role="status" aria-live="polite"></div>
<script>
{js}</script>
</body></html>"##,
        default_theme = safe_theme,
        css = DASHBOARD_CSS.trim_end(),
        js = DASHBOARD_JS,
        version = escape_html(s.version),
        git_commit = escape_html(s.git_commit),
        git_commit_full = escape_html(s.git_commit_full),
        uptime = format_uptime(s.uptime_secs),
        workers = s.worker_threads,
        servers_summary = servers_summary,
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
        trojan_udp_tx = s.trojan.udp_packets_tx,
        trojan_udp_rx = s.trojan.udp_packets_rx,
        trojan_tx = format_bytes(s.trojan.bytes_tx),
        trojan_rx = format_bytes(s.trojan.bytes_rx),
        outgoing_cnt = s.outgoing_connections.len(),
        incoming_cnt = s.incoming_connections.len(),
        closed_cnt = s.recent_closed.len(),
        clients_cnt = s.clients.len(),
        users_cnt = s.users.len(),
        events_cnt = s.recent_client_events.len(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metrics::{ClientEventKind, ServerMetrics};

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
        assert!(html.contains("id=\"tab-users\""));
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
        assert!(html.contains("class=\"bento-main\""));
        assert!(html.contains("class=\"card system-card\""));
        assert!(html.contains("id=\"servers-count\""));
        assert!(html.contains("id=\"proto-tuic\""));
        assert!(html.contains("id=\"proto-trojan\""));
        assert!(html.contains("id=\"rows-meta\""));
        assert!(html.contains("/api/history?range="));

        let mono_html = render_dashboard_html(&metrics.snapshot(), "mono");
        assert!(mono_html.contains("data-theme=\"mono\""));
        assert!(mono_html.contains("value=\"mono\""));
        assert!(mono_html.contains("id=\"kpi-net-dots\""));
        assert!(mono_html.contains("id=\"tuic-slot-matrix\""));
    }
}
