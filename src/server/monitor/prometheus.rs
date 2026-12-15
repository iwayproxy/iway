use std::fmt::Write as _;

use crate::metrics::{ProtocolSnapshot, ServerMetrics};

fn escape_prom_label(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            _ => out.push(ch),
        }
    }
    out
}

fn write_metric(out: &mut String, name: &str, kind: &str, help: &str, val: u64) {
    let _ = writeln!(
        out,
        "# HELP {name} {help}\n# TYPE {name} {kind}\n{name} {val}"
    );
}

struct ProtocolLabels<'a> {
    prefix: &'a str,
    label: &'a str,
    conn_desc: &'a str,
    auth_help: &'a str,
}

fn write_protocol_series(
    out: &mut String,
    meta: &ProtocolLabels<'_>,
    common: &ProtocolSnapshot,
    extra_after_total: &[(&str, &str, u64)],
    extra_after_auth: &[(&str, &str, u64)],
) {
    let ProtocolLabels {
        prefix,
        label,
        conn_desc,
        auth_help,
    } = *meta;
    write_metric(
        out,
        &format!("iway_{prefix}_active_connections"),
        "gauge",
        &format!("Currently active {label} {conn_desc} connections."),
        common.active_connections as u64,
    );
    write_metric(
        out,
        &format!("iway_{prefix}_max_connections"),
        "gauge",
        &format!("Configured maximum concurrent {label} connections."),
        common.max_connections as u64,
    );
    write_metric(
        out,
        &format!("iway_{prefix}_connections_total"),
        "counter",
        &format!("Total accepted {label} connections."),
        common.total_connections,
    );
    for &(suffix, help, val) in extra_after_total {
        write_metric(
            out,
            &format!("iway_{prefix}_{suffix}"),
            "counter",
            help,
            val,
        );
    }
    write_metric(
        out,
        &format!("iway_{prefix}_auth_successes_total"),
        "counter",
        auth_help,
        common.auth_successes,
    );
    for &(suffix, help, val) in extra_after_auth {
        write_metric(
            out,
            &format!("iway_{prefix}_{suffix}"),
            "counter",
            help,
            val,
        );
    }
    write_metric(
        out,
        &format!("iway_{prefix}_active_tcp_relays"),
        "gauge",
        &format!("Currently active {label} TCP relays."),
        common.active_tcp_relays as u64,
    );
    write_metric(
        out,
        &format!("iway_{prefix}_tcp_relays_total"),
        "counter",
        &format!("Total {label} TCP relays opened."),
        common.total_tcp_relays,
    );
    write_metric(
        out,
        &format!("iway_{prefix}_tcp_dial_failures_total"),
        "counter",
        &format!("Total failed outbound {label} TCP dials."),
        common.tcp_dial_failures,
    );
    write_metric(
        out,
        &format!("iway_{prefix}_active_udp_sessions"),
        "gauge",
        &format!("Currently active {label} UDP associations."),
        common.active_udp_sessions as u64,
    );
    write_metric(
        out,
        &format!("iway_{prefix}_udp_sessions_total"),
        "counter",
        &format!("Total {label} UDP associations created."),
        common.total_udp_sessions,
    );
    write_metric(
        out,
        &format!("iway_{prefix}_udp_packets_tx_total"),
        "counter",
        &format!("Total outbound UDP datagrams relayed by {label}."),
        common.udp_packets_tx,
    );
    write_metric(
        out,
        &format!("iway_{prefix}_udp_packets_rx_total"),
        "counter",
        &format!("Total inbound UDP datagrams relayed by {label}."),
        common.udp_packets_rx,
    );
    write_metric(
        out,
        &format!("iway_{prefix}_bytes_tx_total"),
        "counter",
        &format!("Total outbound bytes relayed by {label}."),
        common.bytes_tx,
    );
    write_metric(
        out,
        &format!("iway_{prefix}_bytes_rx_total"),
        "counter",
        &format!("Total inbound bytes relayed by {label}."),
        common.bytes_rx,
    );
}

pub(crate) fn render_prometheus_metrics(metrics: &ServerMetrics) -> String {
    let snap = metrics.prometheus_snapshot();
    let dns = crate::net::dns::cache_stats();
    let uring = crate::net::io_uring_engine::stats();
    let ktls = crate::net::ktls::stats();
    let mut out = String::with_capacity(4096);

    let _ = writeln!(out, "# HELP iway_info iWay build metadata.");
    let _ = writeln!(out, "# TYPE iway_info gauge");
    let _ = writeln!(
        out,
        "iway_info{{version=\"{}\",commit=\"{}\"}} 1",
        escape_prom_label(snap.version),
        escape_prom_label(snap.git_commit)
    );

    let core_series: [(&str, &str, &str, u64); 18] = [
        (
            "iway_uptime_seconds",
            "gauge",
            "Process uptime in seconds.",
            snap.uptime_secs,
        ),
        (
            "iway_worker_threads",
            "gauge",
            "Configured Tokio worker threads.",
            snap.worker_threads as u64,
        ),
        (
            "iway_banned_ips",
            "gauge",
            "Currently active banned IP addresses.",
            snap.active_bans as u64,
        ),
        (
            "iway_tx_bytes_per_second",
            "gauge",
            "Rolling outbound throughput across all protocols in bytes per second.",
            snap.tx_bps,
        ),
        (
            "iway_rx_bytes_per_second",
            "gauge",
            "Rolling inbound throughput across all protocols in bytes per second.",
            snap.rx_bps,
        ),
        (
            "iway_security_banned_rejections_total",
            "counter",
            "Connections rejected because the peer IP was banned.",
            snap.banned_rejections,
        ),
        (
            "iway_security_acl_blocks_total",
            "counter",
            "Outbound proxy targets blocked by the security ACL policy.",
            snap.acl_blocks,
        ),
        (
            "iway_dns_cache_hits_total",
            "counter",
            "Fresh positive DNS cache hits.",
            dns.hits,
        ),
        (
            "iway_dns_cache_stale_hits_total",
            "counter",
            "Stale-while-revalidate DNS cache hits.",
            dns.stale_hits,
        ),
        (
            "iway_dns_cache_misses_total",
            "counter",
            "DNS cache misses requiring upstream resolution.",
            dns.misses,
        ),
        (
            "iway_dns_cache_negative_hits_total",
            "counter",
            "Negative DNS cache hits deduplicating repeated failures.",
            dns.negative_hits,
        ),
        (
            "iway_dns_cache_entries",
            "gauge",
            "Current positive entries stored in the DNS cache.",
            dns.entries as u64,
        ),
        (
            "iway_dns_cache_negative_entries",
            "gauge",
            "Current negative entries stored in the DNS cache.",
            dns.negative_entries as u64,
        ),
        (
            "iway_io_uring_enabled",
            "gauge",
            "Whether the Linux io_uring acceleration engine is active (1 or 0).",
            u64::from(uring.enabled),
        ),
        (
            "iway_io_uring_ops_total",
            "counter",
            "Total operations submitted to io_uring.",
            uring.ops_submitted,
        ),
        (
            "iway_io_uring_splice_bytes_total",
            "counter",
            "Total bytes transferred via zero-copy splice.",
            uring.splice_bytes,
        ),
        (
            "iway_ktls_enabled",
            "gauge",
            "Whether Linux kernel TLS 1.3 (kTLS) offload is active (1 or 0).",
            u64::from(ktls.enabled),
        ),
        (
            "iway_ktls_offloaded_connections_total",
            "counter",
            "Total Trojan TLS 1.3 connections offloaded to Linux kTLS.",
            ktls.offloaded_connections,
        ),
    ];
    for (name, kind, help, val) in core_series {
        write_metric(&mut out, name, kind, help, val);
    }

    write_protocol_series(
        &mut out,
        &ProtocolLabels {
            prefix: "tuic",
            label: "TUIC v5",
            conn_desc: "QUIC",
            auth_help: "Total successful TUIC v5 client authentications.",
        },
        &snap.tuic.common,
        &[(
            "handshake_failures_total",
            "Total failed or timed-out TUIC v5 QUIC handshakes.",
            snap.tuic.handshake_failures,
        )],
        &[(
            "auth_failures_total",
            "Total failed TUIC v5 client authentications.",
            snap.tuic.auth_failures,
        )],
    );

    write_protocol_series(
        &mut out,
        &ProtocolLabels {
            prefix: "trojan",
            label: "Trojan",
            conn_desc: "TLS",
            auth_help: "Total authenticated Trojan requests.",
        },
        &snap.trojan.common,
        &[(
            "tls_handshake_failures_total",
            "Total failed or timed-out Trojan TLS handshakes.",
            snap.trojan.tls_handshake_failures,
        )],
        &[
            (
                "plaintext_fallbacks_total",
                "Total non-TLS probes forwarded to Trojan plaintext fallback.",
                snap.trojan.plaintext_fallbacks,
            ),
            (
                "tls_fallbacks_total",
                "Total unauthenticated TLS probes forwarded to Trojan fallback.",
                snap.trojan.tls_fallbacks,
            ),
        ],
    );

    if !snap.servers.is_empty() {
        let _ = writeln!(
            out,
            "# HELP iway_server_up Whether each configured iWay server subsystem is currently Running (1 or 0)."
        );
        let _ = writeln!(out, "# TYPE iway_server_up gauge");
        for srv in &snap.servers {
            let up = u64::from(srv.status == "Running");
            let _ = writeln!(
                out,
                "iway_server_up{{server=\"{}\"}} {up}",
                escape_prom_label(&srv.name)
            );
        }
    }

    for (name, help, val) in [
        (
            "iway_process_rss_bytes",
            "Resident set size of the iWay process in bytes.",
            snap.process.rss_bytes,
        ),
        (
            "iway_process_open_fds",
            "Currently open file descriptors held by the iWay process.",
            snap.process.open_fds.map(|v| v as u64),
        ),
        (
            "iway_process_fd_limit",
            "Soft RLIMIT_NOFILE file descriptor limit for the iWay process.",
            snap.process.fd_limit,
        ),
    ] {
        if let Some(v) = val {
            write_metric(&mut out, name, "gauge", help, v);
        }
    }

    let certs_with_expiry: Vec<_> = snap
        .certificates
        .iter()
        .filter_map(|c| c.expires_at_secs.map(|ts| (&c.protocol, ts)))
        .collect();
    if !certs_with_expiry.is_empty() {
        let _ = writeln!(
            out,
            "# HELP iway_tls_cert_expiry_timestamp_seconds Leaf TLS certificate expiration time as Unix epoch seconds."
        );
        let _ = writeln!(out, "# TYPE iway_tls_cert_expiry_timestamp_seconds gauge");
        for (protocol, ts) in certs_with_expiry {
            let _ = writeln!(
                out,
                "iway_tls_cert_expiry_timestamp_seconds{{protocol=\"{}\"}} {ts}",
                escape_prom_label(protocol)
            );
        }
    }

    out
}
