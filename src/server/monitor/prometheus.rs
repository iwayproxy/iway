use std::borrow::Cow;
use std::fmt::{self, Write as _};

use crate::metrics::ProtocolSnapshot;
use crate::runtime::AppContext;

fn escape_prom_label(input: &str) -> Cow<'_, str> {
    if !input.bytes().any(|b| matches!(b, b'\\' | b'"' | b'\n')) {
        return Cow::Borrowed(input);
    }
    let mut out = String::with_capacity(input.len() + 4);
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            _ => out.push(ch),
        }
    }
    Cow::Owned(out)
}

fn write_metric(out: &mut String, name: &str, kind: &str, help: &str, val: u64) {
    let _ = writeln!(
        out,
        "# HELP {name} {help}\n# TYPE {name} {kind}\n{name} {val}"
    );
}

fn write_prefixed(
    out: &mut String,
    prefix: &str,
    suffix: &str,
    kind: &str,
    help: fmt::Arguments<'_>,
    val: u64,
) {
    let _ = writeln!(
        out,
        "# HELP iway_{prefix}_{suffix} {help}\n# TYPE iway_{prefix}_{suffix} {kind}\niway_{prefix}_{suffix} {val}"
    );
}

fn write_labeled_gauges<'a>(
    out: &mut String,
    name: &str,
    help: &str,
    label_key: &str,
    entries: impl IntoIterator<Item = (&'a str, u64)>,
) {
    let mut iter = entries.into_iter().peekable();
    if iter.peek().is_none() {
        return;
    }
    let _ = writeln!(out, "# HELP {name} {help}\n# TYPE {name} gauge");
    for (label_val, val) in iter {
        let _ = writeln!(
            out,
            "{name}{{{label_key}=\"{}\"}} {val}",
            escape_prom_label(label_val)
        );
    }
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

    write_prefixed(
        out,
        prefix,
        "active_connections",
        "gauge",
        format_args!("Currently active {label} {conn_desc} connections."),
        common.active_connections as u64,
    );
    write_prefixed(
        out,
        prefix,
        "max_connections",
        "gauge",
        format_args!("Configured maximum concurrent {label} connections."),
        common.max_connections as u64,
    );
    write_prefixed(
        out,
        prefix,
        "connections_total",
        "counter",
        format_args!("Total accepted {label} connections."),
        common.total_connections,
    );
    for &(suffix, help, val) in extra_after_total {
        write_prefixed(out, prefix, suffix, "counter", format_args!("{help}"), val);
    }
    write_prefixed(
        out,
        prefix,
        "auth_successes_total",
        "counter",
        format_args!("{auth_help}"),
        common.auth_successes,
    );
    for &(suffix, help, val) in extra_after_auth {
        write_prefixed(out, prefix, suffix, "counter", format_args!("{help}"), val);
    }

    let trailing: [(&str, &str, fmt::Arguments<'_>, u64); 9] = [
        (
            "active_tcp_relays",
            "gauge",
            format_args!("Currently active {label} TCP relays."),
            common.active_tcp_relays as u64,
        ),
        (
            "tcp_relays_total",
            "counter",
            format_args!("Total {label} TCP relays opened."),
            common.total_tcp_relays,
        ),
        (
            "tcp_dial_failures_total",
            "counter",
            format_args!("Total failed outbound {label} TCP dials."),
            common.tcp_dial_failures,
        ),
        (
            "active_udp_sessions",
            "gauge",
            format_args!("Currently active {label} UDP associations."),
            common.active_udp_sessions as u64,
        ),
        (
            "udp_sessions_total",
            "counter",
            format_args!("Total {label} UDP associations created."),
            common.total_udp_sessions,
        ),
        (
            "udp_packets_tx_total",
            "counter",
            format_args!("Total outbound UDP datagrams relayed by {label}."),
            common.udp_packets_tx,
        ),
        (
            "udp_packets_rx_total",
            "counter",
            format_args!("Total inbound UDP datagrams relayed by {label}."),
            common.udp_packets_rx,
        ),
        (
            "bytes_tx_total",
            "counter",
            format_args!("Total outbound bytes relayed by {label}."),
            common.bytes_tx,
        ),
        (
            "bytes_rx_total",
            "counter",
            format_args!("Total inbound bytes relayed by {label}."),
            common.bytes_rx,
        ),
    ];
    for (suffix, kind, help, val) in trailing {
        write_prefixed(out, prefix, suffix, kind, help, val);
    }
}

pub(super) fn render_prometheus_metrics(app: &AppContext) -> String {
    let snap = app.prometheus_snapshot();
    let dns = app.dns().stats();
    let uring = crate::net::io_uring_engine::stats_for(app.io_uring_enabled());
    let ktls = crate::net::ktls::stats_for(app.ktls_enabled());
    let mut out = String::with_capacity(10 * 1024);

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

    write_labeled_gauges(
        &mut out,
        "iway_server_up",
        "Whether each configured iWay server subsystem is currently Running (1 or 0).",
        "server",
        snap.servers
            .iter()
            .map(|srv| (srv.name.as_str(), u64::from(srv.status == "Running"))),
    );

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

    write_labeled_gauges(
        &mut out,
        "iway_tls_cert_expiry_timestamp_seconds",
        "Leaf TLS certificate expiration time as Unix epoch seconds.",
        "protocol",
        snap.certificates
            .iter()
            .filter_map(|c| c.expires_at_secs.map(|ts| (c.protocol.as_str(), ts))),
    );

    if !snap.users.is_empty() {
        write_labeled_gauges(
            &mut out,
            "iway_user_active_connections",
            "Currently active incoming connections per configured user UUID.",
            "user",
            snap.users
                .iter()
                .map(|u| (u.uuid.as_str(), u.active_connections as u64)),
        );
        let _ = writeln!(
            out,
            "# HELP iway_user_bytes_tx_total Total bytes uploaded per configured user UUID."
        );
        let _ = writeln!(out, "# TYPE iway_user_bytes_tx_total counter");
        for u in &snap.users {
            let _ = writeln!(
                out,
                "iway_user_bytes_tx_total{{user=\"{}\"}} {}",
                escape_prom_label(&u.uuid),
                u.bytes_tx
            );
        }
        let _ = writeln!(
            out,
            "# HELP iway_user_bytes_rx_total Total bytes downloaded per configured user UUID."
        );
        let _ = writeln!(out, "# TYPE iway_user_bytes_rx_total counter");
        for u in &snap.users {
            let _ = writeln!(
                out,
                "iway_user_bytes_rx_total{{user=\"{}\"}} {}",
                escape_prom_label(&u.uuid),
                u.bytes_rx
            );
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    #[test]
    fn prometheus_metrics_includes_security_acl_and_dns_cache_series() {
        let app = AppContext::new();
        let peer: SocketAddr = "198.51.100.12:12345".parse().unwrap();
        app.record_acl_block("Trojan", peer, "Blocked TCP target 10.0.0.1:80");

        let body = render_prometheus_metrics(&app);
        assert!(body.contains("iway_security_banned_rejections_total 0"));
        assert!(body.contains("iway_security_acl_blocks_total 1"));
        assert!(body.contains("iway_dns_cache_hits_total "));
        assert!(body.contains("iway_dns_cache_stale_hits_total "));
        assert!(body.contains("iway_dns_cache_misses_total "));
        assert!(body.contains("iway_dns_cache_negative_hits_total "));
        assert!(body.contains("iway_dns_cache_entries "));
        assert!(body.contains("iway_dns_cache_negative_entries "));
        assert!(body.contains("iway_io_uring_enabled "));
        assert!(body.contains("iway_io_uring_ops_total "));
        assert!(body.contains("iway_io_uring_splice_bytes_total "));
    }
}
