use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::time::Duration;

use super::{ensure_all_nonzero, ensure_nonzero};

pub(crate) const DEFAULT_MAX_REASSEMBLY_BYTES_PER_SESSION: usize = 1024 * 1024;
pub(crate) const DEFAULT_MAX_UDP_SESSIONS: usize = 1024;
pub(crate) const DEFAULT_MAX_CONCURRENT_CONNECTION_TASKS: usize = 4096;
pub(crate) const DEFAULT_MAX_TASKS_PER_CONNECTION: usize = 512;
pub(crate) const DEFAULT_MAX_CONCURRENT_DATAGRAMS_PER_CONNECTION: usize = 512;
pub(crate) const DEFAULT_MAX_TUIC_CONNECTIONS: usize = 1024;

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct UdpSessionConfig {
    session_timeout: u64,
    socket_timeout: u64,
    pub(super) max_sessions: usize,
    max_reassembly_bytes_per_session: usize,
}

impl Default for UdpSessionConfig {
    fn default() -> Self {
        Self {
            session_timeout: 30,
            socket_timeout: 10,
            max_sessions: DEFAULT_MAX_UDP_SESSIONS,
            max_reassembly_bytes_per_session: DEFAULT_MAX_REASSEMBLY_BYTES_PER_SESSION,
        }
    }
}

impl UdpSessionConfig {
    config_getters! {
        secs session_timeout -> Duration;
        secs socket_timeout -> Duration;
        copy max_sessions -> usize;
        copy max_reassembly_bytes_per_session -> usize;
    }

    pub(super) fn validate(&self) -> Result<()> {
        const MAX_TIMEOUT_SECS: u64 = 86_400;
        ensure_all_nonzero(&[
            ("[udp_session].session_timeout", self.session_timeout),
            ("[udp_session].socket_timeout", self.socket_timeout),
            ("[udp_session].max_sessions", self.max_sessions as u64),
            (
                "[udp_session].max_reassembly_bytes_per_session",
                self.max_reassembly_bytes_per_session as u64,
            ),
        ])?;
        for (name, val) in [
            ("[udp_session].session_timeout", self.session_timeout),
            ("[udp_session].socket_timeout", self.socket_timeout),
        ] {
            if val > MAX_TIMEOUT_SECS {
                anyhow::bail!("{name} must be <= {MAX_TIMEOUT_SECS}");
            }
        }
        Ok(())
    }

    pub(super) fn diff_restart_required(&self, next: &Self, out: &mut Vec<&'static str>) {
        if self.session_timeout != next.session_timeout {
            out.push("udp_session.session_timeout");
        }
        if self.socket_timeout != next.socket_timeout {
            out.push("udp_session.socket_timeout");
        }
        if self.max_sessions != next.max_sessions {
            out.push("udp_session.max_sessions");
        }
        if self.max_reassembly_bytes_per_session != next.max_reassembly_bytes_per_session {
            out.push("udp_session.max_reassembly_bytes_per_session");
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct RuntimeConfig {
    pub(super) worker_threads: Option<usize>,
    max_connection_tasks: usize,
    max_tasks_per_connection: usize,
    max_datagrams_per_connection: usize,
    pub(super) max_tuic_connections: usize,
    pub(super) tcp_connect_timeout: u64,
    tls_handshake_timeout: u64,
    auth_timeout: u64,
    shutdown_grace_period: u64,
    /// Maximum seconds an old supervised worker drains active TCP connections during a
    /// zero-downtime upgrade before forcing shutdown.
    upgrade_drain_timeout: u64,
    /// Enable experimental Linux single-thread `io_uring` UDP batch offload.
    ///
    /// Defaults to `false` because direct per-worker `sendmmsg(2)` avoids global queue locking,
    /// per-batch heap allocations, `eventfd` wakeups, and cross-thread hops, scaling linearly
    /// across CPU cores with lower latency.
    io_uring: bool,
    /// Enable Linux Kernel TLS 1.3 (`kTLS`) offload for Trojan TCP relays.
    ///
    /// Defaults to `false` because software kTLS (`tls_sw` without hardware NIC TLS offload)
    /// is slower than userspace `aws-lc-rs` AVX2/VAES/AES-NI/NEON assembly on most VPS/cloud VMs.
    /// Enable on bare-metal Linux hosts with hardware kTLS NIC offload (e.g. ConnectX-6 DX+).
    pub(super) ktls: bool,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            worker_threads: None,
            max_connection_tasks: DEFAULT_MAX_CONCURRENT_CONNECTION_TASKS,
            max_tasks_per_connection: DEFAULT_MAX_TASKS_PER_CONNECTION,
            max_datagrams_per_connection: DEFAULT_MAX_CONCURRENT_DATAGRAMS_PER_CONNECTION,
            max_tuic_connections: DEFAULT_MAX_TUIC_CONNECTIONS,
            tcp_connect_timeout: 10,
            tls_handshake_timeout: 10,
            auth_timeout: 10,
            shutdown_grace_period: 5,
            upgrade_drain_timeout: 300,
            io_uring: false,
            ktls: false,
        }
    }
}

impl RuntimeConfig {
    config_getters! {
        copy worker_threads -> Option<usize>;
        copy max_connection_tasks -> usize;
        copy max_tasks_per_connection -> usize;
        copy max_datagrams_per_connection -> usize;
        copy max_tuic_connections -> usize;
        secs tcp_connect_timeout -> Duration;
        secs tls_handshake_timeout -> Duration;
        secs auth_timeout -> Duration;
        secs shutdown_grace_period -> Duration;
        secs upgrade_drain_timeout -> Duration;
        copy io_uring -> bool;
        copy ktls -> bool;
    }

    pub(super) fn validate(&self) -> Result<()> {
        ensure_all_nonzero(&[
            (
                "[runtime].max_connection_tasks",
                self.max_connection_tasks as u64,
            ),
            (
                "[runtime].max_tasks_per_connection",
                self.max_tasks_per_connection as u64,
            ),
            (
                "[runtime].max_datagrams_per_connection",
                self.max_datagrams_per_connection as u64,
            ),
            (
                "[runtime].max_tuic_connections",
                self.max_tuic_connections as u64,
            ),
            ("[runtime].tcp_connect_timeout", self.tcp_connect_timeout),
            (
                "[runtime].tls_handshake_timeout",
                self.tls_handshake_timeout,
            ),
            ("[runtime].auth_timeout", self.auth_timeout),
            (
                "[runtime].shutdown_grace_period",
                self.shutdown_grace_period,
            ),
            (
                "[runtime].upgrade_drain_timeout",
                self.upgrade_drain_timeout,
            ),
        ])?;
        const MAX_TIMEOUT_SECS: u64 = 86_400;
        for (name, val) in [
            ("[runtime].tcp_connect_timeout", self.tcp_connect_timeout),
            (
                "[runtime].tls_handshake_timeout",
                self.tls_handshake_timeout,
            ),
            ("[runtime].auth_timeout", self.auth_timeout),
            (
                "[runtime].shutdown_grace_period",
                self.shutdown_grace_period,
            ),
            (
                "[runtime].upgrade_drain_timeout",
                self.upgrade_drain_timeout,
            ),
        ] {
            if val > MAX_TIMEOUT_SECS {
                anyhow::bail!("{name} must be <= {MAX_TIMEOUT_SECS}");
            }
        }
        if let Some(worker_threads) = self.worker_threads {
            ensure_nonzero("[runtime].worker_threads", worker_threads as u64)?;
        }
        Ok(())
    }

    pub(super) fn diff_restart_required(&self, next: &Self, out: &mut Vec<&'static str>) {
        if self.worker_threads != next.worker_threads {
            out.push("runtime.worker_threads");
        }
        if self.max_connection_tasks != next.max_connection_tasks {
            out.push("runtime.max_connection_tasks");
        }
        if self.max_tasks_per_connection != next.max_tasks_per_connection {
            out.push("runtime.max_tasks_per_connection");
        }
        if self.max_datagrams_per_connection != next.max_datagrams_per_connection {
            out.push("runtime.max_datagrams_per_connection");
        }
        if self.max_tuic_connections != next.max_tuic_connections {
            out.push("runtime.max_tuic_connections");
        }
        if self.tcp_connect_timeout != next.tcp_connect_timeout {
            out.push("runtime.tcp_connect_timeout");
        }
        if self.tls_handshake_timeout != next.tls_handshake_timeout {
            out.push("runtime.tls_handshake_timeout");
        }
        if self.auth_timeout != next.auth_timeout {
            out.push("runtime.auth_timeout");
        }
        if self.shutdown_grace_period != next.shutdown_grace_period {
            out.push("runtime.shutdown_grace_period");
        }
        if self.upgrade_drain_timeout != next.upgrade_drain_timeout {
            out.push("runtime.upgrade_drain_timeout");
        }
        if self.io_uring != next.io_uring {
            out.push("runtime.io_uring");
        }
        if self.ktls != next.ktls {
            out.push("runtime.ktls");
        }
    }
}
