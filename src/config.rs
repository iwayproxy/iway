use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::path::Path;
use std::time::Duration;
use zeroize::Zeroize;

#[derive(Serialize, Deserialize, Clone)]
pub struct UserConfig {
    uuid: String,
    password: String,
}

impl fmt::Debug for UserConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserConfig")
            .field("uuid", &self.uuid)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

impl Drop for UserConfig {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

impl UserConfig {
    pub fn uuid(&self) -> &str {
        &self.uuid
    }

    pub fn password(&self) -> &str {
        &self.password
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct TrojanConfig {
    #[serde(default = "default_trojan_enabled")]
    enabled: bool,

    #[serde(default = "default_server_addr")]
    server_addr: String,

    #[serde(default = "default_cert_path")]
    cert_path: String,

    #[serde(default = "default_key_path")]
    key_path: String,

    #[serde(default)]
    users: Vec<UserConfig>,

    #[serde(default)]
    fallback_addr: Option<String>,

    #[serde(default = "default_trojan_tcp_listeners")]
    tcp_listeners: usize,
}

impl Default for TrojanConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            server_addr: DEFAULT_SERVER_ADDR.to_string(),
            cert_path: DEFAULT_CERT_PATH.to_string(),
            key_path: DEFAULT_KEY_PATH.to_string(),
            users: vec![],
            fallback_addr: None,
            tcp_listeners: 1,
        }
    }
}

impl TrojanConfig {
    pub fn enabled(&self) -> bool {
        self.enabled
    }

    pub fn server_addr(&self) -> &str {
        &self.server_addr
    }

    pub fn cert_path(&self) -> &str {
        &self.cert_path
    }

    pub fn key_path(&self) -> &str {
        &self.key_path
    }

    pub fn users(&self) -> &[UserConfig] {
        &self.users
    }

    pub fn fallback_addr(&self) -> Option<&str> {
        self.fallback_addr
            .as_deref()
            .map(str::trim)
            .filter(|addr| !addr.is_empty())
    }

    pub fn tcp_listeners(&self) -> usize {
        self.tcp_listeners
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct TuicConfig {
    #[serde(default = "default_tuic_enabled")]
    enabled: bool,

    #[serde(default = "default_server_addr")]
    server_addr: String,

    #[serde(default = "default_cert_path")]
    cert_path: String,

    #[serde(default = "default_key_path")]
    key_path: String,

    #[serde(default)]
    users: Vec<UserConfig>,

    #[serde(default = "default_tuic_udp_endpoints")]
    udp_endpoints: usize,
}

impl Default for TuicConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            server_addr: DEFAULT_SERVER_ADDR.to_string(),
            cert_path: DEFAULT_CERT_PATH.to_string(),
            key_path: DEFAULT_KEY_PATH.to_string(),
            users: vec![],
            udp_endpoints: 1,
        }
    }
}

impl TuicConfig {
    pub fn enabled(&self) -> bool {
        self.enabled
    }

    pub fn server_addr(&self) -> &str {
        &self.server_addr
    }

    pub fn cert_path(&self) -> &str {
        &self.cert_path
    }

    pub fn key_path(&self) -> &str {
        &self.key_path
    }

    pub fn users(&self) -> &[UserConfig] {
        &self.users
    }

    pub fn udp_endpoints(&self) -> usize {
        self.udp_endpoints
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct UdpSessionConfig {
    #[serde(default = "default_udp_session_timeout")]
    session_timeout: u64,

    #[serde(default = "default_udp_socket_timeout")]
    socket_timeout: u64,

    max_sessions: Option<usize>,

    max_reassembly_bytes_per_session: Option<usize>,
}

pub const DEFAULT_MAX_REASSEMBLY_BYTES_PER_SESSION: usize = 1024 * 1024;
pub const DEFAULT_MAX_UDP_SESSIONS: usize = 1024;
pub const DEFAULT_MAX_CONCURRENT_CONNECTION_TASKS: usize = 4096;
pub const DEFAULT_MAX_TASKS_PER_CONNECTION: usize = 512;
pub const DEFAULT_MAX_CONCURRENT_DATAGRAMS_PER_CONNECTION: usize = 512;
pub const DEFAULT_MAX_TUIC_CONNECTIONS: usize = 1024;

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct RuntimeConfig {
    #[serde(default)]
    worker_threads: Option<usize>,

    #[serde(default = "default_max_concurrent_connection_tasks")]
    max_connection_tasks: usize,

    #[serde(default = "default_max_tasks_per_connection")]
    max_tasks_per_connection: usize,

    #[serde(default = "default_max_concurrent_datagrams_per_connection")]
    max_datagrams_per_connection: usize,

    #[serde(default = "default_max_tuic_connections")]
    max_tuic_connections: usize,

    #[serde(default = "default_tcp_connect_timeout")]
    tcp_connect_timeout: u64,

    #[serde(default = "default_tls_handshake_timeout")]
    tls_handshake_timeout: u64,

    #[serde(default = "default_auth_timeout")]
    auth_timeout: u64,

    #[serde(default = "default_shutdown_grace_period")]
    shutdown_grace_period: u64,

    /// Enable Linux `io_uring` data-plane acceleration when supported by the kernel
    /// (automatically falls back to `epoll`/`recvmmsg` if unavailable or blocked by seccomp).
    #[serde(default = "default_io_uring_enabled")]
    io_uring: bool,

    /// Enable Linux Kernel TLS 1.3 (`kTLS`) offload for Trojan TCP relays.
    ///
    /// Defaults to `false` because software kTLS (`tls_sw` without hardware NIC TLS offload)
    /// is slower than userspace `aws-lc-rs` AVX2/VAES/AES-NI/NEON assembly on most VPS/cloud VMs.
    /// Enable on bare-metal Linux hosts with hardware kTLS NIC offload (e.g. ConnectX-6 DX+).
    #[serde(default = "default_ktls_enabled")]
    ktls: bool,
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
            io_uring: default_io_uring_enabled(),
            ktls: default_ktls_enabled(),
        }
    }
}

impl RuntimeConfig {
    pub fn worker_threads(&self) -> Option<usize> {
        self.worker_threads
    }

    pub fn max_connection_tasks(&self) -> usize {
        self.max_connection_tasks
    }

    pub fn max_tasks_per_connection(&self) -> usize {
        self.max_tasks_per_connection
    }

    pub fn max_datagrams_per_connection(&self) -> usize {
        self.max_datagrams_per_connection
    }

    pub fn max_tuic_connections(&self) -> usize {
        self.max_tuic_connections
    }

    pub fn tcp_connect_timeout(&self) -> Duration {
        Duration::from_secs(self.tcp_connect_timeout)
    }

    pub fn tls_handshake_timeout(&self) -> Duration {
        Duration::from_secs(self.tls_handshake_timeout)
    }

    pub fn auth_timeout(&self) -> Duration {
        Duration::from_secs(self.auth_timeout)
    }

    pub fn shutdown_grace_period(&self) -> Duration {
        Duration::from_secs(self.shutdown_grace_period)
    }

    pub fn io_uring(&self) -> bool {
        self.io_uring
    }

    pub fn ktls(&self) -> bool {
        self.ktls
    }
}

impl Default for UdpSessionConfig {
    fn default() -> Self {
        Self {
            session_timeout: 30,
            socket_timeout: 10,
            max_sessions: None,
            max_reassembly_bytes_per_session: None,
        }
    }
}

impl UdpSessionConfig {
    pub fn session_timeout(&self) -> Duration {
        Duration::from_secs(self.session_timeout)
    }

    pub fn socket_timeout(&self) -> Duration {
        Duration::from_secs(self.socket_timeout)
    }

    pub fn max_reassembly_bytes_per_session(&self) -> usize {
        self.max_reassembly_bytes_per_session
            .unwrap_or(DEFAULT_MAX_REASSEMBLY_BYTES_PER_SESSION)
    }

    pub fn max_sessions(&self) -> usize {
        self.max_sessions.unwrap_or(DEFAULT_MAX_UDP_SESSIONS)
    }
}

pub const DEFAULT_MONITOR_LISTEN_ADDR: &str = "127.0.0.1:9090";
pub const DEFAULT_MONITOR_REFRESH_INTERVAL_MS: u64 = 1000;
pub const DEFAULT_MONITOR_MAX_CLIENTS: usize = 16;
pub const DEFAULT_MONITOR_THEME: &str = "midnight";
pub const VALID_MONITOR_THEMES: &[&str] = &["midnight", "obsidian", "terminal", "daylight", "nord"];

#[derive(Serialize, Deserialize, Clone)]
pub struct MonitorConfig {
    #[serde(default)]
    enabled: bool,

    #[serde(default = "default_monitor_listen_addr")]
    listen_addr: String,

    #[serde(default)]
    auth_token: Option<String>,

    #[serde(default = "default_monitor_refresh_interval_ms")]
    refresh_interval_ms: u64,

    #[serde(default = "default_monitor_max_clients")]
    max_clients: usize,

    #[serde(default = "default_monitor_theme")]
    theme: String,
}

impl fmt::Debug for MonitorConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MonitorConfig")
            .field("enabled", &self.enabled)
            .field("listen_addr", &self.listen_addr)
            .field(
                "auth_token",
                &self.auth_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("refresh_interval_ms", &self.refresh_interval_ms)
            .field("max_clients", &self.max_clients)
            .field("theme", &self.theme)
            .finish()
    }
}

impl Drop for MonitorConfig {
    fn drop(&mut self) {
        if let Some(token) = &mut self.auth_token {
            token.zeroize();
        }
    }
}

impl Default for MonitorConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen_addr: DEFAULT_MONITOR_LISTEN_ADDR.to_string(),
            auth_token: None,
            refresh_interval_ms: DEFAULT_MONITOR_REFRESH_INTERVAL_MS,
            max_clients: DEFAULT_MONITOR_MAX_CLIENTS,
            theme: DEFAULT_MONITOR_THEME.to_string(),
        }
    }
}

impl MonitorConfig {
    pub fn enabled(&self) -> bool {
        self.enabled
    }

    pub fn listen_addr(&self) -> &str {
        &self.listen_addr
    }

    pub fn auth_token(&self) -> Option<&str> {
        self.auth_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }

    pub fn raw_auth_token(&self) -> Option<&str> {
        self.auth_token.as_deref()
    }

    pub fn refresh_interval(&self) -> Duration {
        Duration::from_millis(self.refresh_interval_ms)
    }

    pub fn max_clients(&self) -> usize {
        self.max_clients
    }

    pub fn theme(&self) -> &str {
        &self.theme
    }
}

pub const DEFAULT_SECURITY_MAX_FAILURES: u64 = 20;
pub const DEFAULT_SECURITY_WINDOW_SECS: u64 = 300;
pub const DEFAULT_SECURITY_BAN_DURATION_SECS: u64 = 900;
pub const DEFAULT_CERT_CHECK_INTERVAL_SECS: u64 = 60;

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct SecurityConfig {
    #[serde(default = "default_security_auto_ban_enabled")]
    auto_ban_enabled: bool,

    #[serde(default = "default_security_max_failures")]
    max_failures: u64,

    #[serde(default = "default_security_window_secs")]
    window_secs: u64,

    #[serde(default = "default_security_ban_duration_secs")]
    ban_duration_secs: u64,

    #[serde(default)]
    whitelist: Vec<String>,

    #[serde(default = "default_cert_check_interval_secs")]
    cert_check_interval_secs: u64,

    #[serde(default)]
    block_private_outbound: bool,

    #[serde(default)]
    blocked_outbound_cidrs: Vec<String>,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            auto_ban_enabled: default_security_auto_ban_enabled(),
            max_failures: DEFAULT_SECURITY_MAX_FAILURES,
            window_secs: DEFAULT_SECURITY_WINDOW_SECS,
            ban_duration_secs: DEFAULT_SECURITY_BAN_DURATION_SECS,
            whitelist: Vec::new(),
            cert_check_interval_secs: DEFAULT_CERT_CHECK_INTERVAL_SECS,
            block_private_outbound: false,
            blocked_outbound_cidrs: Vec::new(),
        }
    }
}

impl SecurityConfig {
    pub fn auto_ban_enabled(&self) -> bool {
        self.auto_ban_enabled
    }

    pub fn max_failures(&self) -> u64 {
        self.max_failures
    }

    pub fn window_secs(&self) -> u64 {
        self.window_secs
    }

    pub fn ban_duration_secs(&self) -> u64 {
        self.ban_duration_secs
    }

    pub fn whitelist(&self) -> &[String] {
        &self.whitelist
    }

    pub fn cert_check_interval(&self) -> Duration {
        Duration::from_secs(self.cert_check_interval_secs)
    }

    pub fn block_private_outbound(&self) -> bool {
        self.block_private_outbound
    }

    pub fn blocked_outbound_cidrs(&self) -> &[String] {
        &self.blocked_outbound_cidrs
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct Config {
    #[serde(default)]
    trojan: TrojanConfig,

    #[serde(default)]
    tuic: TuicConfig,
    #[serde(default)]
    udp_session: UdpSessionConfig,
    #[serde(default)]
    runtime: RuntimeConfig,
    #[serde(default)]
    monitor: MonitorConfig,
    #[serde(default)]
    security: SecurityConfig,
}

const DEFAULT_SERVER_ADDR: &str = "[::]:443";
const DEFAULT_CERT_PATH: &str = "server.crt";
const DEFAULT_KEY_PATH: &str = "server.key";

macro_rules! default_fns {
    ($($name:ident -> $ty:ty = $val:expr;)*) => {
        $(fn $name() -> $ty { $val })*
    };
}

default_fns! {
    default_server_addr -> String = String::from(DEFAULT_SERVER_ADDR);
    default_cert_path -> String = String::from(DEFAULT_CERT_PATH);
    default_key_path -> String = String::from(DEFAULT_KEY_PATH);
    default_udp_session_timeout -> u64 = 30;
    default_udp_socket_timeout -> u64 = 10;
    default_trojan_enabled -> bool = false;
    default_tuic_enabled -> bool = false;
    default_trojan_tcp_listeners -> usize = 1;
    default_tuic_udp_endpoints -> usize = 1;
    default_max_concurrent_connection_tasks -> usize = DEFAULT_MAX_CONCURRENT_CONNECTION_TASKS;
    default_max_tasks_per_connection -> usize = DEFAULT_MAX_TASKS_PER_CONNECTION;
    default_max_concurrent_datagrams_per_connection -> usize = DEFAULT_MAX_CONCURRENT_DATAGRAMS_PER_CONNECTION;
    default_max_tuic_connections -> usize = DEFAULT_MAX_TUIC_CONNECTIONS;
    default_tcp_connect_timeout -> u64 = 10;
    default_tls_handshake_timeout -> u64 = 10;
    default_auth_timeout -> u64 = 10;
    default_shutdown_grace_period -> u64 = 5;
    default_io_uring_enabled -> bool = true;
    default_ktls_enabled -> bool = false;
    default_monitor_listen_addr -> String = String::from(DEFAULT_MONITOR_LISTEN_ADDR);
    default_monitor_refresh_interval_ms -> u64 = DEFAULT_MONITOR_REFRESH_INTERVAL_MS;
    default_monitor_max_clients -> usize = DEFAULT_MONITOR_MAX_CLIENTS;
    default_monitor_theme -> String = String::from(DEFAULT_MONITOR_THEME);
    default_security_auto_ban_enabled -> bool = true;
    default_security_max_failures -> u64 = DEFAULT_SECURITY_MAX_FAILURES;
    default_security_window_secs -> u64 = DEFAULT_SECURITY_WINDOW_SECS;
    default_security_ban_duration_secs -> u64 = DEFAULT_SECURITY_BAN_DURATION_SECS;
    default_cert_check_interval_secs -> u64 = DEFAULT_CERT_CHECK_INTERVAL_SECS;
}

impl Config {
    pub fn from_file<P: AsRef<Path>>(path: P) -> Result<Self> {
        let content = fs::read_to_string(path).context("Failed to read config file")?;
        let config: Self = toml::from_str(&content).context("Failed to parse config file")?;
        config.validate()?;
        Ok(config)
    }

    pub fn save_to_file<P: AsRef<Path>>(&self, path: P) -> Result<()> {
        let content = toml::to_string_pretty(self).context("Failed to serialize config")?;
        fs::write(path, content).context("Failed to write config file")?;
        Ok(())
    }

    pub fn trojan(&self) -> &TrojanConfig {
        &self.trojan
    }

    pub fn tuic(&self) -> &TuicConfig {
        &self.tuic
    }

    pub fn udp_session(&self) -> &UdpSessionConfig {
        &self.udp_session
    }

    pub fn runtime(&self) -> &RuntimeConfig {
        &self.runtime
    }

    pub fn monitor(&self) -> &MonitorConfig {
        &self.monitor
    }

    pub fn security(&self) -> &SecurityConfig {
        &self.security
    }

    pub fn validate(&self) -> Result<()> {
        if self.trojan.enabled {
            self.trojan
                .server_addr
                .parse::<std::net::SocketAddr>()
                .context("Invalid [trojan].server_addr")?;
            if let Some(fallback_addr) = self.trojan.fallback_addr() {
                fallback_addr
                    .parse::<std::net::SocketAddr>()
                    .context("Invalid [trojan].fallback_addr")?;
            }
            if self.trojan.cert_path.trim().is_empty() {
                anyhow::bail!("[trojan].cert_path must not be empty");
            }
            if self.trojan.key_path.trim().is_empty() {
                anyhow::bail!("[trojan].key_path must not be empty");
            }
            if self.trojan.tcp_listeners == 0 || self.trojan.tcp_listeners > 64 {
                anyhow::bail!("[trojan].tcp_listeners must be between 1 and 64");
            }
            for user in &self.trojan.users {
                if user.password.is_empty() {
                    anyhow::bail!("Trojan user passwords must not be empty");
                }
            }
        }

        if self.tuic.enabled {
            self.tuic
                .server_addr
                .parse::<std::net::SocketAddr>()
                .context("Invalid [tuic].server_addr")?;
            if self.tuic.cert_path.trim().is_empty() {
                anyhow::bail!("[tuic].cert_path must not be empty");
            }
            if self.tuic.key_path.trim().is_empty() {
                anyhow::bail!("[tuic].key_path must not be empty");
            }
            if self.tuic.udp_endpoints == 0 || self.tuic.udp_endpoints > 64 {
                anyhow::bail!("[tuic].udp_endpoints must be between 1 and 64");
            }
            let mut seen_uuids = HashSet::with_capacity(self.tuic.users.len());
            for user in &self.tuic.users {
                let parsed = uuid::Uuid::parse_str(&user.uuid)
                    .with_context(|| format!("Invalid TUIC user UUID: {}", user.uuid))?;
                if !seen_uuids.insert(parsed) {
                    anyhow::bail!("Duplicate TUIC user UUID: {parsed}");
                }
                if user.password.is_empty() {
                    anyhow::bail!("TUIC user passwords must not be empty");
                }
            }
        }

        if self.monitor.enabled {
            self.monitor
                .listen_addr
                .parse::<std::net::SocketAddr>()
                .context("Invalid [monitor].listen_addr")?;
            if let Some(token) = &self.monitor.auth_token
                && token.trim().is_empty()
            {
                anyhow::bail!("[monitor].auth_token must not be empty when set");
            }
            if self.monitor.refresh_interval_ms < 100 {
                anyhow::bail!("[monitor].refresh_interval_ms must be at least 100");
            }
            if self.monitor.max_clients == 0 {
                anyhow::bail!("[monitor].max_clients must be greater than zero");
            }
            if !VALID_MONITOR_THEMES.contains(&self.monitor.theme.as_str()) {
                anyhow::bail!(
                    "Invalid [monitor].theme '{}'; expected one of: {}",
                    self.monitor.theme,
                    VALID_MONITOR_THEMES.join(", ")
                );
            }
        }

        if self.security.max_failures == 0 {
            anyhow::bail!("[security].max_failures must be greater than zero");
        }
        if self.security.window_secs == 0 {
            anyhow::bail!("[security].window_secs must be greater than zero");
        }
        if self.security.ban_duration_secs == 0 {
            anyhow::bail!("[security].ban_duration_secs must be greater than zero");
        }
        if self.security.cert_check_interval_secs == 0 {
            anyhow::bail!("[security].cert_check_interval_secs must be greater than zero");
        }
        for ip in &self.security.whitelist {
            ip.parse::<std::net::IpAddr>()
                .with_context(|| format!("Invalid IP in [security].whitelist: {ip}"))?;
        }
        for cidr in &self.security.blocked_outbound_cidrs {
            cidr.parse::<crate::net::acl::IpCidr>().with_context(|| {
                format!("Invalid CIDR in [security].blocked_outbound_cidrs: {cidr}")
            })?;
        }

        if self.udp_session.session_timeout == 0 {
            anyhow::bail!("[udp_session].session_timeout must be greater than zero");
        }
        if self.udp_session.socket_timeout == 0 {
            anyhow::bail!("[udp_session].socket_timeout must be greater than zero");
        }
        if self.udp_session.max_sessions() == 0 {
            anyhow::bail!("[udp_session].max_sessions must be greater than zero");
        }
        if self.udp_session.max_reassembly_bytes_per_session() == 0 {
            anyhow::bail!(
                "[udp_session].max_reassembly_bytes_per_session must be greater than zero"
            );
        }
        if self.runtime.max_connection_tasks == 0 {
            anyhow::bail!("[runtime].max_connection_tasks must be greater than zero");
        }
        if self.runtime.max_tasks_per_connection == 0 {
            anyhow::bail!("[runtime].max_tasks_per_connection must be greater than zero");
        }
        if self.runtime.max_datagrams_per_connection == 0 {
            anyhow::bail!("[runtime].max_datagrams_per_connection must be greater than zero");
        }
        if self.runtime.max_tuic_connections == 0 {
            anyhow::bail!("[runtime].max_tuic_connections must be greater than zero");
        }
        if self.runtime.tcp_connect_timeout == 0 {
            anyhow::bail!("[runtime].tcp_connect_timeout must be greater than zero");
        }
        if self.runtime.tls_handshake_timeout == 0 {
            anyhow::bail!("[runtime].tls_handshake_timeout must be greater than zero");
        }
        if self.runtime.auth_timeout == 0 {
            anyhow::bail!("[runtime].auth_timeout must be greater than zero");
        }
        if self.runtime.shutdown_grace_period == 0 {
            anyhow::bail!("[runtime].shutdown_grace_period must be greater than zero");
        }
        if let Some(worker_threads) = self.runtime.worker_threads
            && worker_threads == 0
        {
            anyhow::bail!("[runtime].worker_threads must be greater than zero");
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_zero_udp_limits() {
        let mut config = Config::default();
        config.udp_session.max_sessions = Some(0);

        let error = config.validate().unwrap_err();
        assert!(error.to_string().contains("[udp_session].max_sessions"));
    }

    #[test]
    fn rejects_invalid_runtime_worker_count() {
        let mut config = Config::default();
        config.runtime.worker_threads = Some(0);

        let error = config.validate().unwrap_err();
        assert!(error.to_string().contains("[runtime].worker_threads"));
    }

    #[test]
    fn rejects_zero_connection_limits_and_timeouts() {
        let mut config = Config::default();
        config.runtime.max_tuic_connections = 0;

        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("[runtime].max_tuic_connections")
        );

        config.runtime.max_tuic_connections = 1;
        config.runtime.tcp_connect_timeout = 0;
        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("[runtime].tcp_connect_timeout")
        );
    }

    #[test]
    fn rejects_invalid_enabled_tuic_uuid() {
        let mut config = Config::default();
        config.tuic.enabled = true;
        config.tuic.users = vec![UserConfig {
            uuid: "not-a-uuid".to_string(),
            password: "password".to_string(),
        }];

        let error = config.validate().unwrap_err();
        assert!(error.to_string().contains("Invalid TUIC user UUID"));
    }

    #[test]
    fn rejects_duplicate_tuic_uuids_and_redacts_password_debug() {
        let user = UserConfig {
            uuid: "e3f1c2b4a5d6478e9f0b1c2d3e4f5a6b".to_string(),
            password: "super-secret-password".to_string(),
        };
        let debug_str = format!("{user:?}");
        assert!(!debug_str.contains("super-secret-password"));
        assert!(debug_str.contains("[REDACTED]"));

        let mut config = Config::default();
        config.tuic.enabled = true;
        config.tuic.users = vec![user.clone(), user];
        let error = config.validate().unwrap_err();
        assert!(error.to_string().contains("Duplicate TUIC user UUID"));
    }

    #[test]
    fn validates_monitor_config_and_redacts_token_debug() {
        let mut config = Config::default();
        config.monitor.enabled = true;
        config.monitor.auth_token = Some("my-secret-token".to_string());
        let debug_str = format!("{:?}", config.monitor);
        assert!(!debug_str.contains("my-secret-token"));
        assert!(debug_str.contains("[REDACTED]"));
        assert!(config.validate().is_ok());

        config.monitor.refresh_interval_ms = 50;
        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("[monitor].refresh_interval_ms")
        );

        config.monitor.refresh_interval_ms = 1000;
        config.monitor.theme = "daylight".to_string();
        assert!(config.validate().is_ok());

        config.monitor.theme = "neon-invalid".to_string();
        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("[monitor].theme")
        );
    }

    #[test]
    fn allows_optional_trojan_fallback_addr() {
        let mut config = Config::default();
        config.trojan.enabled = true;
        config.trojan.fallback_addr = None;
        assert!(config.validate().is_ok());
        assert_eq!(config.trojan().fallback_addr(), None);

        config.trojan.fallback_addr = Some("  ".to_string());
        assert!(config.validate().is_ok());
        assert_eq!(config.trojan().fallback_addr(), None);

        config.trojan.fallback_addr = Some("127.0.0.1:8080".to_string());
        assert!(config.validate().is_ok());
        assert_eq!(config.trojan().fallback_addr(), Some("127.0.0.1:8080"));

        config.trojan.fallback_addr = Some("not-an-addr".to_string());
        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("[trojan].fallback_addr")
        );
    }

    #[test]
    fn repo_config_template_parses_and_validates() {
        let template_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("config.toml");
        let config = Config::from_file(&template_path).expect("config.toml should parse cleanly");
        assert!(config.tuic().enabled());
        assert_eq!(config.tuic().udp_endpoints(), 1);
        assert!(config.security().auto_ban_enabled());
        assert_eq!(
            config.security().max_failures(),
            DEFAULT_SECURITY_MAX_FAILURES
        );
        assert_eq!(
            config.security().cert_check_interval(),
            Duration::from_secs(DEFAULT_CERT_CHECK_INTERVAL_SECS)
        );
    }

    #[test]
    fn validates_tuic_udp_endpoints_bounds() {
        let mut config = Config::default();
        config.tuic.enabled = true;
        config.tuic.udp_endpoints = 0;
        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("[tuic].udp_endpoints")
        );

        config.tuic.udp_endpoints = 65;
        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("[tuic].udp_endpoints")
        );

        config.tuic.udp_endpoints = 4;
        assert!(config.validate().is_ok());
    }

    #[test]
    fn validates_trojan_tcp_listeners_bounds() {
        let mut config = Config::default();
        config.trojan.enabled = true;
        config.trojan.tcp_listeners = 0;
        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("[trojan].tcp_listeners")
        );

        config.trojan.tcp_listeners = 65;
        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("[trojan].tcp_listeners")
        );

        config.trojan.tcp_listeners = 4;
        assert!(config.validate().is_ok());
    }
}
