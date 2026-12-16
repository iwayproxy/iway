use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use zeroize::ZeroizeOnDrop;

use crate::common::SecretBytes;

const DEFAULT_SERVER_ADDR: &str = "[::]:443";
const DEFAULT_CERT_PATH: &str = "server.crt";
const DEFAULT_KEY_PATH: &str = "server.key";

pub(crate) const DEFAULT_MAX_REASSEMBLY_BYTES_PER_SESSION: usize = 1024 * 1024;
pub(crate) const DEFAULT_MAX_UDP_SESSIONS: usize = 1024;
pub(crate) const DEFAULT_MAX_CONCURRENT_CONNECTION_TASKS: usize = 4096;
pub(crate) const DEFAULT_MAX_TASKS_PER_CONNECTION: usize = 512;
pub(crate) const DEFAULT_MAX_CONCURRENT_DATAGRAMS_PER_CONNECTION: usize = 512;
pub(crate) const DEFAULT_MAX_TUIC_CONNECTIONS: usize = 1024;

pub(crate) const DEFAULT_MONITOR_LISTEN_ADDR: &str = "127.0.0.1:9090";
pub(crate) const DEFAULT_MONITOR_REFRESH_INTERVAL_MS: u64 = 1000;
pub(crate) const DEFAULT_MONITOR_MAX_CLIENTS: usize = 16;
pub(crate) const DEFAULT_MONITOR_THEME: &str = "midnight";
pub(crate) const VALID_MONITOR_THEMES: &[&str] =
    &["midnight", "obsidian", "terminal", "daylight", "nord"];

pub(crate) const DEFAULT_SECURITY_MAX_FAILURES: u64 = 20;
pub(crate) const DEFAULT_SECURITY_WINDOW_SECS: u64 = 300;
pub(crate) const DEFAULT_SECURITY_BAN_DURATION_SECS: u64 = 900;
pub(crate) const DEFAULT_CERT_CHECK_INTERVAL_SECS: u64 = 60;

/// String wrapper that redacts itself in `Debug` output and zeroizes its heap buffer on drop.
#[derive(Clone, Default, Serialize, Deserialize, ZeroizeOnDrop)]
#[serde(transparent)]
struct SecretString(String);

impl SecretString {
    #[inline]
    fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self(value.to_string())
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("\"[REDACTED]\"")
    }
}

#[inline]
fn trimmed_nonempty(opt: Option<&str>) -> Option<&str> {
    opt.map(str::trim).filter(|s| !s.is_empty())
}

#[inline]
fn ensure_nonzero(name: &str, value: u64) -> Result<()> {
    if value == 0 {
        bail!("{name} must be greater than zero");
    }
    Ok(())
}

fn ensure_all_nonzero(fields: &[(&str, u64)]) -> Result<()> {
    for &(name, value) in fields {
        ensure_nonzero(name, value)?;
    }
    Ok(())
}

fn validate_tls_endpoint(
    section: &str,
    server_addr: &str,
    cert_path: &str,
    key_path: &str,
    shard_field: &str,
    shards: usize,
) -> Result<()> {
    server_addr
        .parse::<SocketAddr>()
        .with_context(|| format!("Invalid [{section}].server_addr"))?;
    if cert_path.trim().is_empty() {
        bail!("[{section}].cert_path must not be empty");
    }
    if key_path.trim().is_empty() {
        bail!("[{section}].key_path must not be empty");
    }
    if shards == 0 || shards > 64 {
        bail!("[{section}].{shard_field} must be between 1 and 64");
    }
    Ok(())
}

macro_rules! config_getters {
    ($($kind:ident $name:ident -> $ret:ty;)*) => {
        $(config_getters!(@one $kind $name -> $ret);)*
    };
    (@one copy $name:ident -> $ret:ty) => {
        pub fn $name(&self) -> $ret {
            self.$name
        }
    };
    (@one ref $name:ident -> $ret:ty) => {
        pub fn $name(&self) -> $ret {
            &self.$name
        }
    };
    (@one secs $name:ident -> $ret:ty) => {
        pub fn $name(&self) -> $ret {
            Duration::from_secs(self.$name)
        }
    };
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct UserConfig {
    uuid: String,
    password: SecretString,
}

impl UserConfig {
    pub fn uuid(&self) -> &str {
        &self.uuid
    }

    pub fn password(&self) -> &str {
        self.password.as_str()
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default)]
pub struct TrojanConfig {
    enabled: bool,
    server_addr: String,
    cert_path: String,
    key_path: String,
    users: Vec<UserConfig>,
    fallback_addr: Option<String>,
    tcp_listeners: usize,
}

impl Default for TrojanConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            server_addr: DEFAULT_SERVER_ADDR.to_string(),
            cert_path: DEFAULT_CERT_PATH.to_string(),
            key_path: DEFAULT_KEY_PATH.to_string(),
            users: Vec::new(),
            fallback_addr: None,
            tcp_listeners: 1,
        }
    }
}

impl TrojanConfig {
    config_getters! {
        copy enabled -> bool;
        ref server_addr -> &str;
        ref cert_path -> &str;
        ref key_path -> &str;
        ref users -> &[UserConfig];
        copy tcp_listeners -> usize;
    }

    pub fn fallback_addr(&self) -> Option<&str> {
        trimmed_nonempty(self.fallback_addr.as_deref())
    }

    pub fn parse_fallback_addr(&self) -> Result<Option<SocketAddr>> {
        self.fallback_addr()
            .map(|addr| {
                addr.parse::<SocketAddr>()
                    .context("Invalid [trojan].fallback_addr")
            })
            .transpose()
    }

    pub fn parse_passwords(&self) -> Result<Vec<String>> {
        let mut passwords = Vec::with_capacity(self.users.len());
        for user in &self.users {
            if user.password().is_empty() {
                bail!("Trojan user passwords must not be empty");
            }
            passwords.push(user.password().to_string());
        }
        Ok(passwords)
    }

    fn validate(&self) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        validate_tls_endpoint(
            "trojan",
            &self.server_addr,
            &self.cert_path,
            &self.key_path,
            "tcp_listeners",
            self.tcp_listeners,
        )?;
        self.parse_fallback_addr()?;
        self.parse_passwords()?;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TuicCongestionControl {
    #[default]
    Bbr,
    Cubic,
    NewReno,
}

impl std::fmt::Display for TuicCongestionControl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Bbr => f.write_str("bbr"),
            Self::Cubic => f.write_str("cubic"),
            Self::NewReno => f.write_str("new_reno"),
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default)]
pub struct TuicConfig {
    enabled: bool,
    server_addr: String,
    cert_path: String,
    key_path: String,
    users: Vec<UserConfig>,
    udp_endpoints: usize,
    congestion_control: TuicCongestionControl,
}

impl Default for TuicConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            server_addr: DEFAULT_SERVER_ADDR.to_string(),
            cert_path: DEFAULT_CERT_PATH.to_string(),
            key_path: DEFAULT_KEY_PATH.to_string(),
            users: Vec::new(),
            udp_endpoints: 1,
            congestion_control: TuicCongestionControl::Bbr,
        }
    }
}

impl TuicConfig {
    config_getters! {
        copy enabled -> bool;
        ref server_addr -> &str;
        ref cert_path -> &str;
        ref key_path -> &str;
        ref users -> &[UserConfig];
        copy udp_endpoints -> usize;
        copy congestion_control -> TuicCongestionControl;
    }

    pub fn parse_users(&self) -> Result<Vec<(uuid::Uuid, Arc<SecretBytes>)>> {
        let mut seen = HashSet::with_capacity(self.users.len());
        let mut parsed = Vec::with_capacity(self.users.len());
        for user in &self.users {
            let id = uuid::Uuid::parse_str(user.uuid())
                .with_context(|| format!("Invalid TUIC user UUID: {}", user.uuid()))?;
            if !seen.insert(id) {
                bail!("Duplicate TUIC user UUID: {id}");
            }
            if user.password().is_empty() {
                bail!("TUIC user passwords must not be empty");
            }
            parsed.push((
                id,
                Arc::new(SecretBytes::from_slice(user.password().as_bytes())),
            ));
        }
        Ok(parsed)
    }

    fn validate(&self) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        validate_tls_endpoint(
            "tuic",
            &self.server_addr,
            &self.cert_path,
            &self.key_path,
            "udp_endpoints",
            self.udp_endpoints,
        )?;
        self.parse_users()?;
        Ok(())
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default)]
pub struct UdpSessionConfig {
    session_timeout: u64,
    socket_timeout: u64,
    max_sessions: usize,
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

    fn validate(&self) -> Result<()> {
        ensure_all_nonzero(&[
            ("[udp_session].session_timeout", self.session_timeout),
            ("[udp_session].socket_timeout", self.socket_timeout),
            ("[udp_session].max_sessions", self.max_sessions as u64),
            (
                "[udp_session].max_reassembly_bytes_per_session",
                self.max_reassembly_bytes_per_session as u64,
            ),
        ])
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default)]
pub struct RuntimeConfig {
    worker_threads: Option<usize>,
    max_connection_tasks: usize,
    max_tasks_per_connection: usize,
    max_datagrams_per_connection: usize,
    max_tuic_connections: usize,
    tcp_connect_timeout: u64,
    tls_handshake_timeout: u64,
    auth_timeout: u64,
    shutdown_grace_period: u64,
    /// Enable Linux `io_uring` data-plane acceleration when supported by the kernel
    /// (automatically falls back to `epoll`/`recvmmsg` if unavailable or blocked by seccomp).
    io_uring: bool,
    /// Enable Linux Kernel TLS 1.3 (`kTLS`) offload for Trojan TCP relays.
    ///
    /// Defaults to `false` because software kTLS (`tls_sw` without hardware NIC TLS offload)
    /// is slower than userspace `aws-lc-rs` AVX2/VAES/AES-NI/NEON assembly on most VPS/cloud VMs.
    /// Enable on bare-metal Linux hosts with hardware kTLS NIC offload (e.g. ConnectX-6 DX+).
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
            io_uring: true,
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
        copy io_uring -> bool;
        copy ktls -> bool;
    }

    fn validate(&self) -> Result<()> {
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
        ])?;
        if let Some(worker_threads) = self.worker_threads {
            ensure_nonzero("[runtime].worker_threads", worker_threads as u64)?;
        }
        Ok(())
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default)]
pub struct MonitorConfig {
    enabled: bool,
    listen_addr: String,
    auth_token: Option<SecretString>,
    refresh_interval_ms: u64,
    max_clients: usize,
    theme: String,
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
    config_getters! {
        copy enabled -> bool;
        ref listen_addr -> &str;
        copy max_clients -> usize;
        ref theme -> &str;
    }

    pub fn auth_token(&self) -> Option<&str> {
        trimmed_nonempty(self.raw_auth_token())
    }

    fn raw_auth_token(&self) -> Option<&str> {
        self.auth_token.as_ref().map(SecretString::as_str)
    }

    pub fn refresh_interval(&self) -> Duration {
        Duration::from_millis(self.refresh_interval_ms)
    }

    /// Validates hot-reloadable monitor settings (`auth_token`, `refresh_interval_ms`, `theme`).
    pub(crate) fn validate_runtime_fields(&self) -> Result<()> {
        if let Some(token) = self.raw_auth_token()
            && token.trim().is_empty()
        {
            bail!("[monitor].auth_token must not be empty when set");
        }
        if self.refresh_interval_ms < 100 {
            bail!("[monitor].refresh_interval_ms must be at least 100");
        }
        if !VALID_MONITOR_THEMES.contains(&self.theme.as_str()) {
            bail!(
                "Invalid [monitor].theme '{}'; expected one of: {}",
                self.theme,
                VALID_MONITOR_THEMES.join(", ")
            );
        }
        Ok(())
    }

    fn validate(&self) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        self.listen_addr
            .parse::<SocketAddr>()
            .context("Invalid [monitor].listen_addr")?;
        ensure_nonzero("[monitor].max_clients", self.max_clients as u64)?;
        self.validate_runtime_fields()
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default)]
pub struct SecurityConfig {
    auto_ban_enabled: bool,
    max_failures: u64,
    window_secs: u64,
    ban_duration_secs: u64,
    whitelist: Vec<String>,
    cert_check_interval_secs: u64,
    block_private_outbound: bool,
    blocked_outbound_cidrs: Vec<String>,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            auto_ban_enabled: true,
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
    config_getters! {
        copy auto_ban_enabled -> bool;
        copy max_failures -> u64;
        copy window_secs -> u64;
        copy ban_duration_secs -> u64;
        ref whitelist -> &[String];
        copy block_private_outbound -> bool;
        ref blocked_outbound_cidrs -> &[String];
    }

    pub fn cert_check_interval(&self) -> Duration {
        Duration::from_secs(self.cert_check_interval_secs)
    }

    fn validate(&self) -> Result<()> {
        ensure_all_nonzero(&[
            ("[security].max_failures", self.max_failures),
            ("[security].window_secs", self.window_secs),
            ("[security].ban_duration_secs", self.ban_duration_secs),
            (
                "[security].cert_check_interval_secs",
                self.cert_check_interval_secs,
            ),
        ])?;
        for ip in &self.whitelist {
            ip.parse::<IpAddr>()
                .with_context(|| format!("Invalid IP in [security].whitelist: {ip}"))?;
        }
        for cidr in &self.blocked_outbound_cidrs {
            cidr.parse::<crate::net::acl::IpCidr>().with_context(|| {
                format!("Invalid CIDR in [security].blocked_outbound_cidrs: {cidr}")
            })?;
        }
        Ok(())
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[serde(default)]
pub struct Config {
    trojan: TrojanConfig,
    tuic: TuicConfig,
    udp_session: UdpSessionConfig,
    runtime: RuntimeConfig,
    monitor: MonitorConfig,
    security: SecurityConfig,
}

impl Config {
    config_getters! {
        ref trojan -> &TrojanConfig;
        ref tuic -> &TuicConfig;
        ref udp_session -> &UdpSessionConfig;
        ref runtime -> &RuntimeConfig;
        ref monitor -> &MonitorConfig;
        ref security -> &SecurityConfig;
    }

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

    pub fn any_server_enabled(&self) -> bool {
        self.tuic.enabled || self.trojan.enabled || self.monitor.enabled
    }

    pub fn validate(&self) -> Result<()> {
        self.trojan.validate()?;
        self.tuic.validate()?;
        self.monitor.validate()?;
        self.security.validate()?;
        self.udp_session.validate()?;
        self.runtime.validate()?;
        Ok(())
    }

    /// Returns config keys that changed between `self` and `next` but require a full
    /// process restart to take effect (so SIGHUP hot-reload can warn operators explicitly).
    pub fn restart_required_changes(&self, next: &Self) -> Vec<&'static str> {
        let mut changed = Vec::new();
        let mut check = |diff: bool, key: &'static str| {
            if diff {
                changed.push(key);
            }
        };

        check(self.tuic.enabled != next.tuic.enabled, "tuic.enabled");
        check(
            self.tuic.server_addr != next.tuic.server_addr,
            "tuic.server_addr",
        );
        check(
            self.tuic.udp_endpoints != next.tuic.udp_endpoints,
            "tuic.udp_endpoints",
        );
        check(
            self.tuic.congestion_control != next.tuic.congestion_control,
            "tuic.congestion_control",
        );

        check(self.trojan.enabled != next.trojan.enabled, "trojan.enabled");
        check(
            self.trojan.server_addr != next.trojan.server_addr,
            "trojan.server_addr",
        );
        check(
            self.trojan.tcp_listeners != next.trojan.tcp_listeners,
            "trojan.tcp_listeners",
        );

        check(
            self.monitor.enabled != next.monitor.enabled,
            "monitor.enabled",
        );
        check(
            self.monitor.listen_addr != next.monitor.listen_addr,
            "monitor.listen_addr",
        );
        check(
            self.monitor.max_clients != next.monitor.max_clients,
            "monitor.max_clients",
        );

        check(
            self.udp_session.session_timeout != next.udp_session.session_timeout,
            "udp_session.session_timeout",
        );
        check(
            self.udp_session.socket_timeout != next.udp_session.socket_timeout,
            "udp_session.socket_timeout",
        );
        check(
            self.udp_session.max_sessions != next.udp_session.max_sessions,
            "udp_session.max_sessions",
        );
        check(
            self.udp_session.max_reassembly_bytes_per_session
                != next.udp_session.max_reassembly_bytes_per_session,
            "udp_session.max_reassembly_bytes_per_session",
        );

        check(
            self.runtime.worker_threads != next.runtime.worker_threads,
            "runtime.worker_threads",
        );
        check(
            self.runtime.max_connection_tasks != next.runtime.max_connection_tasks,
            "runtime.max_connection_tasks",
        );
        check(
            self.runtime.max_tasks_per_connection != next.runtime.max_tasks_per_connection,
            "runtime.max_tasks_per_connection",
        );
        check(
            self.runtime.max_datagrams_per_connection != next.runtime.max_datagrams_per_connection,
            "runtime.max_datagrams_per_connection",
        );
        check(
            self.runtime.max_tuic_connections != next.runtime.max_tuic_connections,
            "runtime.max_tuic_connections",
        );
        check(
            self.runtime.tcp_connect_timeout != next.runtime.tcp_connect_timeout,
            "runtime.tcp_connect_timeout",
        );
        check(
            self.runtime.tls_handshake_timeout != next.runtime.tls_handshake_timeout,
            "runtime.tls_handshake_timeout",
        );
        check(
            self.runtime.auth_timeout != next.runtime.auth_timeout,
            "runtime.auth_timeout",
        );
        check(
            self.runtime.shutdown_grace_period != next.runtime.shutdown_grace_period,
            "runtime.shutdown_grace_period",
        );
        check(
            self.runtime.io_uring != next.runtime.io_uring,
            "runtime.io_uring",
        );
        check(self.runtime.ktls != next.runtime.ktls, "runtime.ktls");

        changed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_zero_udp_limits() {
        let mut config = Config::default();
        config.udp_session.max_sessions = 0;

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
            password: "password".into(),
        }];

        let error = config.validate().unwrap_err();
        assert!(error.to_string().contains("Invalid TUIC user UUID"));
    }

    #[test]
    fn rejects_duplicate_tuic_uuids_and_redacts_password_debug() {
        let user = UserConfig {
            uuid: "e3f1c2b4a5d6478e9f0b1c2d3e4f5a6b".to_string(),
            password: "super-secret-password".into(),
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
        config.monitor.auth_token = Some("my-secret-token".into());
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

    #[test]
    fn restart_required_changes_detects_static_fields_and_ignores_hot_reloadable_fields() {
        let base = Config::default();

        let mut hot_only = base.clone();
        hot_only.trojan.fallback_addr = Some("127.0.0.1:8080".to_string());
        hot_only.monitor.theme = "daylight".to_string();
        hot_only.monitor.refresh_interval_ms = 2000;
        hot_only.security.max_failures = 5;
        hot_only.security.block_private_outbound = true;
        assert!(base.restart_required_changes(&hot_only).is_empty());

        let mut static_changed = base.clone();
        static_changed.tuic.enabled = true;
        static_changed.trojan.server_addr = "127.0.0.1:8443".to_string();
        static_changed.runtime.ktls = true;
        static_changed.udp_session.max_sessions = 2048;
        let diffs = base.restart_required_changes(&static_changed);
        assert_eq!(
            diffs,
            vec![
                "tuic.enabled",
                "trojan.server_addr",
                "udp_session.max_sessions",
                "runtime.ktls",
            ]
        );
    }

    #[test]
    fn parses_tuic_congestion_control_modes() {
        let default_cfg: Config = toml::from_str("").unwrap();
        assert_eq!(
            default_cfg.tuic().congestion_control(),
            TuicCongestionControl::Bbr
        );

        let cubic_cfg: Config = toml::from_str("[tuic]\ncongestion_control = \"cubic\"\n").unwrap();
        assert_eq!(
            cubic_cfg.tuic().congestion_control(),
            TuicCongestionControl::Cubic
        );

        let reno_cfg: Config =
            toml::from_str("[tuic]\ncongestion_control = \"new_reno\"\n").unwrap();
        assert_eq!(
            reno_cfg.tuic().congestion_control(),
            TuicCongestionControl::NewReno
        );

        assert!(toml::from_str::<Config>("[tuic]\ncongestion_control = \"invalid\"\n").is_err());
    }
}
