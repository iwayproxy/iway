use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use std::time::Duration;

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct UserConfig {
    uuid: String,
    password: String,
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

    #[serde(default = "default_trojan_fallback_addr")]
    fallback_addr: String,
}

impl Default for TrojanConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            server_addr: DEFAULT_SERVER_ADDR.to_string(),
            cert_path: DEFAULT_CERT_PATH.to_string(),
            key_path: DEFAULT_KEY_PATH.to_string(),
            users: vec![],
            fallback_addr: "127.0.0.1:80".to_string(),
        }
    }
}

impl TrojanConfig {
    #[allow(dead_code)]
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

    pub fn fallback_addr(&self) -> &str {
        &self.fallback_addr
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
}

impl Default for TuicConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            server_addr: DEFAULT_SERVER_ADDR.to_string(),
            cert_path: DEFAULT_CERT_PATH.to_string(),
            key_path: DEFAULT_KEY_PATH.to_string(),
            users: vec![],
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
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct AnyTlsConfig {
    #[serde(default = "default_anytls_enabled")]
    enabled: bool,

    #[serde(default = "default_server_addr")]
    server_addr: String,

    #[serde(default = "default_cert_path")]
    cert_path: String,

    #[serde(default = "default_key_path")]
    key_path: String,

    #[serde(default)]
    users: Vec<UserConfig>,
}

impl Default for AnyTlsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            server_addr: DEFAULT_SERVER_ADDR.to_string(),
            cert_path: DEFAULT_CERT_PATH.to_string(),
            key_path: DEFAULT_KEY_PATH.to_string(),
            users: vec![],
        }
    }
}

impl AnyTlsConfig {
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
}

// DNS cache configuration removed.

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

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct Config {
    #[serde(default)]
    trojan: TrojanConfig,

    #[serde(default)]
    tuic: TuicConfig,
    #[serde(default)]
    anytls: AnyTlsConfig,
    #[serde(default)]
    udp_session: UdpSessionConfig,
}

const DEFAULT_SERVER_ADDR: &str = "[::]:443";
const DEFAULT_CERT_PATH: &str = "server.crt";
const DEFAULT_KEY_PATH: &str = "server.key";

fn default_server_addr() -> String {
    String::from(DEFAULT_SERVER_ADDR)
}

fn default_cert_path() -> String {
    String::from(DEFAULT_CERT_PATH)
}

fn default_key_path() -> String {
    String::from(DEFAULT_KEY_PATH)
}

fn default_udp_session_timeout() -> u64 {
    30
}

fn default_udp_socket_timeout() -> u64 {
    10
}

fn default_trojan_enabled() -> bool {
    false
}

fn default_tuic_enabled() -> bool {
    false
}

fn default_trojan_fallback_addr() -> String {
    String::from("127.0.0.1:80")
}

impl Config {
    pub fn from_file<P: AsRef<Path>>(path: P) -> Result<Self> {
        let content = fs::read_to_string(path).context("Failed to read config file")?;
        toml::from_str(&content).context("Failed to parse config file")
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

    pub fn anytls(&self) -> &AnyTlsConfig {
        &self.anytls
    }

    pub fn udp_session(&self) -> &UdpSessionConfig {
        &self.udp_session
    }
}

fn default_anytls_enabled() -> bool {
    false
}
