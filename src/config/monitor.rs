use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::time::Duration;

use super::{DeprecatedField, ensure_nonzero};

pub(crate) const DEFAULT_MONITOR_LISTEN_ADDR: &str = "127.0.0.1:9090";
pub(crate) const DEFAULT_MONITOR_REFRESH_INTERVAL_MS: u64 = 1000;
pub(crate) const DEFAULT_MONITOR_MAX_CLIENTS: usize = 16;
pub(crate) const DEFAULT_MONITOR_THEME: &str = "midnight";
pub(crate) const VALID_MONITOR_THEMES: &[&str] = &[
    "midnight", "obsidian", "terminal", "daylight", "nord", "mono",
];

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct MonitorConfig {
    pub(super) enabled: bool,
    listen_addr: String,
    pub(super) refresh_interval_ms: u64,
    max_clients: usize,
    pub(super) theme: String,
    #[serde(default, skip_serializing)]
    auth_token: Option<DeprecatedField>,
    #[serde(default, skip_serializing)]
    allowed_hosts: Option<DeprecatedField>,
}

impl Default for MonitorConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen_addr: DEFAULT_MONITOR_LISTEN_ADDR.to_string(),
            refresh_interval_ms: DEFAULT_MONITOR_REFRESH_INTERVAL_MS,
            max_clients: DEFAULT_MONITOR_MAX_CLIENTS,
            theme: DEFAULT_MONITOR_THEME.to_string(),
            auth_token: None,
            allowed_hosts: None,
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

    pub(super) fn collect_deprecated_fields(&self, out: &mut Vec<&'static str>) {
        if self.auth_token.is_some() {
            out.push("monitor.auth_token");
        }
        if self.allowed_hosts.is_some() {
            out.push("monitor.allowed_hosts");
        }
    }

    pub fn refresh_interval(&self) -> Duration {
        Duration::from_millis(self.refresh_interval_ms)
    }

    /// Validates hot-reloadable monitor settings (`refresh_interval_ms`, `theme`).
    pub(crate) fn validate_runtime_fields(&self) -> Result<()> {
        const MAX_REFRESH_INTERVAL_MS: u64 = 3_600_000;
        if self.refresh_interval_ms < 100 || self.refresh_interval_ms > MAX_REFRESH_INTERVAL_MS {
            bail!(
                "[monitor].refresh_interval_ms must be between 100 and {MAX_REFRESH_INTERVAL_MS}"
            );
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

    pub(super) fn validate(&self) -> Result<()> {
        const MAX_MONITOR_CLIENTS: usize = 4096;
        if !self.enabled {
            return Ok(());
        }
        let listen: SocketAddr = self
            .listen_addr
            .parse()
            .context("Invalid [monitor].listen_addr")?;
        if self.auth_token.is_some() && !listen.ip().is_loopback() {
            bail!(
                "[monitor].auth_token was removed in v4.10 and [monitor].listen_addr ({listen}) is non-loopback; refusing to expose Monitor without authentication. Bind listen_addr to 127.0.0.1:9090 (access via an admin = true user) and remove auth_token"
            );
        }
        ensure_nonzero("[monitor].max_clients", self.max_clients as u64)?;
        if self.max_clients > MAX_MONITOR_CLIENTS {
            bail!("[monitor].max_clients must be <= {MAX_MONITOR_CLIENTS}");
        }
        self.validate_runtime_fields()
    }

    pub(super) fn diff_restart_required(&self, next: &Self, out: &mut Vec<&'static str>) {
        if self.enabled != next.enabled {
            out.push("monitor.enabled");
        }
        if self.listen_addr != next.listen_addr {
            out.push("monitor.listen_addr");
        }
        if self.max_clients != next.max_clients {
            out.push("monitor.max_clients");
        }
    }
}
