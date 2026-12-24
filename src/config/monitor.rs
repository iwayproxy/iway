use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::time::Duration;

use super::{SecretString, ensure_nonzero, trimmed_nonempty};

pub(crate) const DEFAULT_MONITOR_LISTEN_ADDR: &str = "127.0.0.1:9090";
pub(crate) const DEFAULT_MONITOR_REFRESH_INTERVAL_MS: u64 = 1000;
pub(crate) const DEFAULT_MONITOR_MAX_CLIENTS: usize = 16;
pub(crate) const DEFAULT_MONITOR_THEME: &str = "midnight";
pub(crate) const VALID_MONITOR_THEMES: &[&str] = &[
    "midnight", "obsidian", "terminal", "daylight", "nord", "mono",
];

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default)]
pub struct MonitorConfig {
    pub(super) enabled: bool,
    listen_addr: String,
    pub(super) auth_token: Option<SecretString>,
    pub(super) refresh_interval_ms: u64,
    max_clients: usize,
    pub(super) theme: String,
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
        const MAX_REFRESH_INTERVAL_MS: u64 = 3_600_000;
        if let Some(token) = self.raw_auth_token()
            && token.trim().is_empty()
        {
            bail!("[monitor].auth_token must not be empty when set");
        }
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
        self.listen_addr
            .parse::<SocketAddr>()
            .context("Invalid [monitor].listen_addr")?;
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
