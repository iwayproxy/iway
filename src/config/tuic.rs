use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::Arc;

use crate::common::SecretBytes;

use super::{
    DEFAULT_CERT_PATH, DEFAULT_KEY_PATH, DEFAULT_SERVER_ADDR, UserConfig, validate_tls_endpoint,
};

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
#[serde(default, deny_unknown_fields)]
pub struct TuicConfig {
    pub(super) enabled: bool,
    server_addr: String,
    cert_path: String,
    key_path: String,
    pub(super) users: Vec<UserConfig>,
    pub(super) udp_endpoints: usize,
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

    pub fn parse_users(&self) -> Result<Vec<(uuid::Uuid, Arc<SecretBytes>, bool)>> {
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
            user.validate_limits("tuic")?;
            parsed.push((
                id,
                Arc::new(SecretBytes::from_slice(user.password().as_bytes())),
                user.is_admin(),
            ));
        }
        Ok(parsed)
    }

    pub(super) fn validate(&self) -> Result<()> {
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

    pub(super) fn diff_restart_required(&self, next: &Self, out: &mut Vec<&'static str>) {
        if self.enabled != next.enabled {
            out.push("tuic.enabled");
        }
        if self.server_addr != next.server_addr {
            out.push("tuic.server_addr");
        }
        if self.udp_endpoints != next.udp_endpoints {
            out.push("tuic.udp_endpoints");
        }
        if self.congestion_control != next.congestion_control {
            out.push("tuic.congestion_control");
        }
    }
}
