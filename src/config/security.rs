use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::time::Duration;

use super::ensure_all_nonzero;

pub(crate) const DEFAULT_SECURITY_MAX_FAILURES: u64 = 20;
pub(crate) const DEFAULT_SECURITY_WINDOW_SECS: u64 = 300;
pub(crate) const DEFAULT_SECURITY_BAN_DURATION_SECS: u64 = 900;
pub(crate) const DEFAULT_CERT_CHECK_INTERVAL_SECS: u64 = 60;

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct SecurityConfig {
    auto_ban_enabled: bool,
    pub(super) max_failures: u64,
    window_secs: u64,
    ban_duration_secs: u64,
    whitelist: Vec<String>,
    cert_check_interval_secs: u64,
    pub(super) block_private_outbound: bool,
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
            block_private_outbound: true,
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

    pub(super) fn validate(&self) -> Result<()> {
        const MAX_SECURITY_FAILURES: u64 = 10_000;
        const MAX_WINDOW_SECS: u64 = 30 * 86_400;
        const MAX_BAN_DURATION_SECS: u64 = 365 * 86_400;
        const MAX_CERT_CHECK_INTERVAL_SECS: u64 = 30 * 86_400;

        ensure_all_nonzero(&[
            ("[security].max_failures", self.max_failures),
            ("[security].window_secs", self.window_secs),
            ("[security].ban_duration_secs", self.ban_duration_secs),
            (
                "[security].cert_check_interval_secs",
                self.cert_check_interval_secs,
            ),
        ])?;
        if self.max_failures > MAX_SECURITY_FAILURES {
            anyhow::bail!("[security].max_failures must be <= {MAX_SECURITY_FAILURES}");
        }
        if self.window_secs > MAX_WINDOW_SECS {
            anyhow::bail!("[security].window_secs must be <= {MAX_WINDOW_SECS}");
        }
        if self.ban_duration_secs > MAX_BAN_DURATION_SECS {
            anyhow::bail!("[security].ban_duration_secs must be <= {MAX_BAN_DURATION_SECS}");
        }
        if self.cert_check_interval_secs > MAX_CERT_CHECK_INTERVAL_SECS {
            anyhow::bail!(
                "[security].cert_check_interval_secs must be <= {MAX_CERT_CHECK_INTERVAL_SECS}"
            );
        }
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
