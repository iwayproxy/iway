use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::time::Duration;

use super::{DeprecatedField, ensure_nonzero};

pub(crate) const DEFAULT_CERT_CHECK_INTERVAL_SECS: u64 = 60;

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct SecurityConfig {
    pub(super) cert_check_interval_secs: u64,
    #[serde(default, skip_serializing)]
    auto_ban_enabled: Option<DeprecatedField>,
    #[serde(default, skip_serializing)]
    max_failures: Option<DeprecatedField>,
    #[serde(default, skip_serializing)]
    window_secs: Option<DeprecatedField>,
    #[serde(default, skip_serializing)]
    ban_duration_secs: Option<DeprecatedField>,
    #[serde(default, skip_serializing)]
    whitelist: Option<DeprecatedField>,
    #[serde(default, skip_serializing)]
    block_private_outbound: Option<DeprecatedField>,
    #[serde(default, skip_serializing)]
    blocked_outbound_cidrs: Option<DeprecatedField>,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            cert_check_interval_secs: DEFAULT_CERT_CHECK_INTERVAL_SECS,
            auto_ban_enabled: None,
            max_failures: None,
            window_secs: None,
            ban_duration_secs: None,
            whitelist: None,
            block_private_outbound: None,
            blocked_outbound_cidrs: None,
        }
    }
}

impl SecurityConfig {
    pub(super) fn collect_deprecated_fields(&self, out: &mut Vec<&'static str>) {
        if self.auto_ban_enabled.is_some() {
            out.push("security.auto_ban_enabled");
        }
        if self.max_failures.is_some() {
            out.push("security.max_failures");
        }
        if self.window_secs.is_some() {
            out.push("security.window_secs");
        }
        if self.ban_duration_secs.is_some() {
            out.push("security.ban_duration_secs");
        }
        if self.whitelist.is_some() {
            out.push("security.whitelist");
        }
        if self.block_private_outbound.is_some() {
            out.push("security.block_private_outbound");
        }
        if self.blocked_outbound_cidrs.is_some() {
            out.push("security.blocked_outbound_cidrs");
        }
    }

    pub fn cert_check_interval(&self) -> Duration {
        Duration::from_secs(self.cert_check_interval_secs)
    }

    pub(super) fn validate(&self) -> Result<()> {
        const MAX_CERT_CHECK_INTERVAL_SECS: u64 = 30 * 86_400;
        ensure_nonzero(
            "[security].cert_check_interval_secs",
            self.cert_check_interval_secs,
        )?;
        if self.cert_check_interval_secs > MAX_CERT_CHECK_INTERVAL_SECS {
            anyhow::bail!(
                "[security].cert_check_interval_secs must be <= {MAX_CERT_CHECK_INTERVAL_SECS}"
            );
        }
        Ok(())
    }
}
