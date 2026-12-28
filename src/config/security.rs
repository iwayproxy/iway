use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::time::Duration;

use super::ensure_nonzero;

pub(crate) const DEFAULT_CERT_CHECK_INTERVAL_SECS: u64 = 60;

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct SecurityConfig {
    pub(super) cert_check_interval_secs: u64,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            cert_check_interval_secs: DEFAULT_CERT_CHECK_INTERVAL_SECS,
        }
    }
}

impl SecurityConfig {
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
