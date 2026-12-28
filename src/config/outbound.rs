use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, Ipv6Addr};

use super::{DeprecatedField, trimmed_nonempty};

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[serde(default, deny_unknown_fields)]
pub struct OutboundConfig {
    bind_v4: Option<String>,
    bind_v6: Option<String>,
    bind_interface: Option<String>,
    #[serde(default, skip_serializing)]
    blocked_domains: Option<DeprecatedField>,
    #[serde(default, skip_serializing)]
    direct_domains: Option<DeprecatedField>,
    #[serde(default, skip_serializing)]
    direct_cidrs: Option<DeprecatedField>,
}

impl OutboundConfig {
    pub(super) fn collect_deprecated_fields(&self, out: &mut Vec<&'static str>) {
        if self.blocked_domains.is_some() {
            out.push("outbound.blocked_domains");
        }
        if self.direct_domains.is_some() {
            out.push("outbound.direct_domains");
        }
        if self.direct_cidrs.is_some() {
            out.push("outbound.direct_cidrs");
        }
    }

    pub fn bind_v4(&self) -> Option<&str> {
        trimmed_nonempty(self.bind_v4.as_deref())
    }

    pub fn bind_v6(&self) -> Option<&str> {
        trimmed_nonempty(self.bind_v6.as_deref())
    }

    pub fn bind_interface(&self) -> Option<&str> {
        trimmed_nonempty(self.bind_interface.as_deref())
    }

    pub fn parse_bind_v4(&self) -> Result<Option<Ipv4Addr>> {
        self.bind_v4()
            .map(|raw| {
                raw.parse::<Ipv4Addr>()
                    .with_context(|| format!("Invalid IPv4 in [outbound].bind_v4: {raw}"))
            })
            .transpose()
    }

    pub fn parse_bind_v6(&self) -> Result<Option<Ipv6Addr>> {
        self.bind_v6()
            .map(|raw| {
                raw.parse::<Ipv6Addr>()
                    .with_context(|| format!("Invalid IPv6 in [outbound].bind_v6: {raw}"))
            })
            .transpose()
    }

    pub fn to_bind_config(&self) -> Result<crate::net::util::OutboundBindConfig> {
        Ok(crate::net::util::OutboundBindConfig {
            bind_v4: self.parse_bind_v4()?,
            bind_v6: self.parse_bind_v6()?,
            bind_interface: self.bind_interface().map(str::to_string),
        })
    }

    pub(super) fn validate(&self) -> Result<()> {
        self.parse_bind_v4()?;
        self.parse_bind_v6()?;
        if let Some(iface) = self.bind_interface() {
            if iface.bytes().any(|b| b == 0) {
                bail!("[outbound].bind_interface must not contain NUL bytes");
            }
            if iface.len() > 64 {
                bail!("[outbound].bind_interface is too long (max 64 bytes)");
            }
        }
        Ok(())
    }
}
